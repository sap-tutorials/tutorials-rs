use flate2::read::GzDecoder;
use std::collections::HashMap;
use std::io::Read as _;
use tutorials_catalog_html::{
    ApiDocRef, BlogPostRef, CatalogRenderError, ChannelDetailInput, ChannelTopicItem,
    CommunityEventRef, ConceptInput, ConceptRef, ConceptTutorialRef, DiscoveryMissionRef,
    HelpDocRef, LearningJourneyRef, PriorHashEntry, SampleRef, TopicConceptItem, TopicDetailInput,
    TopicRelatedChannel, TopicRelatedTag, TopicTutorialItem, VideoRef, channel_meta_description,
    concept_meta_description, encode_uri_component, escape_html, render_channel_detail,
    render_channels_batch, render_concept_detail, render_concepts_batch, render_markdown,
    render_topic_detail, render_topics_batch, strip_markdown, topic_meta_description,
};
use tutorials_shell::parse_shell;

const SAMPLE_SHELL_V1: &str = r#"<!doctype html><html data-page-kind=generic data-page-slug data-page-title=_shell><head><title>_shell</title><meta name=description content="Site default"><meta name=robots content="noindex, nofollow"><link rel=canonical href=https://developers.sap.com/_shell/><meta property=og:title content="_shell"><meta name=twitter:title content="_shell"><meta property=og:description content="Site default"><meta name=twitter:description content="Site default"><meta property=og:url content="https://developers.sap.com/_shell/"><script type=application/ld+json>{"@context":"https://schema.org","@type":"BreadcrumbList","itemListElement":[{"@type":"ListItem","position":1,"name":"Home","item":"https://developers.sap.com/"}]}</script></head><body><span class=embed-bar__title>_shell</span><!-- MAIN --><footer>shell-v1</footer></body></html>"#;

const SAMPLE_SHELL_V2: &str = r#"<!doctype html><html data-page-kind=generic data-page-slug data-page-title=_shell><head><title>_shell</title><meta name=description content="Site default"><meta name=robots content="noindex, nofollow"><link rel=canonical href=https://developers.sap.com/_shell/><meta property=og:title content="_shell"><meta name=twitter:title content="_shell"><meta property=og:description content="Site default"><meta name=twitter:description content="Site default"><meta property=og:url content="https://developers.sap.com/_shell/"><script type=application/ld+json>{"@context":"https://schema.org","@type":"BreadcrumbList","itemListElement":[{"@type":"ListItem","position":1,"name":"Home","item":"https://developers.sap.com/"}]}</script></head><body><span class=embed-bar__title>_shell</span><!-- MAIN --><footer>shell-v2-updated</footer></body></html>"#;

fn gunzip_to_string(bytes: &[u8]) -> String {
    let mut decoder = GzDecoder::new(bytes);
    let mut out = String::new();
    decoder.read_to_string(&mut out).expect("valid gzip stream");
    out
}

// ============================================================================
// Escape & encodeURIComponent
// ============================================================================

#[test]
fn escape_html_escapes_all_five_chars() {
    assert_eq!(
        escape_html(r#"A & B <tag> "double" 'single'"#),
        "A &amp; B &lt;tag&gt; &quot;double&quot; &#39;single&#39;"
    );
}

#[test]
fn encode_uri_component_matches_ecma262() {
    assert_eq!(encode_uri_component("AZaz09-_.!~*'()"), "AZaz09-_.!~*'()");
    assert_eq!(
        encode_uri_component("a/b:c?d=1&e=2 f+g"),
        "a%2Fb%3Ac%3Fd%3D1%26e%3D2%20f%2Bg"
    );
    assert_eq!(encode_uri_component("café"), "caf%C3%A9");
}

// ============================================================================
// Markdown renderer
// ============================================================================

#[test]
fn markdown_matches_markdown_it_options() {
    assert_eq!(render_markdown(""), "");
    assert_eq!(
        render_markdown("Line 1\nLine 2"),
        "<p>Line 1<br>\nLine 2</p>"
    );
    assert_eq!(
        render_markdown("Hello **bold** and *italic* and `code`."),
        "<p>Hello <strong>bold</strong> and <em>italic</em> and <code>code</code>.</p>"
    );
    assert_eq!(
        render_markdown(r#"See [SAP](https://sap.com "SAP Home") and https://help.sap.com/docs."#),
        r#"<p>See <a href="https://sap.com" title="SAP Home">SAP</a> and <a href="https://help.sap.com/docs">https://help.sap.com/docs</a>.</p>"#
    );
    assert_eq!(
        render_markdown("Bare link: https://example.com/a(b). And (https://sap.com)."),
        r#"<p>Bare link: <a href="https://example.com/a(b)">https://example.com/a(b)</a>. And (<a href="https://sap.com">https://sap.com</a>).</p>"#
    );
    // html: false escapes both inline and block raw HTML
    let xss = render_markdown("safe <script>alert(1)</script> and <img src=x onerror=alert(2)>");
    assert!(!xss.contains("<script>"));
    assert!(!xss.contains("<img"));
    assert!(xss.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    let block_xss = render_markdown("<script>alert(1)</script>");
    assert_eq!(block_xss, "<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>");

    // Unsafe link scheme blocked (including obfuscated scheme & data:text/html)
    assert_eq!(
        render_markdown("[bad](javascript:alert(1))"),
        "<p>[bad](javascript:alert(1))</p>"
    );
    assert_eq!(
        render_markdown("[data](data:text/html,<script>1</script>)"),
        "<p>[data](data:text/html,&lt;script&gt;1&lt;/script&gt;)</p>"
    );
    // Relative links remain allowed
    assert_eq!(
        render_markdown("[rel](/tutorials/cap/)"),
        r#"<p><a href="/tutorials/cap/">rel</a></p>"#
    );
}

#[test]
fn models_serialize_and_deserialize_camel_case() {
    let concept_json = r#"{
        "slug": "sap-cap",
        "name": "SAP CAP",
        "teaches": [{ "slug": "cap-1", "title": "CAP 1", "experienceTag": "Beginner", "stepCount": 4 }],
        "learningJourneys": [{ "slug": "lj-1", "title": "LJ", "durationHours": "3" }]
    }"#;
    let concept: ConceptInput = serde_json::from_str(concept_json).unwrap();
    assert_eq!(
        concept.teaches[0].experience_tag.as_deref(),
        Some("Beginner")
    );
    assert_eq!(concept.teaches[0].step_count, Some(4));
    assert_eq!(
        concept.learning_journeys[0].duration_hours.as_deref(),
        Some("3")
    );

    let prior_json = r#"{"contentHash":"abc","bodyHash":"def"}"#;
    let prior: PriorHashEntry = serde_json::from_str(prior_json).unwrap();
    assert_eq!(prior.content_hash, "abc");
    assert_eq!(prior.body_hash.as_deref(), Some("def"));
    assert_eq!(serde_json::to_string(&prior).unwrap(), prior_json);
}

// ============================================================================
// Concept rendering + Node.js byte-for-byte SHA-256 parity
// ============================================================================

#[test]
fn concept_empty_matches_nodejs_sha256_byte_for_byte() {
    let input = ConceptInput {
        slug: "cap".into(),
        name: "CAP".into(),
        ..Default::default()
    };
    let rendered = render_concept_detail(&input).unwrap();
    assert!(rendered.body.starts_with("<main>"));
    assert!(rendered.body.ends_with("</main>"));
    assert!(
        rendered
            .body
            .contains(r#"<div class="kg-telemetry" data-render-source="cap" hidden></div>"#)
    );
    assert!(!rendered.body.contains("concept-page__definition"));
    assert_eq!(
        rendered.content_hash,
        "31d0e317cbf90b09b6ea07ee4afce6c2cfeaf0e6245c5376f3232b68a3c7edac"
    );
}

#[test]
fn concept_full_matches_nodejs_sha256_byte_for_byte() {
    let input = ConceptInput {
        slug: "cap".into(),
        name: "CAP".into(),
        description: Some("Hello **world**\nNext line https://sap.com".into()),
        teaches: vec![ConceptTutorialRef {
            slug: "t1".into(),
            title: "T1".into(),
            experience_tag: Some("Beginner".into()),
            step_count: Some(1),
            description: None,
        }],
        requires: vec![ConceptRef {
            slug: "r1".into(),
            title: "R1".into(),
            description: Some("desc".into()),
        }],
        required_by: vec![ConceptRef {
            slug: "rb1".into(),
            title: "RB1".into(),
            description: None,
        }],
        related_to: vec![ConceptRef {
            slug: "rel1".into(),
            title: "REL1".into(),
            description: None,
        }],
        learning_journeys: vec![LearningJourneyRef {
            slug: "lj1".into(),
            title: "LJ1".into(),
            url: Some("https://a.com".into()),
            level: Some("Beg".into()),
            duration_hours: Some("2".into()),
        }],
        help_docs: vec![HelpDocRef {
            slug: "hd1".into(),
            title: "HD1".into(),
            url: Some("https://a.com".into()),
            source_label: Some("SAP Help".into()),
        }],
        blog_posts: vec![BlogPostRef {
            slug: "bp1".into(),
            title: "BP1".into(),
            url: Some("https://a.com".into()),
            author_name: Some("Bob".into()),
        }],
        discovery_missions: vec![DiscoveryMissionRef {
            slug: "dm1".into(),
            title: "DM1".into(),
            url: Some("https://a.com".into()),
            effort_level: Some("low".into()),
            category_label: Some("Cat".into()),
        }],
        videos: vec![VideoRef {
            slug: "v1".into(),
            title: "V1".into(),
            url: Some("https://a.com".into()),
            channel_title: Some("Ch".into()),
        }],
        api_docs: vec![ApiDocRef {
            slug: "a1".into(),
            title: "A1".into(),
            url: Some("https://a.com".into()),
            category: Some("OData".into()),
            api_type: Some("REST".into()),
        }],
        samples: vec![SampleRef {
            slug: "s1".into(),
            title: "S1".into(),
            url: Some("https://a.com".into()),
            language: Some("JS".into()),
        }],
        community_events: vec![CommunityEventRef {
            slug: "e1".into(),
            title: "E1".into(),
            url: Some("https://a.com".into()),
            location: Some("Berlin".into()),
        }],
    };
    let rendered = render_concept_detail(&input).unwrap();
    assert_eq!(
        rendered.content_hash,
        "34c9d310dffa72b8a758daec1dcc9b10c374107f792f70297ab7223ee4ddd45c"
    );
}

#[test]
fn concept_capped_grid_collapses_overflow_above_24() {
    let make_teaches = |count: usize| -> Vec<ConceptTutorialRef> {
        (0..count)
            .map(|i| ConceptTutorialRef {
                slug: format!("tut-{i}"),
                title: format!("Tutorial {i}"),
                experience_tag: Some("Beginner".into()),
                step_count: Some(3),
                description: None,
            })
            .collect()
    };

    // Exactly 24 -> no <details>
    let exact = render_concept_detail(&ConceptInput {
        slug: "hub".into(),
        name: "Hub".into(),
        teaches: make_teaches(24),
        ..Default::default()
    })
    .unwrap();
    assert!(
        !exact
            .body
            .contains("<details class=\"concept-card-grid__more\">")
    );

    // 25 -> 24 in initial list, 1 in <details>
    let overflow = render_concept_detail(&ConceptInput {
        slug: "hub".into(),
        name: "Hub".into(),
        teaches: make_teaches(25),
        ..Default::default()
    })
    .unwrap();
    assert!(overflow.body.contains(
        r#"<details class="concept-card-grid__more"><summary>Show all 25 tutorials</summary><ul class="concept-card-grid"><li><a class="concept-card" href="/tutorials/tut-24/">"#
    ));
}

#[test]
fn concept_external_card_safe_vs_unsafe_urls_and_escaping() {
    let input = ConceptInput {
        slug: "sec".into(),
        name: "<script>alert(1)</script>".into(),
        description: Some("A & B <img src=x onerror=1>".into()),
        videos: vec![
            VideoRef {
                slug: "v-safe".into(),
                title: "Safe".into(),
                url: Some("http://example.com/v?a=1&b=2".into()),
                channel_title: Some("SAP".into()),
            },
            VideoRef {
                slug: "v-js".into(),
                title: "<b>Dodgy</b>".into(),
                url: Some("javascript:alert(1)".into()),
                channel_title: Some("Bad".into()),
            },
            VideoRef {
                slug: "v-upper".into(),
                title: "Upper".into(),
                // concept-detail.ejs checks literal 'https://' / 'http://'
                url: Some("HTTPS://example.com".into()),
                channel_title: None,
            },
        ],
        ..Default::default()
    };
    let rendered = render_concept_detail(&input).unwrap();
    assert!(!rendered.body.contains("<script>"));
    assert!(!rendered.body.contains("<img src=x"));
    assert!(
        rendered
            .body
            .contains("&lt;script&gt;alert(1)&lt;/script&gt;")
    );
    assert!(
        rendered
            .body
            .contains(r#"href="http://example.com/v?a=1&amp;b=2""#)
    );
    assert!(!rendered.body.contains("javascript:alert(1)"));
    assert!(rendered.body.contains(
        r#"<li><span class="concept-card" data-video-slug="v-js"><span class="concept-card__type concept-card__type--external">Video</span><span class="concept-card__title">&lt;b&gt;Dodgy&lt;/b&gt;</span></span></li>"#
    ));
    assert!(rendered.body.contains(
        r#"<li><span class="concept-card" data-video-slug="v-upper"><span class="concept-card__type concept-card__type--external">Video</span><span class="concept-card__title">Upper</span></span></li>"#
    ));
}

#[test]
fn concept_missing_required_fields_errors() {
    assert!(matches!(
        render_concept_detail(&ConceptInput::default()),
        Err(CatalogRenderError::MissingField {
            field: "concept.slug",
            ..
        })
    ));
    assert!(matches!(
        render_concept_detail(&ConceptInput {
            slug: "ok".into(),
            ..Default::default()
        }),
        Err(CatalogRenderError::MissingField {
            field: "concept.name",
            ..
        })
    ));
}

#[test]
fn concept_meta_description_and_strip_markdown() {
    assert_eq!(
        strip_markdown(
            "# Heading\n\n> Quote with ![img](a.png) [Link](https://x) `code` **bold** _em_."
        ),
        "Heading Quote with Link code bold em."
    );

    let with_desc = ConceptInput {
        slug: "abap-sql".into(),
        name: "ABAP SQL".into(),
        description: Some(
            "ABAP SQL reads data. See [Docs](https://help.sap.com/x) and `SELECT` **statements**."
                .into(),
        ),
        ..Default::default()
    };
    assert_eq!(
        concept_meta_description(&with_desc),
        "ABAP SQL reads data. See Docs and SELECT statements."
    );

    // Synthesized with 0, 1, 3 tutorials
    let zero = ConceptInput {
        slug: "a2a".into(),
        name: "A2A".into(),
        description: Some("   ".into()),
        ..Default::default()
    };
    assert_eq!(
        concept_meta_description(&zero),
        "Learn about A2A on SAP Developer Center — hands-on SAP tutorials, prerequisites, and related concepts."
    );

    let one = ConceptInput {
        slug: "hana".into(),
        name: "HANA".into(),
        teaches: vec![ConceptTutorialRef::default()],
        ..Default::default()
    };
    assert_eq!(
        concept_meta_description(&one),
        "Explore HANA on SAP Developer Center: 1 hands-on tutorial, prerequisites, and related concepts."
    );

    let three = ConceptInput {
        slug: "hana".into(),
        name: "HANA".into(),
        teaches: vec![
            ConceptTutorialRef::default(),
            ConceptTutorialRef::default(),
            ConceptTutorialRef::default(),
        ],
        ..Default::default()
    };
    assert_eq!(
        concept_meta_description(&three),
        "Explore HANA on SAP Developer Center: 3 hands-on tutorials, prerequisites, and related concepts."
    );

    // Truncation at 160 chars with ellipsis
    let long = ConceptInput {
        slug: "x".into(),
        name: "X".into(),
        description: Some("x".repeat(400)),
        ..Default::default()
    };
    let d = concept_meta_description(&long);
    assert_eq!(d.chars().count(), 160);
    assert!(d.ends_with('…'));
}

// ============================================================================
// Topic rendering + Node.js byte-for-byte SHA-256 parity
// ============================================================================

#[test]
fn topic_full_matches_nodejs_sha256_byte_for_byte() {
    let input = TopicDetailInput {
        slug: "sap-hana-cloud".into(),
        label: "SAP HANA Cloud".into(),
        facet: "software-product".into(),
        tutorials: vec![
            TopicTutorialItem {
                href: "/tutorials/hana-intro/".into(),
                title: "HANA Intro".into(),
                is_new: true,
                level: Some("Beginner".into()),
            },
            TopicTutorialItem {
                href: "/tutorials/hana-adv/".into(),
                title: "HANA Adv".into(),
                is_new: false,
                level: Some(String::new()),
            },
        ],
        concepts: vec![TopicConceptItem {
            slug: "in-memory-database".into(),
            name: "In-Memory Database".into(),
        }],
        related_tags: vec![TopicRelatedTag {
            slug: "sap-hana-cloud-data-lake".into(),
            label: "Data Lake".into(),
        }],
        related_channels: vec![
            TopicRelatedChannel {
                name: "SAP HANA Academy".into(),
                url: "https://youtube.com/hana".into(),
                owner_type: Some("SAP_Official".into()),
            },
            TopicRelatedChannel {
                name: "HANA Reddit".into(),
                url: "https://reddit.com/r/hana".into(),
                owner_type: Some("Community_Member".into()),
            },
        ],
        sm_tech_ids: vec!["12345".into()],
    };
    let rendered = render_topic_detail(&input).unwrap();
    assert_eq!(
        rendered.content_hash,
        "3720ff65a68d688cb50e0683e9a9e4c0908f76fa47bf679f50d89bb2a7b591a9"
    );
    assert!(
        rendered
            .body
            .contains(r#"<span class="topic-tutorials__new">NEW</span>"#)
    );
    assert!(
        rendered
            .body
            .contains(r#"<span class="topic-tutorials__level">Beginner</span>"#)
    );
    assert!(
        rendered
            .body
            .contains(r#"data-owner="SAP_Official">SAP</span>"#)
    );
    assert!(
        rendered
            .body
            .contains(r#"data-owner="Community_Member">Community</span>"#)
    );
}

#[test]
fn topic_empty_tutorials_fallback_and_owner_badges() {
    let input = TopicDetailInput {
        slug: "empty-topic".into(),
        label: "Empty Topic".into(),
        facet: "programming-tool".into(),
        related_channels: vec![
            TopicRelatedChannel {
                name: "Advocate".into(),
                url: "https://a.example".into(),
                owner_type: Some("SAP_Developer_Advocate".into()),
            },
            TopicRelatedChannel {
                name: "DSAG".into(),
                url: "https://b.example".into(),
                owner_type: Some("User_Group".into()),
            },
            TopicRelatedChannel {
                name: "Org".into(),
                url: "https://c.example".into(),
                owner_type: Some("Community_Organization".into()),
            },
            TopicRelatedChannel {
                name: "Other".into(),
                url: "https://d.example".into(),
                owner_type: None,
            },
        ],
        ..Default::default()
    };
    let rendered = render_topic_detail(&input).unwrap();
    assert!(rendered.body.contains("<li>No tutorials yet.</li>"));
    assert!(!rendered.body.contains("topic-concepts"));
    assert!(!rendered.body.contains("topic-related"));
    assert!(rendered.body.contains("SAP Advocate"));
    assert!(rendered.body.contains("User Group"));
    assert!(rendered.body.contains("Community"));
    assert!(rendered.body.contains("Third-party"));

    assert_eq!(
        topic_meta_description(&input),
        "Empty Topic: 0 tutorials and 0 concepts on developers.sap.com."
    );
    let singular = TopicDetailInput {
        slug: "s".into(),
        label: "One".into(),
        tutorials: vec![TopicTutorialItem::default()],
        concepts: vec![TopicConceptItem::default()],
        ..Default::default()
    };
    assert_eq!(
        topic_meta_description(&singular),
        "One: 1 tutorial and 1 concept on developers.sap.com."
    );
}

#[test]
fn topic_missing_required_fields_errors() {
    assert!(matches!(
        render_topic_detail(&TopicDetailInput {
            slug: "".into(),
            label: "x".into(),
            ..Default::default()
        }),
        Err(CatalogRenderError::MissingField {
            field: "topic.slug",
            ..
        })
    ));
    assert!(matches!(
        render_topic_detail(&TopicDetailInput {
            slug: "x".into(),
            label: "".into(),
            ..Default::default()
        }),
        Err(CatalogRenderError::MissingField {
            field: "topic.label",
            ..
        })
    ));
}

// ============================================================================
// Channel rendering + Node.js byte-for-byte SHA-256 parity
// ============================================================================

#[test]
fn channel_full_and_empty_match_nodejs_sha256_byte_for_byte() {
    let full = ChannelDetailInput {
        slug: "sap-cap-channel".into(),
        name: "SAP CAP Channel".into(),
        url: Some("HTTPS://cap-channel.example".into()),
        purpose: Some(r#"The CAP & "CDS" channel"#.into()),
        owner_type: Some("SAP_Official".into()),
        topics: vec![
            ChannelTopicItem {
                slug: "software-product-sap-cap".into(),
                label: "SAP CAP".into(),
                tutorial_count: 1,
                relevance: 90,
            },
            ChannelTopicItem {
                slug: "software-product-sap-hana".into(),
                label: "SAP HANA".into(),
                tutorial_count: 5,
                relevance: 70,
            },
        ],
    };
    let rendered_full = render_channel_detail(&full).unwrap();
    assert_eq!(
        rendered_full.content_hash,
        "2508290de2a71e1577cc9089150c173bd6b77d3c2d769304a75baf02f35665c3"
    );
    // Case-insensitive HTTPS:// passes safe_url
    assert!(
        rendered_full
            .body
            .contains(r#"href="HTTPS://cap-channel.example""#)
    );
    assert!(rendered_full.body.contains("1 tutorial</span>"));
    assert!(rendered_full.body.contains("5 tutorials</span>"));
    assert!(
        rendered_full
            .body
            .contains(r#"class="channel-detail__purpose""#)
    );

    let empty = ChannelDetailInput {
        slug: "empty-ch".into(),
        name: "Empty".into(),
        url: Some("javascript:alert(1)".into()),
        purpose: Some(String::new()),
        owner_type: Some("Unknown".into()),
        topics: vec![],
    };
    let rendered_empty = render_channel_detail(&empty).unwrap();
    assert_eq!(
        rendered_empty.content_hash,
        "2732239e6d272046158556902a6bb8e2237fb4f65746ddf21d7d7cda5027fafd"
    );
    assert!(!rendered_empty.body.contains("javascript:"));
    assert!(rendered_empty.body.contains(r#"href="""#));
    assert!(!rendered_empty.body.contains("channel-detail__purpose"));
    assert!(rendered_empty.body.contains("No topic crosswalk data yet."));

    assert_eq!(
        channel_meta_description(&full),
        "SAP CAP Channel: 2 topics covered on developers.sap.com."
    );
    let single_topic = ChannelDetailInput {
        slug: "c1".into(),
        name: "One".into(),
        topics: vec![ChannelTopicItem::default()],
        ..Default::default()
    };
    assert_eq!(
        channel_meta_description(&single_topic),
        "One: 1 topic covered on developers.sap.com."
    );
}

#[test]
#[ignore = "PROD-scale 10,789-concept benchmark; run with `cargo test --release -- --ignored --nocapture`"]
fn bench_10789_concepts_parallel() {
    let shell = parse_shell(SAMPLE_SHELL_V1).unwrap();
    let concepts: Vec<ConceptInput> = (0..10_789)
        .map(|i| ConceptInput {
            slug: format!("sap-concept-{i:05}"),
            name: format!("SAP Concept {i}"),
            description: Some(format!(
                "Explains **SAP Concept {i}** with [docs](https://help.sap.com/c/{i})."
            )),
            teaches: (0..4)
                .map(|j| ConceptTutorialRef {
                    slug: format!("tut-{i}-{j}"),
                    title: format!("Tutorial {i}.{j}"),
                    experience_tag: Some("Intermediate".into()),
                    step_count: Some(6),
                    description: None,
                })
                .collect(),
            requires: vec![ConceptRef {
                slug: format!("prereq-{i}"),
                title: format!("Prereq {i}"),
                description: Some("Foundational concept".into()),
            }],
            ..Default::default()
        })
        .collect();

    // 1. Cold full render + shell compose + SHA-256 + gzip across all 10,789 concepts
    let cold = render_concepts_batch(&concepts, &shell, &HashMap::new(), false).unwrap();
    assert_eq!(cold.seen, 10_789);
    assert_eq!(cold.changed, 10_789);

    let prior: HashMap<String, PriorHashEntry> = cold
        .blobs
        .iter()
        .map(|b| {
            (
                b.key.clone(),
                PriorHashEntry {
                    content_hash: b.content_hash.clone(),
                    body_hash: Some(b.body_hash.clone()),
                },
            )
        })
        .collect();

    // 2. Level-2 bodyHash delta skip (shell unchanged, all 10,789 bodies unchanged)
    let skip = render_concepts_batch(&concepts, &shell, &prior, true).unwrap();
    assert_eq!(skip.skipped, 10_789);
    assert_eq!(skip.changed, 0);

    println!(
        "BENCH 10,789 concepts: cold full render+compose+sha256+gzip = {} ms | bodyHash delta skip = {} ms",
        cold.duration_ms, skip.duration_ms
    );
}

#[test]
fn channel_missing_required_fields_errors() {
    assert!(matches!(
        render_channel_detail(&ChannelDetailInput {
            slug: "".into(),
            name: "N".into(),
            ..Default::default()
        }),
        Err(CatalogRenderError::MissingField {
            field: "channel.slug",
            ..
        })
    ));
    assert!(matches!(
        render_channel_detail(&ChannelDetailInput {
            slug: "s".into(),
            name: "".into(),
            ..Default::default()
        }),
        Err(CatalogRenderError::MissingField {
            field: "channel.name",
            ..
        })
    ));
}

// ============================================================================
// Parallel rayon batch engine & true bodyHash delta skipping (#2802 Finding 1)
// ============================================================================

#[test]
fn batch_concepts_delta_skip_recompose_and_gzip() {
    let shell_v1 = parse_shell(SAMPLE_SHELL_V1).unwrap();
    let shell_v2 = parse_shell(SAMPLE_SHELL_V2).unwrap();

    let concepts: Vec<ConceptInput> = (0..10)
        .map(|i| ConceptInput {
            slug: format!("concept-{i}"),
            name: format!("Concept {i}"),
            description: Some(format!("Description for concept {i}.")),
            ..Default::default()
        })
        .collect();

    // Pass 1: empty prior -> all 10 rendered & gzipped
    let first = render_concepts_batch(&concepts, &shell_v1, &HashMap::new(), false).unwrap();
    assert_eq!(first.seen, 10);
    assert_eq!(first.changed, 10);
    assert_eq!(first.skipped, 0);
    assert_eq!(first.recomposed, 0);
    assert_eq!(first.errored, 0);
    assert_eq!(first.blobs.len(), 10);

    let first_html = gunzip_to_string(&first.blobs[0].gzipped_html);
    assert_eq!(first.blobs[0].size_bytes, first_html.len());
    assert!(first_html.contains("<footer>shell-v1</footer>"));
    assert!(first_html.contains(r#"<h1 class="concept-page__title">Concept 0</h1>"#));

    // Pass 2: shell_unchanged = true with matching body_hash (and deliberately mismatched
    // content_hash to PROVE the fast bodyHash path short-circuits before compose_shell/gzip!)
    let mut prior_fast: HashMap<String, PriorHashEntry> = HashMap::new();
    for blob in &first.blobs {
        prior_fast.insert(
            blob.key.clone(),
            PriorHashEntry {
                content_hash: "deliberately-stale-sentinel".into(),
                body_hash: Some(blob.body_hash.clone()),
            },
        );
    }
    let second = render_concepts_batch(&concepts, &shell_v1, &prior_fast, true).unwrap();
    assert_eq!(second.seen, 10);
    assert_eq!(second.changed, 0);
    assert_eq!(second.skipped, 10);
    assert_eq!(second.recomposed, 0);
    assert!(second.blobs.is_empty());

    // Pass 3: shell churn (shell_v2, shell_unchanged = false) with real prior hashes ->
    // body unchanged, shell changed -> all 10 recomposed and emitted with shell-v2!
    let mut prior_real: HashMap<String, PriorHashEntry> = HashMap::new();
    for blob in &first.blobs {
        prior_real.insert(
            blob.key.clone(),
            PriorHashEntry {
                content_hash: blob.content_hash.clone(),
                body_hash: Some(blob.body_hash.clone()),
            },
        );
    }
    let third = render_concepts_batch(&concepts, &shell_v2, &prior_real, false).unwrap();
    assert_eq!(third.seen, 10);
    assert_eq!(third.changed, 10);
    assert_eq!(third.skipped, 0);
    assert_eq!(third.recomposed, 10);
    assert_eq!(third.blobs.len(), 10);

    let recomposed_html = gunzip_to_string(&third.blobs[0].gzipped_html);
    assert!(recomposed_html.contains("<footer>shell-v2-updated</footer>"));
    assert_eq!(third.blobs[0].body_hash, first.blobs[0].body_hash);
    assert_ne!(third.blobs[0].content_hash, first.blobs[0].content_hash);

    // Pass 4: legacy prior without body_hash falls back cleanly to content_hash skip
    let mut prior_legacy: HashMap<String, PriorHashEntry> = HashMap::new();
    for blob in &third.blobs {
        prior_legacy.insert(
            blob.key.clone(),
            PriorHashEntry {
                content_hash: blob.content_hash.clone(),
                body_hash: None,
            },
        );
    }
    let fourth = render_concepts_batch(&concepts, &shell_v2, &prior_legacy, true).unwrap();
    assert_eq!(fourth.skipped, 10);
    assert_eq!(fourth.changed, 0);
}

#[test]
fn batch_topics_and_channels_render_and_inject_metadata() {
    let shell = parse_shell(SAMPLE_SHELL_V1).unwrap();

    let topics = vec![TopicDetailInput {
        slug: "cap".into(),
        label: "SAP CAP".into(),
        facet: "programming-tool".into(),
        sm_tech_ids: vec!["73554900100800002142".into()],
        ..Default::default()
    }];
    let topic_out = render_topics_batch(&topics, &shell, &HashMap::new(), false).unwrap();
    assert_eq!(topic_out.changed, 1);
    assert_eq!(topic_out.blobs[0].key, "topic-cap");
    let topic_html = gunzip_to_string(&topic_out.blobs[0].gzipped_html);
    assert!(
        topic_html.contains(r#"<meta name="sm_tech_ids" content="en-US,73554900100800002142">"#)
    );
    assert!(
        topic_html
            .contains(r#"<link rel="canonical" href="https://developers.sap.com/topics/cap/">"#)
    );

    let channels = vec![ChannelDetailInput {
        slug: "sap-devs".into(),
        name: "SAP Developers".into(),
        url: Some("https://youtube.com/@sapdevelopers".into()),
        owner_type: Some("SAP_Official".into()),
        ..Default::default()
    }];
    let ch_out = render_channels_batch(&channels, &shell, &HashMap::new(), false).unwrap();
    assert_eq!(ch_out.changed, 1);
    assert_eq!(ch_out.blobs[0].key, "channel-sap-devs");
    let ch_html = gunzip_to_string(&ch_out.blobs[0].gzipped_html);
    assert!(ch_html.contains(
        r#"<link rel="canonical" href="https://developers.sap.com/channels/sap-devs/">"#
    ));
    assert!(ch_html.contains("SAP Developers"));
}

#[test]
fn batch_error_rate_guard_allows_at_most_5_percent_and_aborts_above() {
    let shell = parse_shell(SAMPLE_SHELL_V1).unwrap();

    // 1 bad out of 20 = exactly 5.0% (NOT > 0.05) -> succeeds with errored = 1
    let mut twenty: Vec<ConceptInput> = (0..19)
        .map(|i| ConceptInput {
            slug: format!("c-{i}"),
            name: format!("C {i}"),
            ..Default::default()
        })
        .collect();
    twenty.push(ConceptInput {
        slug: String::new(), // triggers MissingField error
        name: "Broken".into(),
        ..Default::default()
    });
    let ok = render_concepts_batch(&twenty, &shell, &HashMap::new(), false).unwrap();
    assert_eq!(ok.seen, 20);
    assert_eq!(ok.changed, 19);
    assert_eq!(ok.errored, 1);

    // 2 bad out of 20 = 10% (> 0.05) -> aborts with ErrorRateExceeded
    twenty[0].name.clear();
    let err = render_concepts_batch(&twenty, &shell, &HashMap::new(), false).unwrap_err();
    assert!(matches!(
        err,
        CatalogRenderError::ErrorRateExceeded {
            errored: 2,
            seen: 20
        }
    ));
}
