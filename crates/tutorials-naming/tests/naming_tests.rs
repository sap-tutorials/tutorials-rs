use std::time::Instant;
use tutorials_naming::{
    NamingAuditor, NamingBundleEntry, NamingDiagnostic, NamingEntry, NamingRule,
    NamingTermMappingItem, audit_markdown_naming, build_naming_bundle,
    build_naming_bundle_from_entries, byte_offset_to_utf16_and_line_col,
    compute_protected_markdown_ranges, is_range_protected, lookup_naming_terms,
};

fn high_rule(
    term: &str,
    kind: &str,
    replacement: &str,
    canonical: Option<&str>,
    case_sensitive: bool,
) -> NamingRule {
    NamingRule {
        request_id: Some("1001".to_owned()),
        canonical_name: canonical.map(str::to_owned),
        brand_url: Some("https://brand.sap.com/naming-center/requests/1001".to_owned()),
        term: term.to_owned(),
        kind: kind.to_owned(),
        replacement_text: Some(replacement.to_owned()),
        first_mention_text: None,
        confidence: "HIGH".to_owned(),
        case_sensitive,
        rule_summary: Some(format!("Use {replacement} instead of {term}.")),
    }
}

fn abbr_rule(term: &str, canonical: &str, request_id: &str) -> NamingRule {
    NamingRule {
        request_id: Some(request_id.to_owned()),
        canonical_name: Some(canonical.to_owned()),
        brand_url: Some(format!(
            "https://brand.sap.com/naming-center/requests/{request_id}"
        )),
        term: term.to_owned(),
        kind: "APPROVED_ABBR".to_owned(),
        replacement_text: Some(canonical.to_owned()),
        first_mention_text: Some(format!("{canonical} ({term})")),
        confidence: "CONTEXTUAL".to_owned(),
        case_sensitive: true,
        rule_summary: None,
    }
}

#[test]
fn protected_ranges_frontmatter_and_markdown_constructs() {
    let md = [
        "---",
        "title: Migrate from SAP Cloud Platform",
        "  Description : Learn about SAP Cloud Platform here",
        "tags: [SAP Cloud Platform]",
        "author_name: SAP Cloud Platform Team",
        "primary_tag: software-product>sap-cloud-platform",
        "---",
        "",
        "Prose link [SAP Cloud Platform](https://help.sap.com/SAP-Cloud-Platform) is checked.",
        "Raw URL https://example.com/SAP-Cloud-Platform/docs stays untouched.",
        "Inline code `SAP Cloud Platform` is ignored.",
        "HTML tag <div data-product=\"SAP Cloud Platform\">SAP Cloud Platform</div> checks body only.",
        "```bash",
        "echo \"SAP Cloud Platform\"",
        "```",
        "~~~yaml",
        "name: SAP Cloud Platform",
        "~~~",
    ]
    .join("\n");

    let rules = vec![high_rule(
        "SAP Cloud Platform",
        "DEPRECATED_NAME",
        "SAP Business Technology Platform",
        Some("SAP Business Technology Platform"),
        false,
    )];

    let diags = audit_markdown_naming(&md, &rules);
    let lines: Vec<usize> = diags.iter().map(|d| d.line).collect();

    // Expected lines:
    //   2: title value
    //   3: Description value (case-insensitive key + whitespace)
    //   9: markdown link label [SAP Cloud Platform] (destination protected)
    //  12: text body inside <div>...</div> (attribute inside tag protected)
    // Skipped: lines 4-6 (tags/author_name/primary_tag), 10 (raw URL), 11 (inline code),
    //          13-15 (``` fence), 16-18 (~~~ fence)
    assert_eq!(lines, vec![2, 3, 9, 12]);
    for d in &diags {
        assert_eq!(d.matched_text, "SAP Cloud Platform");
        assert_eq!(
            d.replacement_text.as_deref(),
            Some("SAP Business Technology Platform")
        );
    }
}

#[test]
fn protected_ranges_crlf_frontmatter_and_empty_title() {
    let md = "---\r\ntitle:\r\ndescription: Use SAP Cloud Platform\r\ntags: SAP Cloud Platform\r\n---\r\nBody";
    let ranges = compute_protected_markdown_ranges(md);

    let desc_val_start = md.find("Use SAP Cloud Platform").unwrap();
    let desc_val_end = desc_val_start + "Use SAP Cloud Platform".len();
    assert!(!is_range_protected(desc_val_start, desc_val_end, &ranges));

    let tag_val_start = md.rfind("SAP Cloud Platform").unwrap();
    let tag_val_end = tag_val_start + "SAP Cloud Platform".len();
    assert!(is_range_protected(tag_val_start, tag_val_end, &ranges));

    // Empty `title:` line must be fully protected
    let title_start = md.find("title:").unwrap();
    assert!(is_range_protected(title_start, title_start + 6, &ranges));
}

#[test]
fn utf16_offsets_and_line_columns_match_js_with_multibyte_and_emoji() {
    // Line 1: "Joule™ — 🚀 SAP CAP"
    // UTF-16 units:
    //   "Joule" = 5, "™" = 1 (3 UTF-8 bytes), " — " = 3 ("—" is 3 UTF-8 bytes),
    //   "🚀" = 2 (4 UTF-8 bytes), " " = 1  => "SAP CAP" starts at UTF-16 offset 12, col 13!
    // Line 2: "Next SAP CAP"
    //   Line 1 total UTF-16 = 12 + 7 + 1('\n') = 20
    //   "Next " = 5 => "SAP CAP" starts at UTF-16 offset 25, line 2, col 6, end 32, col 13!
    let md = "Joule™ — 🚀 SAP CAP\nNext SAP CAP";
    let idx = byte_offset_to_utf16_and_line_col(md);

    let first_byte = md.find("SAP CAP").unwrap();
    let first_end = first_byte + "SAP CAP".len();
    assert_eq!(idx.resolve(first_byte), (12, 1, 13));
    assert_eq!(idx.resolve(first_end), (19, 1, 20));

    let second_byte = md.rfind("SAP CAP").unwrap();
    let second_end = second_byte + "SAP CAP".len();
    assert_eq!(idx.resolve(second_byte), (25, 2, 6));
    assert_eq!(idx.resolve(second_end), (32, 2, 13));

    let rules = vec![high_rule(
        "SAP CAP",
        "INCORRECT_TERM",
        "CAP",
        Some("SAP Cloud Application Programming Model"),
        false,
    )];
    let diags = audit_markdown_naming(md, &rules);
    assert_eq!(diags.len(), 2);

    assert_eq!(diags[0].line, 1);
    assert_eq!(diags[0].column, 13);
    assert_eq!(diags[0].end_line, 1);
    assert_eq!(diags[0].end_column, 20);
    assert_eq!(diags[0].start_offset, 12);
    assert_eq!(diags[0].end_offset, 19);

    assert_eq!(diags[1].line, 2);
    assert_eq!(diags[1].column, 6);
    assert_eq!(diags[1].end_line, 2);
    assert_eq!(diags[1].end_column, 13);
    assert_eq!(diags[1].start_offset, 25);
    assert_eq!(diags[1].end_offset, 32);
}

#[test]
fn ascii_word_boundaries_prevent_partial_identifier_matches() {
    let md = "Avoid mySAPCloudPlatform2, SAP_HANA, SAPCloudPlatform_v2, and xHANAy. Flag (SAP Cloud Platform), \"HANA\", and SAP Cloud Platform—great!";
    let rules = vec![
        high_rule(
            "SAP Cloud Platform",
            "DEPRECATED_NAME",
            "SAP Business Technology Platform",
            Some("SAP Business Technology Platform"),
            false,
        ),
        high_rule(
            "HANA",
            "INCORRECT_TERM",
            "SAP HANA",
            Some("SAP HANA"),
            false,
        ),
    ];

    let diags = audit_markdown_naming(md, &rules);
    let matched: Vec<&str> = diags.iter().map(|d| d.matched_text.as_str()).collect();
    assert_eq!(
        matched,
        vec!["SAP Cloud Platform", "HANA", "SAP Cloud Platform"]
    );
}

#[test]
fn longest_first_overlap_and_canonical_name_suppression() {
    let md = "Migrate from SAP Cloud Platform Integration Suite today. Also SAP HANA Cloud is canonical, while standalone HANA is not. Rocket 🚀 SAP HANA Cloud 🚀 stays clean.";

    // Deliberately pass shorter rule BEFORE longer rule to prove deterministic longest-first sort
    let rules = vec![
        high_rule(
            "SAP Cloud Platform",
            "DEPRECATED_NAME",
            "SAP Business Technology Platform",
            Some("SAP Business Technology Platform"),
            false,
        ),
        high_rule(
            "SAP Cloud Platform Integration Suite",
            "DEPRECATED_NAME",
            "SAP Integration Suite",
            Some("SAP Integration Suite"),
            false,
        ),
        high_rule(
            "HANA",
            "INCORRECT_TERM",
            "SAP HANA Cloud",
            Some("SAP HANA Cloud"),
            false,
        ),
    ];

    let diags = audit_markdown_naming(md, &rules);
    assert_eq!(diags.len(), 2);

    // Longest match wins over substring "SAP Cloud Platform"
    assert_eq!(
        diags[0].matched_text,
        "SAP Cloud Platform Integration Suite"
    );
    assert_eq!(
        diags[0].replacement_text.as_deref(),
        Some("SAP Integration Suite")
    );

    // Both "SAP HANA Cloud" occurrences suppress "HANA"; standalone "HANA" is flagged
    assert_eq!(diags[1].matched_text, "HANA");
    assert_eq!(diags[1].replacement_text.as_deref(), Some("SAP HANA Cloud"));
}

#[test]
fn case_sensitive_vs_case_insensitive_error_rules() {
    let md = "We run fast queries on FAST and sap cap.";
    let rules = vec![
        high_rule("FAST", "INCORRECT_TERM", "SAP Fast", Some("SAP Fast"), true),
        high_rule(
            "SAP CAP",
            "INCORRECT_TERM",
            "CAP",
            Some("SAP Cloud Application Programming Model"),
            false,
        ),
        NamingRule {
            term: "queries".to_owned(),
            kind: "INCORRECT_TERM".to_owned(),
            confidence: "CONTEXTUAL".to_owned(), // non-HIGH error rule must be ignored
            replacement_text: Some("requests".to_owned()),
            ..Default::default()
        },
    ];

    let diags = audit_markdown_naming(md, &rules);
    assert_eq!(diags.len(), 2);
    assert_eq!(diags[0].matched_text, "FAST");
    assert_eq!(diags[1].matched_text, "sap cap");
}

#[test]
fn first_mention_abbreviation_check_and_suppression() {
    let rules = vec![
        abbr_rule("BTP", "SAP Business Technology Platform", "9001"),
        abbr_rule("UI", "SAP UI5", "9002"), // < 3 chars, must be ignored
    ];
    let auditor = NamingAuditor::compile(rules);
    assert_eq!(auditor.abbr_rules_count(), 1);

    // 1) Uppercase BTP without prior canonical mention -> emits exactly ONE diagnostic
    let md_missing = "Start with btp lowercase, then BTP first, then BTP again, plus UI.";
    let diags = auditor.audit(md_missing);
    assert_eq!(diags.len(), 1);
    let d = &diags[0];
    assert_eq!(d.kind, "APPROVED_ABBR");
    assert_eq!(d.confidence, "CONTEXTUAL");
    assert_eq!(d.matched_text, "BTP");
    assert_eq!(
        d.replacement_text.as_deref(),
        Some("SAP Business Technology Platform (BTP)")
    );
    assert_eq!(
        d.first_mention_text.as_deref(),
        Some("SAP Business Technology Platform (BTP)")
    );
    assert_eq!(
        d.canonical_name.as_deref(),
        Some("SAP Business Technology Platform")
    );
    assert_eq!(
        d.rule_summary.as_deref(),
        Some(
            "Spell out \"SAP Business Technology Platform (BTP)\" on first mention before using the abbreviation \"BTP\"."
        )
    );
    // Must point to the FIRST uppercase BTP (after "Start with btp lowercase, then ")
    assert_eq!(d.start_offset, "Start with btp lowercase, then ".len());

    // 2) Prior mention inside protected frontmatter suppresses first-mention warning
    let md_frontmatter = "---\ntags: [SAP Business Technology Platform]\n---\n\nDeploy to BTP.";
    assert!(auditor.audit(md_frontmatter).is_empty());

    // 3) Lowercase `btp` alone never triggers
    assert!(auditor.audit("We love btp here.").is_empty());

    // 4) Immediate post-context `BTP (SAP Business Technology Platform)` suppresses warning
    let md_after = "Deploy to BTP (SAP Business Technology Platform) right away.";
    assert!(auditor.audit(md_after).is_empty());
}

#[test]
fn js_phase2_sample_markdown_parity() {
    let sample_markdown = [
        "---",
        "title: Build an App with SAP BTP Integration Suite",
        "primary_tag: software-product>sap-btp-integration-suite",
        "---",
        "",
        "## Step 1: Introduction",
        "In this tutorial, you will use CAP and SAP Joule to configure SAP Alert Notification service for SAP BTP.",
        "",
        " Do not touch inline code like `SAP CAP` or URLs like https://example.com/SAP-Joule.",
        "",
        "```bash",
        "# Fenced code block should never be flagged:",
        "cf create-service \"SAP Alert Notification service for SAP BTP\" standard my-ans",
        "echo \"SAP CAP and SAP Joule\"",
        "```",
        "",
        "Later we also mention SAP CAP in prose.",
    ]
    .join("\n");

    let rules = vec![
        high_rule(
            "SAP BTP Integration Suite",
            "INCORRECT_TERM",
            "SAP Integration Suite",
            Some("SAP Integration Suite"),
            false,
        ),
        high_rule("SAP Joule", "INCORRECT_TERM", "Joule", Some("Joule"), false),
        high_rule(
            "SAP Alert Notification service for SAP BTP",
            "TRANCHE_RENAME",
            "SAP alert notification service on SAP platform",
            Some("SAP alert notification service on SAP platform"),
            false,
        ),
        high_rule(
            "SAP CAP",
            "INCORRECT_TERM",
            "CAP",
            Some("SAP Cloud Application Programming Model"),
            false,
        ),
        abbr_rule("CAP", "SAP Cloud Application Programming Model", "7815"),
    ];

    let diags = audit_markdown_naming(&sample_markdown, &rules);

    // Line 2: frontmatter title checked, primary_tag protected
    let title_diag = diags
        .iter()
        .find(|d| d.matched_text == "SAP BTP Integration Suite")
        .expect("missing title diag");
    assert_eq!(title_diag.line, 2);
    assert_eq!(
        title_diag.replacement_text.as_deref(),
        Some("SAP Integration Suite")
    );

    // Line 7: CAP first-mention, SAP Joule, SAP Alert Notification service for SAP BTP
    let cap_diag = diags
        .iter()
        .find(|d| d.matched_text == "CAP" && d.kind == "APPROVED_ABBR")
        .expect("missing CAP first-mention diag");
    assert_eq!(cap_diag.line, 7);
    assert_eq!(
        cap_diag.replacement_text.as_deref(),
        Some("SAP Cloud Application Programming Model (CAP)")
    );

    let joule_diag = diags
        .iter()
        .find(|d| d.matched_text == "SAP Joule")
        .expect("missing SAP Joule diag");
    assert_eq!(joule_diag.line, 7);
    assert_eq!(joule_diag.replacement_text.as_deref(), Some("Joule"));

    let ans_diag = diags
        .iter()
        .find(|d| d.matched_text == "SAP Alert Notification service for SAP BTP")
        .expect("missing ANS diag");
    assert_eq!(ans_diag.line, 7);
    assert_eq!(ans_diag.kind, "TRANCHE_RENAME");
    assert_eq!(
        ans_diag.replacement_text.as_deref(),
        Some("SAP alert notification service on SAP platform")
    );

    // Line 17: SAP CAP in prose flagged once; lines 9..=15 have zero diagnostics
    let sap_cap_diags: Vec<&NamingDiagnostic> = diags
        .iter()
        .filter(|d| d.matched_text == "SAP CAP")
        .collect();
    assert_eq!(sap_cap_diags.len(), 1);
    assert_eq!(sap_cap_diags[0].line, 17);
    assert_eq!(sap_cap_diags[0].replacement_text.as_deref(), Some("CAP"));

    assert!(diags.iter().all(|d| !(9..=15).contains(&d.line)));

    // Sorted by start_offset
    assert!(
        diags
            .windows(2)
            .all(|w| w[0].start_offset <= w[1].start_offset)
    );

    // Verify exact 15 camelCase JSON keys on NamingDiagnostic
    let json_val = serde_json::to_value(&diags[0]).unwrap();
    let obj = json_val.as_object().unwrap();
    assert_eq!(obj.len(), 15);
    for key in [
        "kind",
        "confidence",
        "matchedText",
        "replacementText",
        "firstMentionText",
        "canonicalName",
        "requestId",
        "brandUrl",
        "ruleSummary",
        "line",
        "column",
        "endLine",
        "endColumn",
        "startOffset",
        "endOffset",
    ] {
        assert!(obj.contains_key(key), "missing key {key}");
    }
}

#[test]
fn bundle_etag_caching_and_usage_guidance_truncation() {
    let long_guidance = "A".repeat(1500);
    let entry = NamingEntry {
        id: Some("e1".to_owned()),
        request_id: Some("7815".to_owned()),
        slug: Some("sap-cap".to_owned()),
        canonical_name: Some("SAP Cloud Application Programming Model".to_owned()),
        approved_abbreviation: Some("CAP".to_owned()),
        usage_guidance: Some(long_guidance),
        forbid_sap_prefix: true,
        is_in_local_bundle: true,
        ..Default::default()
    };

    let rules = vec![high_rule(
        "SAP CAP",
        "INCORRECT_TERM",
        "CAP",
        Some("SAP Cloud Application Programming Model"),
        false,
    )];

    let res1 = build_naming_bundle_from_entries(
        rules.clone(),
        std::slice::from_ref(&entry),
        "2026-12-19T00:00:00Z",
        None,
    );
    assert!(!res1.not_modified);
    assert!(res1.etag.starts_with("W/\"naming-"));
    assert!(res1.etag.ends_with('"'));
    // W/"naming-" (10) + 16 hex + '"' (1) = 27
    assert_eq!(res1.etag.len(), 27);
    assert_eq!(res1.rules_count, 1);
    assert_eq!(res1.entries_count, 1);
    assert_eq!(res1.rules.len(), 1);
    assert_eq!(res1.entries.len(), 1);
    assert_eq!(
        res1.entries[0].usage_guidance.as_deref().map(str::len),
        Some(1200)
    );

    // Matching client ETag -> notModified: true, empty arrays, counts preserved
    let res2 = build_naming_bundle(
        rules.clone(),
        vec![NamingBundleEntry::from(&entry)],
        "2026-12-19T00:00:00Z",
        Some(&res1.etag),
    );
    assert!(res2.not_modified);
    assert_eq!(res2.etag, res1.etag);
    assert_eq!(res2.rules_count, 1);
    assert_eq!(res2.entries_count, 1);
    assert!(res2.rules.is_empty());
    assert!(res2.entries.is_empty());

    // Mismatched client ETag -> full payload returned
    let res3 = build_naming_bundle(
        rules,
        vec![NamingBundleEntry::from(&entry)],
        "2026-12-19T00:00:00Z",
        Some("W/\"naming-0000000000000000\""),
    );
    assert!(!res3.not_modified);
    assert_eq!(res3.rules.len(), 1);
    assert_eq!(res3.entries.len(), 1);
}

#[test]
fn lookup_lexical_scoring_tiers_and_visibility_boundary() {
    let entries = vec![
        // Tier 100: exact canonical / abbr / requestId / slug
        NamingEntry {
            id: Some("1".to_owned()),
            request_id: Some("7815".to_owned()),
            slug: Some("alpha-exact".to_owned()),
            canonical_name: Some("Alpha".to_owned()),
            approved_abbreviation: Some("ALP".to_owned()),
            definition: Some("Top exact match".to_owned()),
            brand_url: Some("https://brand.sap.com/7815".to_owned()),
            ppms_number: Some("12345".to_owned()),
            usage_guidance: Some("Secret author guidance".to_owned()),
            usage_notes: Some("Internal notes".to_owned()),
            naming_history: Some("Renamed in 2025".to_owned()),
            incorrect_terms_raw: Some("SAP Alpha".to_owned()),
            translatable: Some("No".to_owned()),
            translation_note: Some("Never translate".to_owned()),
            on_price_list: Some(true),
            forbid_sap_prefix: true,
            forbid_abbreviation: false,
            requires_lowercase: false,
            mappings: vec![NamingTermMappingItem {
                term: "SAP Alpha".to_owned(),
                kind: "INCORRECT_TERM".to_owned(),
                replacement_text: Some("Alpha".to_owned()),
                first_mention_text: None,
                confidence: "HIGH".to_owned(),
                case_sensitive: false,
                rule_summary: None,
            }],
            ..Default::default()
        },
        // Tier 95: exact mapped term
        NamingEntry {
            id: Some("2".to_owned()),
            canonical_name: Some("Beta Service".to_owned()),
            mappings: vec![NamingTermMappingItem {
                term: "Alpha".to_owned(),
                kind: "DEPRECATED_NAME".to_owned(),
                replacement_text: Some("Beta Service".to_owned()),
                first_mention_text: None,
                confidence: "HIGH".to_owned(),
                case_sensitive: false,
                rule_summary: None,
            }],
            ..Default::default()
        },
        // Tier 85: canonical starts with query
        NamingEntry {
            id: Some("3".to_owned()),
            canonical_name: Some("Alpha Analytics Cloud".to_owned()),
            ..Default::default()
        },
        // Tier 80: mapped term substring
        NamingEntry {
            id: Some("4".to_owned()),
            canonical_name: Some("Gamma Core".to_owned()),
            mappings: vec![NamingTermMappingItem {
                term: "Old Alpha Engine".to_owned(),
                kind: "INCORRECT_TERM".to_owned(),
                replacement_text: Some("Gamma Core".to_owned()),
                first_mention_text: None,
                confidence: "HIGH".to_owned(),
                case_sensitive: false,
                rule_summary: None,
            }],
            ..Default::default()
        },
        // Tier 78: former-name substring
        NamingEntry {
            id: Some("5".to_owned()),
            canonical_name: Some("Delta Platform".to_owned()),
            formerly_known_as: vec!["Legacy Alpha Hub".to_owned()],
            ..Default::default()
        },
        // Tier 75: canonical substring (not starts-with)
        NamingEntry {
            id: Some("6".to_owned()),
            canonical_name: Some("SAP Enterprise Alpha Suite".to_owned()),
            ..Default::default()
        },
        // Tier 50: definition substring
        NamingEntry {
            id: Some("7".to_owned()),
            canonical_name: Some("Omega Tool".to_owned()),
            definition: Some("Integrates cleanly with alpha pipelines.".to_owned()),
            ..Default::default()
        },
    ];

    // Check all 7 lexical scoring tiers in exact descending order
    let hits = lookup_naming_terms(&entries, "alpha", 0, false);
    let summary: Vec<(&str, i32, &str)> = hits
        .iter()
        .map(|h| {
            (
                h.canonical_name.as_deref().unwrap_or(""),
                h.score,
                h.match_reason.as_str(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            ("Alpha", 100, "EXACT_CANONICAL"),
            ("Beta Service", 95, "MAPPED_DEPRECATED_NAME:Alpha"),
            ("Alpha Analytics Cloud", 85, "NAME_SUBSTRING"),
            ("Gamma Core", 80, "MAPPED_INCORRECT_TERM:Old Alpha Engine"),
            ("Delta Platform", 78, "FORMER_NAME_MATCH"),
            ("SAP Enterprise Alpha Suite", 75, "NAME_SUBSTRING"),
            ("Omega Tool", 50, "DEFINITION_MATCH"),
        ]
    );

    // Exact match by abbreviation, requestId, and slug all yield 100
    assert_eq!(lookup_naming_terms(&entries, "alp", 5, false)[0].score, 100);
    assert_eq!(
        lookup_naming_terms(&entries, "7815", 5, false)[0].score,
        100
    );
    assert_eq!(
        lookup_naming_terms(&entries, "alpha-exact", 5, false)[0].score,
        100
    );

    // Public projection MUST strictly omit all author-only keys from serialized JSON
    let pub_json = serde_json::to_value(&hits[0]).unwrap();
    let pub_obj = pub_json.as_object().unwrap();
    for secret_key in [
        "brandUrl",
        "ppmsNumber",
        "usageGuidance",
        "usageNotes",
        "namingHistory",
        "incorrectTermsRaw",
        "translatable",
        "translationNote",
        "onPriceList",
        "forbidSapPrefix",
        "forbidAbbreviation",
        "requiresLowercase",
        "mappings",
    ] {
        assert!(
            !pub_obj.contains_key(secret_key),
            "public projection leaked author field: {secret_key}"
        );
    }

    // Author projection includes all author fields + mappings
    let auth_hits = lookup_naming_terms(&entries, "alpha", 1, true);
    assert_eq!(auth_hits.len(), 1);
    let auth = &auth_hits[0];
    assert_eq!(
        auth.brand_url.as_deref(),
        Some("https://brand.sap.com/7815")
    );
    assert_eq!(auth.ppms_number.as_deref(), Some("12345"));
    assert_eq!(
        auth.usage_guidance.as_deref(),
        Some("Secret author guidance")
    );
    assert_eq!(auth.forbid_sap_prefix, Some(true));
    assert_eq!(auth.on_price_list, Some(true));
    assert_eq!(auth.mappings.as_ref().map(Vec::len), Some(1));

    // Limit clamping (0 -> 15, >50 -> 50) + empty query
    assert!(lookup_naming_terms(&entries, "   ", 10, false).is_empty());
    let many_entries: Vec<NamingEntry> = (0..80)
        .map(|i| NamingEntry {
            id: Some(format!("id-{i}")),
            canonical_name: Some(format!("SAP Tool {i:02}")),
            ..Default::default()
        })
        .collect();
    assert_eq!(
        lookup_naming_terms(&many_entries, "SAP Tool", 0, false).len(),
        15
    );
    assert_eq!(
        lookup_naming_terms(&many_entries, "SAP Tool", 200, false).len(),
        50
    );
    // Stable alphabetical tie-break on equal score (85)
    let tied = lookup_naming_terms(&many_entries, "SAP Tool", 3, false);
    assert_eq!(tied[0].canonical_name.as_deref(), Some("SAP Tool 00"));
    assert_eq!(tied[1].canonical_name.as_deref(), Some("SAP Tool 01"));
    assert_eq!(tied[2].canonical_name.as_deref(), Some("SAP Tool 02"));
}

#[test]
#[ignore = "benchmark — run with --ignored --nocapture"]
fn bench_audit_15kb_tutorial_against_500_rules() {
    let mut rules: Vec<NamingRule> = Vec::with_capacity(500);
    for i in 0..420 {
        rules.push(high_rule(
            &format!("SAP Legacy Product Edition {i}"),
            "DEPRECATED_NAME",
            &format!("SAP Modern Cloud Service {i}"),
            Some(&format!("SAP Modern Cloud Service {i}")),
            i % 5 == 0,
        ));
    }
    for i in 0..30 {
        rules.push(high_rule(
            &format!("SAP OldSvc{i}"),
            "INCORRECT_TERM",
            &format!("SAP NewSvc{i}"),
            Some(&format!("SAP NewSvc{i}")),
            false,
        ));
    }
    for i in 0..50 {
        rules.push(abbr_rule(
            &format!("AB{i:02}"),
            &format!("SAP Enterprise Abbreviation Service {i}"),
            &format!("5{i:03}"),
        ));
    }
    assert_eq!(rules.len(), 500);

    // Construct a realistic ~15 KB tutorial Markdown with frontmatter, prose, links, inline code, and fenced blocks
    let mut md = String::with_capacity(16_000);
    md.push_str(
        "---\ntitle: Build with SAP Legacy Product Edition 12\ndescription: Hands-on tutorial for SAP OldSvc3\nprimary_tag: software-product>sap-btp\nauthor_name: Developer Advocate\n---\n\n",
    );
    let step_template = concat!(
        "### Configure service integration\n\n",
        "In this step, open the cockpit and connect your application to SAP Legacy Product Edition 42 ",
        "and AB07 while reviewing [SAP OldSvc5](https://help.sap.com/docs/SAP-OldSvc5). ",
        "Avoid inline code like `SAP Legacy Product Edition 12` or URLs such as https://developers.sap.com/SAP-OldSvc3. ",
        "Verify that SAP Modern Cloud Service 100 runs cleanly across your subaccount.\n\n",
        "```json\n",
        "{\n  \"service\": \"SAP Legacy Product Edition 42\",\n  \"abbr\": \"AB07\"\n}\n",
        "```\n\n",
    );
    while md.len() < 15_000 {
        md.push_str(step_template);
    }

    let t_compile = Instant::now();
    let auditor = NamingAuditor::compile(rules);
    let compile_us = t_compile.elapsed().as_micros();

    // Warmup
    let diags = auditor.audit(&md);
    assert!(!diags.is_empty());

    let iterations = 100u32;
    let t_audit = Instant::now();
    let mut total_diags = 0usize;
    for _ in 0..iterations {
        total_diags += auditor.audit(&md).len();
    }
    let total_us = t_audit.elapsed().as_micros();
    let avg_us = total_us / u128::from(iterations);

    eprintln!(
        "tutorials-naming bench: markdown={} bytes, rules=500, diags={}, compile={} us, avg_audit={} us ({:.3} ms)",
        md.len(),
        total_diags / iterations as usize,
        compile_us,
        avg_us,
        avg_us as f64 / 1000.0,
    );
}
