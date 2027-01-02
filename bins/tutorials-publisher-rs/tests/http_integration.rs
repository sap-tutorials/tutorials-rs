use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use flate2::Compression;
use flate2::write::GzEncoder;
use http_body_util::BodyExt as _;
use sap_btp_env::SecretString;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Write as _;
use std::sync::Arc;
use tower::ServiceExt as _;
use tutorials_catalog_html::{
    ChannelDetailInput, ChannelTopicItem, ConceptInput, ConceptTutorialRef, TopicDetailInput,
    TopicTutorialItem,
};
use tutorials_images::GitHubAuth;
use tutorials_publish_db::{
    AppendBatchInput, BeginSessionInput, CommitSessionInput, FileEntry, InMemoryPublishStore,
    PublishConfig, PublishStore,
};
use tutorials_publisher_rs::auth::ApiKeyVerifier;
use tutorials_publisher_rs::binary_batch::{
    BINARY_BATCH_CONTENT_TYPE, BinaryBatchHeader, BinaryFileDescriptor, encode_binary_batch,
};
use tutorials_publisher_rs::build_router;
use tutorials_publisher_rs::handlers::AppState;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TEST_API_KEY: &str = "test-content-api-key-secret";

const TEST_SHELL_V1: &str = r#"<!doctype html><html data-page-kind=generic data-page-slug data-page-title=_shell><head><title>_shell</title><meta name=description content="Site default"><meta name=robots content="noindex, nofollow"><link rel=canonical href=https://developers.sap.com/_shell/><meta property=og:title content="_shell"><meta name=twitter:title content="_shell"><meta property=og:description content="Site default"><meta name=twitter:description content="Site default"><meta property=og:url content="https://developers.sap.com/_shell/"><script type=application/ld+json>{"@context":"https://schema.org","@type":"BreadcrumbList","itemListElement":[]}</script><link rel=stylesheet href=/css/app.v1.css></head><body><span class=embed-bar__title>_shell</span><!-- MAIN --><footer>v1</footer></body></html>"#;

const TEST_SHELL_V2: &str = r#"<!doctype html><html data-page-kind=generic data-page-slug data-page-title=_shell><head><title>_shell</title><meta name=description content="Site default"><meta name=robots content="noindex, nofollow"><link rel=canonical href=https://developers.sap.com/_shell/><meta property=og:title content="_shell"><meta name=twitter:title content="_shell"><meta property=og:description content="Site default"><meta name=twitter:description content="Site default"><meta property=og:url content="https://developers.sap.com/_shell/"><script type=application/ld+json>{"@context":"https://schema.org","@type":"BreadcrumbList","itemListElement":[]}</script><link rel=stylesheet href=/css/app.v2.css></head><body><span class=embed-bar__title>_shell</span><!-- MAIN --><footer>v2</footer></body></html>"#;

fn gzip(s: &str) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(s.as_bytes()).unwrap();
    enc.finish().unwrap()
}

fn test_state(
    store: Arc<InMemoryPublishStore>,
    api_key: Option<&str>,
    edge_urls: Vec<String>,
) -> AppState {
    sap_btp_env::ensure_rustls_ring_provider();
    AppState {
        store,
        auth: ApiKeyVerifier::from_static(api_key.map(SecretString::new)),
        concept_phase_delta: true,
        edge_invalidate_urls: edge_urls,
        http_client: reqwest::Client::new(),
        image_ingest_base_url: String::new(),
        github_auth: GitHubAuth::Anonymous,
        webhook_secret: None,
        github_raw_base_url: "https://raw.githubusercontent.com".into(),
        append_max_body_bytes: 100 * 1024 * 1024,
    }
}

async fn send_json(
    router: &axum::Router,
    method: Method,
    uri: &str,
    auth: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(a) = auth {
        builder = builder.header("authorization", a);
    }
    let req = builder
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
    (status, val)
}

#[tokio::test]
async fn auth_gates_missing_invalid_and_unconfigured_keys() {
    let store = Arc::new(InMemoryPublishStore::new(PublishConfig::default()));

    // Unconfigured key → 503
    let router_unconfigured = build_router(test_state(store.clone(), None, vec![]));
    let (status, _) = send_json(
        &router_unconfigured,
        Method::POST,
        "/content/publish/begin",
        Some(&format!("Bearer {TEST_API_KEY}")),
        json!({ "trigger": "test" }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // Configured key → 401 when missing/wrong, 200 on /health/ready
    let router = build_router(test_state(store, Some(TEST_API_KEY), vec![]));
    let (h_status, h_body) =
        send_json(&router, Method::GET, "/health/ready", None, json!({})).await;
    assert_eq!(h_status, StatusCode::OK);
    assert_eq!(h_body["status"], "ok");

    let (status, _) = send_json(
        &router,
        Method::POST,
        "/content/publish/begin",
        Some("Bearer wrong-key"),
        json!({ "trigger": "test" }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn full_lifecycle_concepts_body_hash_delta_recompose_and_edge_invalidation() {
    let edge_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/_edge/invalidate"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1..)
        .mount(&edge_server)
        .await;

    let store = Arc::new(InMemoryPublishStore::new(PublishConfig {
        delta_write: true,
        delta_read: true,
        delta_skip_carry_forward: false,
        ..PublishConfig::default()
    }));
    store.seed_shell(0, TEST_SHELL_V1).await;
    store.seed_concept_digest("digest-v1").await;
    store
        .seed_concepts(vec![
            ConceptInput {
                slug: "sap-cap".into(),
                name: "SAP CAP".into(),
                description: Some("Cloud Application Programming Model".into()),
                teaches: vec![ConceptTutorialRef {
                    slug: "cap-intro".into(),
                    title: "CAP Intro".into(),
                    experience_tag: Some("Beginner".into()),
                    step_count: Some(3),
                    description: None,
                }],
                ..ConceptInput::default()
            },
            ConceptInput {
                slug: "sap-hana".into(),
                name: "SAP HANA".into(),
                ..ConceptInput::default()
            },
        ])
        .await;
    store
        .seed_topics(vec![TopicDetailInput {
            slug: "cap".into(),
            label: "SAP CAP".into(),
            facet: "Programming Model".into(),
            tutorials: vec![TopicTutorialItem {
                href: "/tutorials/cap-intro/".into(),
                title: "CAP Intro".into(),
                is_new: true,
                level: Some("Beginner".into()),
            }],
            sm_tech_ids: vec!["73554900100800002142".into()],
            ..TopicDetailInput::default()
        }])
        .await;
    store
        .seed_channels(vec![ChannelDetailInput {
            slug: "sap-devs".into(),
            name: "SAP Developers".into(),
            url: Some("https://youtube.com/@sapdevs".into()),
            purpose: Some("Official videos".into()),
            owner_type: Some("SAP_Official".into()),
            topics: vec![ChannelTopicItem {
                slug: "cap".into(),
                label: "SAP CAP".into(),
                tutorial_count: 1,
                relevance: 90,
            }],
        }])
        .await;

    let router = build_router(test_state(
        store.clone(),
        Some(TEST_API_KEY),
        vec![format!("{}/_edge/invalidate", edge_server.uri())],
    ));
    let auth = format!("Bearer {TEST_API_KEY}");

    // ── Run 1: Initial full publish ──────────────────────────────────────
    let (s, begin1) = send_json(
        &router,
        Method::POST,
        "/content/publish/begin",
        Some(&auth),
        json!({ "trigger": "ci-full", "hugoVersion": "0.147.8", "expectedSlugCount": 2 }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let sid1 = begin1["sessionId"].as_str().unwrap().to_owned();

    // Concurrent begin must 409
    let (conflict_status, _) = send_json(
        &router,
        Method::POST,
        "/content/publish/begin",
        Some(&auth),
        json!({ "trigger": "concurrent" }),
    )
    .await;
    assert_eq!(conflict_status, StatusCode::CONFLICT);

    // Append JSON batch with a valid tutorial + a blocked -Contribution slug
    let (s, append1) = send_json(
        &router,
        Method::POST,
        "/content/publish/append",
        Some(&auth),
        json!({
            "sessionId": sid1,
            "files": {
                "cap-intro": BASE64.encode(gzip("<main><h1>CAP Intro</h1></main>")),
                "leak-tut": BASE64.encode(gzip("<main>leak</main>"))
            },
            "sources": {
                "cap-intro": BASE64.encode(gzip("# CAP Intro")),
                "leak-tut": BASE64.encode(gzip("# Leak"))
            },
            "sourceRepos": {
                "cap-intro": "sap-tutorials/btp-foundation",
                "leak-tut": "sap-tutorials/btp-foundation-Contribution"
            }
        }),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert_eq!(append1["slugsAccepted"], 1);
    assert_eq!(append1["blockedContributionSlugs"], json!(["leak-tut"]));

    // Render concepts, topics, channels
    let (s, rc1) = send_json(
        &router,
        Method::POST,
        "/content/publish/render-concepts",
        Some(&auth),
        json!({ "sessionId": sid1 }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(rc1["conceptsSeen"], 2);
    assert_eq!(rc1["conceptsChanged"], 2);
    assert_eq!(rc1["phaseSkipped"], false);
    let phase_token_1 = rc1["conceptPhaseToken"].as_str().unwrap().to_owned();

    let (s, rt1) = send_json(
        &router,
        Method::POST,
        "/content/publish/render-topics",
        Some(&auth),
        json!({ "sessionId": sid1 }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(rt1["topicsChanged"], 1);

    let (s, rch1) = send_json(
        &router,
        Method::POST,
        "/content/publish/render-channels",
        Some(&auth),
        json!({ "sessionId": sid1 }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(rch1["channelsChanged"], 1);

    // Commit + verify Option B ContentCurrent preserves bodyHash
    let (s, commit1) = send_json(
        &router,
        Method::POST,
        "/content/publish/commit",
        Some(&auth),
        json!({ "sessionId": sid1, "conceptPhaseToken": phase_token_1 }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(commit1["alreadyActive"], false);
    let cap_concept_blob = store.get_current_blob("concept-sap-cap").await.unwrap();
    assert!(cap_concept_blob.body_hash.is_some());

    // Idempotent re-commit returns alreadyActive: true
    let (s, recommit) = send_json(
        &router,
        Method::POST,
        "/content/publish/commit",
        Some(&auth),
        json!({ "sessionId": sid1 }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(recommit["alreadyActive"], true);

    // ── Run 2: Unchanged inputs → Level-1 phase skip ─────────────────────
    let (_, begin2) = send_json(
        &router,
        Method::POST,
        "/content/publish/begin",
        Some(&auth),
        json!({ "trigger": "ci-noop" }),
    )
    .await;
    let sid2 = begin2["sessionId"].as_str().unwrap().to_owned();
    let (s, rc2) = send_json(
        &router,
        Method::POST,
        "/content/publish/render-concepts",
        Some(&auth),
        json!({ "sessionId": sid2 }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(rc2["phaseSkipped"], true);
    assert_eq!(rc2["conceptsChanged"], 0);

    // Abort session 2 and verify lock is freed
    let (s, ab) = send_json(
        &router,
        Method::POST,
        "/content/publish/abort",
        Some(&auth),
        json!({ "sessionId": sid2, "reason": "test-abort" }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ab["aborted"], true);

    // ── Run 3: Digest changes (1 new concept), shell UNCHANGED → Level-2 bodyHash skip! ──
    store.seed_concept_digest("digest-v2").await;
    store
        .seed_concepts(vec![
            ConceptInput {
                slug: "sap-cap".into(),
                name: "SAP CAP".into(),
                description: Some("Cloud Application Programming Model".into()),
                teaches: vec![ConceptTutorialRef {
                    slug: "cap-intro".into(),
                    title: "CAP Intro".into(),
                    experience_tag: Some("Beginner".into()),
                    step_count: Some(3),
                    description: None,
                }],
                ..ConceptInput::default()
            },
            ConceptInput {
                slug: "sap-hana".into(),
                name: "SAP HANA".into(),
                ..ConceptInput::default()
            },
            ConceptInput {
                slug: "sap-btp".into(),
                name: "SAP BTP".into(),
                ..ConceptInput::default()
            },
        ])
        .await;

    let (_, begin3) = send_json(
        &router,
        Method::POST,
        "/content/publish/begin",
        Some(&auth),
        json!({ "trigger": "ci-delta" }),
    )
    .await;
    let sid3 = begin3["sessionId"].as_str().unwrap().to_owned();
    let (s, rc3) = send_json(
        &router,
        Method::POST,
        "/content/publish/render-concepts",
        Some(&auth),
        json!({ "sessionId": sid3 }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(rc3["phaseSkipped"], false);
    assert_eq!(rc3["conceptsSeen"], 3);
    assert_eq!(rc3["conceptsChanged"], 1);
    assert_eq!(rc3["conceptsSkipped"], 2);
    let tok3 = rc3["conceptPhaseToken"].as_str().unwrap().to_owned();
    let (s, _) = send_json(
        &router,
        Method::POST,
        "/content/publish/commit",
        Some(&auth),
        json!({ "sessionId": sid3, "conceptPhaseToken": tok3 }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // ── Run 4: Shell churn (v1 → v2 uploaded in open session!), concepts unchanged → conceptsRecomposed == 3 ──
    let (_, begin4) = send_json(
        &router,
        Method::POST,
        "/content/publish/begin",
        Some(&auth),
        json!({ "trigger": "ci-shell-churn" }),
    )
    .await;
    let sid4 = begin4["sessionId"].as_str().unwrap().to_owned();
    let (s, _) = send_json(
        &router,
        Method::POST,
        "/content/publish/append",
        Some(&auth),
        json!({
            "sessionId": sid4,
            "files": {
                "__shell__": BASE64.encode(gzip(TEST_SHELL_V2))
            }
        }),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let (s, rc4) = send_json(
        &router,
        Method::POST,
        "/content/publish/render-concepts",
        Some(&auth),
        json!({ "sessionId": sid4 }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(rc4["conceptsSeen"], 3);
    assert_eq!(rc4["conceptsChanged"], 3);
    assert_eq!(rc4["conceptsRecomposed"], 3);
    let _ = send_json(
        &router,
        Method::POST,
        "/content/publish/abort",
        Some(&auth),
        json!({ "sessionId": sid4 }),
    )
    .await;
}

#[tokio::test]
async fn binary_tpb1_batch_framing_end_to_end() {
    let store = Arc::new(InMemoryPublishStore::new(PublishConfig::default()));
    let router = build_router(test_state(store.clone(), Some(TEST_API_KEY), vec![]));
    let auth = format!("Bearer {TEST_API_KEY}");

    let (_, begin) = send_json(
        &router,
        Method::POST,
        "/content/publish/begin",
        Some(&auth),
        json!({ "trigger": "bin-test" }),
    )
    .await;
    let sid = begin["sessionId"].as_str().unwrap().to_owned();

    let gz_html = gzip("<main><h1>Binary Fast Path</h1></main>");
    let gz_src = gzip("# Binary Fast Path");
    let header = BinaryBatchHeader {
        session_id: sid.clone(),
        entries: vec![BinaryFileDescriptor {
            slug: "bin-slug".into(),
            html_len: gz_html.len(),
            source_len: gz_src.len(),
            source_commit: Some("abc123".into()),
            source_repo: Some("sap-tutorials/btp-foundation".into()),
            body_hash: None,
        }],
        metadata: HashMap::new(),
        body_texts: HashMap::from([("bin-slug".into(), "Binary Fast Path".into())]),
        branch_specs: HashMap::new(),
    };
    let frame = encode_binary_batch(&header, &[(&gz_html, Some(&gz_src))]).unwrap();

    let req = Request::builder()
        .method(Method::POST)
        .uri("/content/publish/append")
        .header("authorization", &auth)
        .header("content-type", BINARY_BATCH_CONTENT_TYPE)
        .body(Body::from(frame))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let append_json: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(append_json["slugsAccepted"], 1);
    assert_eq!(append_json["writtenSlugs"], json!(["bin-slug"]));

    let (s, commit) = send_json(
        &router,
        Method::POST,
        "/content/publish/commit",
        Some(&auth),
        json!({ "sessionId": sid }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(commit["fileCount"], 1);
    assert!(store.get_active_blob("bin-slug").await.is_some());
}

#[tokio::test]
async fn backfill_images_endpoint_extracts_from_html_and_uploads_binary() {
    let mock = MockServer::start().await;
    let png_bytes: &[u8] = b"\x89PNG\r\n\x1a\nfakepngbytes";

    Mock::given(method("GET"))
        .and(path("/img/arch.png"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/png")
                .set_body_bytes(png_bytes),
        )
        .mount(&mock)
        .await;

    Mock::given(method("POST"))
        .and(path("/content/image"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "action": "stored",
            "contentHash": "deadbeef"
        })))
        .mount(&mock)
        .await;

    let store = Arc::new(InMemoryPublishStore::new(PublishConfig::default()));
    let router = build_router(test_state(store, Some(TEST_API_KEY), vec![]));
    let auth = format!("Bearer {TEST_API_KEY}");

    let img_url = format!("{}/img/arch.png", mock.uri());
    let encoded = img_url.replace(':', "%3A").replace('/', "%2F");
    let html = format!(r#"<img src="/img-cdn?u={encoded}&amp;w=800">"#);

    let (s, res) = send_json(
        &router,
        Method::POST,
        "/content/images/backfill",
        Some(&auth),
        json!({
            "htmlBySlug": { "cap-intro": html },
            "targetIngestBaseUrl": mock.uri(),
            "concurrency": 4
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(res["total"], 1);
    assert_eq!(res["stored"], 1);
    assert_eq!(res["failed"], 0);
}

#[tokio::test]
async fn signed_github_webhook_fetches_parses_and_lints_targeted_tutorial() {
    sap_btp_env::ensure_rustls_ring_provider();
    let mock = MockServer::start().await;

    let sample_md = "---\ntitle: Webhook CAP Tutorial\ndescription: Fast server-side parse\nparser: v2\ntags:\n  - tutorial>beginner\n---\n\n### Initialize project {time=5m}\n\nClick :ui[Create]{type=button} and press :kbd[Mod+S].\n\n[BRANCH_BEGIN group=\"db\" key=\"hana\" label=\"HANA Cloud\" condition=\"profile.db == 'hana'\"]\n### Configure HANA Cloud\n\nBind HANA.\n[BRANCH_END]\n\n### Verify\n\nDone!\n[VALIDATE_1]\n";
    let sample_vr = "[VALIDATE_1]\n###Rule\nsingle-choice\n###Question\nReady?\n###Match\n[x] Yes\n[ ] No\n[VALIDATE_1]\n";

    Mock::given(method("GET"))
        .and(path(
            "/sap-tutorials/btp-foundation/main/tutorials/cap-webhook/cap-webhook.md",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_string(sample_md))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/sap-tutorials/btp-foundation/main/tutorials/cap-webhook/rules.vr",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_string(sample_vr))
        .mount(&mock)
        .await;

    let store = Arc::new(InMemoryPublishStore::new(PublishConfig {
        delta_write: true,
        delta_read: true,
        delta_skip_carry_forward: true,
        ..PublishConfig::default()
    }));
    // Seed an active prior manifest (v1) with __shell__, pipeline_token, and concept_phase_token
    // so we verify zero-Hugo webhook commits preserve both tokens instead of blanking them to NULL (#3595).
    let s0 = store
        .begin_session(BeginSessionInput::default())
        .await
        .unwrap();
    store
        .append_batch(AppendBatchInput {
            session_id: s0.session_id.clone(),
            files: vec![FileEntry {
                slug: "__shell__".into(),
                gzipped_html: gzip(TEST_SHELL_V1),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .commit_session(CommitSessionInput {
            session_id: s0.session_id,
            allow_revert_slugs: vec![],
            pipeline_token: Some("584a29b3e000".into()),
            concept_phase_token: Some("concept-tok-v1".into()),
        })
        .await
        .unwrap();
    let mut state = test_state(store.clone(), Some(TEST_API_KEY), vec![]);
    state.webhook_secret = Some(SecretString::new("whsec_test_123"));
    state.github_raw_base_url = mock.uri();
    let router = build_router(state);

    let payload = serde_json::to_vec(&json!({
        "event_type": "tutorial-updated",
        "client_payload": {
            "repository": "sap-tutorials/btp-foundation",
            "ref": "refs/heads/main",
            "sha": "abc12345",
            "actor": "jung-thomas",
            "environment": "prod",
            "slug": "cap-webhook"
        }
    }))
    .unwrap();
    let sig = tutorials_webhook::compute_github_signature_256("whsec_test_123", &payload);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/content/webhook/tutorial-updated")
        .header("content-type", "application/json")
        .header("x-hub-signature-256", sig)
        .body(Body::from(payload))
        .unwrap();

    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(val["mode"], "slug-targeted");
    assert_eq!(val["publishedVersion"], 2);
    assert_eq!(val["processed"].as_array().unwrap().len(), 1);
    assert_eq!(val["processed"][0]["slug"], "cap-webhook");
    assert_eq!(val["processed"][0]["title"], "Webhook CAP Tutorial");
    assert_eq!(val["processed"][0]["stepCount"], 2);
    assert_eq!(val["processed"][0]["hasBranchSpecs"], true);
    assert_eq!(val["processed"][0]["hasRulesVr"], true);
    assert_eq!(val["processed"][0]["renderedZeroHugo"], true);
    assert!(val["failed"].as_array().unwrap().is_empty());

    // Verify pipeline_token and concept_phase_token were preserved across the zero-Hugo webhook commit!
    let after_tokens = store.load_prior_manifest_tokens().await.unwrap();
    assert_eq!(after_tokens.active_version, Some(2));
    assert_eq!(after_tokens.pipeline_token.as_deref(), Some("584a29b3e000"));
    assert_eq!(
        after_tokens.concept_phase_token.as_deref(),
        Some("concept-tok-v1")
    );

    // Verify the zero-Hugo rendered HTML BLOB was committed to ContentCurrent!
    let committed_blob = store.get_current_blob("cap-webhook").await.unwrap();
    let raw_html = tutorials_publish_db::gunzip_bytes(&committed_blob.gzipped_html).unwrap();
    let html = String::from_utf8(raw_html).unwrap();
    assert!(html.contains(r#"<main class="tutorial-main op-twocol">"#));
    assert!(html.contains(r#"<div id="step-1" class="tutorial-step" data-step="1""#));
    assert!(
        html.contains(r#"<span class="tut-ui tut-ui--button" data-ui-type="button">Create</span>"#)
    );
    assert!(html.contains(r#"https://developers.sap.com/tutorials/cap-webhook/"#));

    // Verify ContentPublishRuns + ContentPublishRunLogs were recorded for Admin-UI & SAGE!
    let monitor_runs = store.publish_monitor_runs().await;
    assert_eq!(monitor_runs.len(), 1);
    assert_eq!(monitor_runs[0].github_run_id, "webhook-v2");
    assert_eq!(monitor_runs[0].status, "SUCCESS");
    assert_eq!(monitor_runs[0].channel, "prod");
    assert_eq!(monitor_runs[0].trigger_source, "rust-webhook");
    assert_eq!(monitor_runs[0].manifest_version, Some(2));
    assert_eq!(monitor_runs[0].slugs, vec!["cap-webhook".to_owned()]);
    assert!(!monitor_runs[0].logs.is_empty());
}

#[tokio::test]
async fn webhook_enforces_owner_catalog_default_branch_case_insensitive_contribution_and_replay_cache()
 {
    sap_btp_env::ensure_rustls_ring_provider();
    let mock = MockServer::start().await;
    let sample_md = "---\ntitle: Owned Tutorial\ndescription: Desc\nparser: v2\ntags:\n  - tutorial>beginner\n---\n\n### Step 1\n\nBody.\n";

    Mock::given(method("GET"))
        .and(path(
            "/sap-tutorials/Tutorials/master/tutorials/owned-tut/owned-tut.md",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_string(sample_md))
        .expect(1)
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/sap-tutorials/Tutorials/master/tutorials/owned-tut/rules.vr",
        ))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/sap-tutorials/Tutorials-Contribution/master/tutorials/owned-tut/rules.vr",
        ))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&mock)
        .await;

    let store = Arc::new(InMemoryPublishStore::new(PublishConfig {
        delta_write: true,
        delta_read: true,
        delta_skip_carry_forward: true,
        ..PublishConfig::default()
    }));
    store.seed_shell(1, TEST_SHELL_V1).await;
    store
        .seed_repo_catalog(vec![tutorials_publish_db::RepoCatalogEntry {
            slug: "owned-tut".into(),
            owner: Some("sap-tutorials".into()),
            repo: "Tutorials".into(),
            branch: Some("master".into()),
        }])
        .await;

    let mut state = test_state(store.clone(), Some(TEST_API_KEY), vec![]);
    state.webhook_secret = Some(SecretString::new("whsec_guard_test"));
    state.github_raw_base_url = mock.uri();
    let router = build_router(state);

    let send_dispatch = |router: axum::Router, delivery_id: &'static str, body_val: Value| async move {
        let payload = serde_json::to_vec(&body_val).unwrap();
        let sig = tutorials_webhook::compute_github_signature_256("whsec_guard_test", &payload);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/content/webhook/tutorial-updated")
            .header("content-type", "application/json")
            .header("x-hub-signature-256", sig)
            .header("x-github-delivery", delivery_id)
            .body(Body::from(payload))
            .unwrap();
        router.oneshot(req).await.unwrap()
    };

    // 1. Foreign GitHub owner -> 403 Forbidden (0 upstream HTTP calls)
    let r_foreign = send_dispatch(
        router.clone(),
        "deliv-1",
        json!({
            "event_type": "tutorial-updated",
            "client_payload": {
                "repository": "evil-org/Tutorials",
                "ref": "refs/heads/master",
                "sha": "1111111",
                "actor": "attacker",
                "environment": "prod",
                "slug": "owned-tut"
            }
        }),
    )
    .await;
    assert_eq!(r_foreign.status(), StatusCode::FORBIDDEN);

    // 2. Non-default branch on prod -> 403 Forbidden
    let r_branch = send_dispatch(
        router.clone(),
        "deliv-2",
        json!({
            "event_type": "tutorial-updated",
            "client_payload": {
                "repository": "sap-tutorials/Tutorials",
                "ref": "refs/heads/feature/unmerged",
                "sha": "2222222",
                "actor": "author",
                "environment": "prod",
                "slug": "owned-tut"
            }
        }),
    )
    .await;
    assert_eq!(r_branch.status(), StatusCode::FORBIDDEN);

    // 3. Case-variant `-CONTRIBUTION` repo on prod -> 403 Forbidden
    let r_contrib = send_dispatch(
        router.clone(),
        "deliv-3",
        json!({
            "event_type": "tutorial-updated",
            "client_payload": {
                "repository": "sap-tutorials/Tutorials-CONTRIBUTION",
                "ref": "refs/heads/master",
                "sha": "3333333",
                "actor": "author",
                "environment": "prod",
                "slug": "owned-tut"
            }
        }),
    )
    .await;
    assert_eq!(r_contrib.status(), StatusCode::FORBIDDEN);

    // 4. Cross-repo spoofing: `sap-tutorials/btp-foundation` attempting to overwrite slug owned by `Tutorials` -> 403 Forbidden
    let r_cross_repo = send_dispatch(
        router.clone(),
        "deliv-4",
        json!({
            "event_type": "tutorial-updated",
            "client_payload": {
                "repository": "sap-tutorials/btp-foundation",
                "ref": "refs/heads/main",
                "sha": "4444444",
                "actor": "author",
                "environment": "prod",
                "slug": "owned-tut"
            }
        }),
    )
    .await;
    assert_eq!(r_cross_repo.status(), StatusCode::FORBIDDEN);
    assert!(mock.received_requests().await.unwrap().is_empty());

    // 5. Legitimate owner + default branch succeeds once, then replayed delivery ID -> 409 Conflict!
    let good_payload = json!({
        "event_type": "tutorial-updated",
        "client_payload": {
            "repository": "sap-tutorials/Tutorials",
            "ref": "refs/heads/master",
            "sha": "5555555",
            "actor": "jung-thomas",
            "environment": "prod",
            "slug": "owned-tut"
        }
    });
    let r_ok = send_dispatch(router.clone(), "deliv-5", good_payload.clone()).await;
    assert_eq!(r_ok.status(), StatusCode::OK);

    let r_replay_id = send_dispatch(router.clone(), "deliv-5", good_payload.clone()).await;
    assert_eq!(r_replay_id.status(), StatusCode::CONFLICT);

    // Replaying identical HMAC-signed body with a brand-new X-GitHub-Delivery ALSO rejected!
    let r_replay_sig = send_dispatch(router.clone(), "deliv-6", good_payload).await;
    assert_eq!(r_replay_sig.status(), StatusCode::CONFLICT);

    // 6. Direct `/content/publish/append` ALSO blocks case-variant `-CONTRIBUTION` in public namespace!
    let (_, begin_val) = send_json(
        &router,
        Method::POST,
        "/content/publish/begin",
        Some(&format!("Bearer {TEST_API_KEY}")),
        json!({ "trigger": "ci", "expectedSlugCount": 1 }),
    )
    .await;
    let sid = begin_val["sessionId"].as_str().unwrap();
    let gz_b64 = base64::engine::general_purpose::STANDARD.encode(gzip("<h1>QA leak</h1>"));
    let (s_app, app_val) = send_json(
        &router,
        Method::POST,
        "/content/publish/append",
        Some(&format!("Bearer {TEST_API_KEY}")),
        json!({
            "sessionId": sid,
            "files": { "qa-leak-slug": gz_b64 },
            "sourceRepos": { "qa-leak-slug": "sap-tutorials/btp-foundation-CONTRIBUTION" }
        }),
    )
    .await;
    assert_eq!(s_app, StatusCode::ACCEPTED);
    assert_eq!(app_val["blockedContributionSlugs"], json!(["qa-leak-slug"]));
    assert_eq!(app_val["writtenSlugs"], json!([]));
}

#[tokio::test]
async fn med_14_and_trs_05_pre_body_auth_never_polls_unauthenticated_stream_and_preview_escapes_script()
 {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let store = Arc::new(InMemoryPublishStore::default());
    let router = build_router(test_state(store, Some(TEST_API_KEY), vec![]));

    // MED-14: Unauthenticated 60 MiB declared payload on `/content/publish/append`,
    // `/content/preview/render`, and `/content/webhook/tutorial-updated` MUST return 401
    // immediately with ZERO polls on the request body stream!
    for uri in [
        "/content/publish/append",
        "/content/preview/render",
        "/content/webhook/tutorial-updated",
    ] {
        let polls = Arc::new(AtomicUsize::new(0));
        let polls_clone = Arc::clone(&polls);
        let counting_stream = futures::stream::poll_fn(move |_cx| {
            polls_clone.fetch_add(1, Ordering::SeqCst);
            std::task::Poll::Ready(Some(Ok::<_, std::io::Error>(
                axum::body::Bytes::from_static(b"{}"),
            )))
        });

        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("content-type", "application/json")
            .header("content-length", (60 * 1024 * 1024).to_string())
            .body(Body::from_stream(counting_stream))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "expected pre-body 401 on {uri}"
        );
        assert_eq!(
            polls.load(Ordering::SeqCst),
            0,
            "unauthenticated request to {uri} must NEVER poll the body stream"
        );
    }

    // TRS-05: `/content/preview/render` escapes mixed-case `</ScRiPt>` / `<!--` and round-trips losslessly
    let malicious_vr = concat!(
        "[VALIDATE_1]\n###Rule\nsingle-choice\n###Question\n",
        "x</SCRIPT><img src=x onerror=alert(1)> </ScRiPt > <!--<script>\n",
        "###Match\n[x] A\n[ ] B\n[VALIDATE_1]\n"
    );
    let req_preview = Request::builder()
        .method(Method::POST)
        .uri("/content/preview/render")
        .header("authorization", format!("Bearer {TEST_API_KEY}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "markdown": "---\ntitle: Preview\nparser: v2\n---\n\n### Step 1\n\nBody.\n[VALIDATE_1]\n",
                "rulesVr": malicious_vr
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp_preview = router.oneshot(req_preview).await.unwrap();
    assert_eq!(resp_preview.status(), StatusCode::OK);
    let html_bytes = resp_preview.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(html_bytes.to_vec()).unwrap();
    assert!(!html.contains("</SCRIPT>"));
    assert!(!html.contains("</ScRiPt"));
    assert!(!html.contains("<img src=x onerror=alert(1)>"));

    let open_marker = r#"<script id="rules-vr-source" type="application/json">"#;
    let start = html.find(open_marker).expect("rules-vr-source") + open_marker.len();
    let end = html[start..].find("</script>").expect("closing tag") + start;
    let payload = &html[start..end];
    assert!(!payload.contains('<') && !payload.contains('>'));
    let decoded: String = serde_json::from_str(payload).unwrap();
    assert_eq!(decoded, malicious_vr);
}

#[tokio::test]
async fn health_ready_reports_build_provenance_and_webhook_render_guard_fails_closed() {
    let store = Arc::new(InMemoryPublishStore::default());
    let s0 = store
        .begin_session(BeginSessionInput {
            trigger: "seed-shell".into(),
            hugo_version: Some("0.145.0".into()),
            expected_slug_count: 1,
            initiator: "test".into(),
        })
        .await
        .unwrap();
    store
        .append_batch(AppendBatchInput {
            session_id: s0.session_id.clone(),
            files: vec![FileEntry {
                slug: "__shell__".into(),
                gzipped_html: gzip(TEST_SHELL_V1),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .unwrap();
    store
        .commit_session(CommitSessionInput {
            session_id: s0.session_id,
            allow_revert_slugs: vec![],
            pipeline_token: None,
            concept_phase_token: None,
        })
        .await
        .unwrap();

    let mock = MockServer::start().await;
    let future_directive_md = "\
---
parser: v2
title: Future Directive Tutorial
primary_tag: tutorial>tutorial
tags:
  - tutorial>beginner
time: 5
author_name: Jane Doe
author_profile: https://github.com/janedoe
---

# Future Directive Tutorial
<!-- description --> Uses a brand-new container directive not yet ported to tutorials-rs.

---

### Step 1 {time=5m}

:::future-widget{mode=\"live\"}
Hello from a future directive.
:::
";
    Mock::given(method("GET"))
        .and(path(
            "/sap-tutorials/meta-tutorials/main/tutorials/future-directive/future-directive.md",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_string(future_directive_md))
        .mount(&mock)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/sap-tutorials/meta-tutorials/main/tutorials/future-directive/rules.vr",
        ))
        .respond_with(ResponseTemplate::new(404))
        .mount(&mock)
        .await;

    let mut state = test_state(store.clone(), Some(TEST_API_KEY), vec![]);
    state.github_raw_base_url = mock.uri();
    let router = build_router(state);

    // 1. /health/ready exposes build provenance fields
    let health_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/health/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health_json: Value =
        serde_json::from_slice(&health_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(health_json["status"], "ok");
    assert!(
        health_json["version"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        health_json["releaseTag"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        health_json["buildSha"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        health_json["directiveCount"]
            .as_u64()
            .is_some_and(|n| n >= 20)
    );

    // 2. Webhook refuses zero-Hugo publish when an unexpanded block directive survives rendering
    let payload = serde_json::to_vec(&json!({
        "event_type": "tutorial-updated",
        "client_payload": {
            "repository": "sap-tutorials/meta-tutorials",
            "ref": "refs/heads/main",
            "sha": "deadbeef",
            "actor": "jung-thomas",
            "environment": "prod",
            "slug": "future-directive"
        }
    }))
    .unwrap();
    let resp = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/content/webhook/tutorial-updated")
                .header("authorization", format!("Bearer {TEST_API_KEY}"))
                .header("content-type", "application/json")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let val: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(
        val["publishedVersion"].is_null(),
        "render guard must refuse committing broken HTML to HANA: {val}"
    );
    assert_eq!(val["failed"].as_array().unwrap().len(), 1);
    assert_eq!(val["failed"][0]["stage"], "render-guard");
    assert!(
        val["failed"][0]["error"]
            .as_str()
            .unwrap()
            .contains(":::future-widget")
    );
    // Manifest must remain at v1 (nothing committed for future-directive)
    assert!(store.get_current_blob("future-directive").await.is_none());
}
