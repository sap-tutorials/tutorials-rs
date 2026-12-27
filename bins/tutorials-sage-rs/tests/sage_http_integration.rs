use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt as _;
use sap_btp_xssec::{AuthProvider, AuthenticatedPrincipal};
use serde_json::{Value, json};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tower::ServiceExt as _;
use tutorials_naming::{NamingEntry, NamingRule};
use tutorials_sage_db::{
    InMemorySageStore, PublishMonitorLogEntry, PublishMonitorRunDto, SageReleaseRecord,
    SeedAuthorUser, SeedTutorial, TagRow,
};
use tutorials_sage_rs::auth::SageJwtBackend;
use tutorials_sage_rs::build_router;
use tutorials_sage_rs::handlers::SageAppState;
use tutorials_sage_rs::preview::{NativePreviewRenderer, PreviewGate};

struct TestJwtBackend {
    principals: Vec<(String, AuthenticatedPrincipal)>,
}

impl SageJwtBackend for TestJwtBackend {
    fn verify_bearer<'a>(
        &'a self,
        raw_token: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<AuthenticatedPrincipal, String>> + Send + 'a>> {
        let found = self
            .principals
            .iter()
            .find(|(t, _)| t == raw_token)
            .map(|(_, p)| p.clone());
        Box::pin(async move { found.ok_or_else(|| "invalid token".into()) })
    }
}

fn author_principal(origin: &str, sap_id: &str, scopes: Vec<&str>) -> AuthenticatedPrincipal {
    AuthenticatedPrincipal {
        provider: AuthProvider::Xsuaa,
        subject: format!("uuid-sub-{sap_id}"),
        user_uuid: Some(sap_id.into()),
        user_name: Some("author@sap.com".into()),
        email: Some("author@sap.com".into()),
        given_name: Some("Author".into()),
        family_name: Some("User".into()),
        origin: Some(origin.into()),
        zone_uuid: Some("zone-1".into()),
        client_id: Some("sage-client".into()),
        issuer: "https://xsuaa.example.com".into(),
        scopes: scopes.into_iter().map(ToOwned::to_owned).collect(),
        xsappname: Some("tutorials".into()),
    }
}

fn build_test_app(max_concurrent: usize, queue_timeout_ms: u64) -> axum::Router {
    let store = Arc::new(InMemorySageStore::new());
    store.add_user(SeedAuthorUser {
        id: "u-author".into(),
        sap_id: Some("I809764".into()),
        email: Some("author@sap.com".into()),
        display_name: Some("Thomas Jung".into()),
        ..Default::default()
    });
    store.add_tutorial(SeedTutorial {
        id: "tut-1".into(),
        slug: "cap-intro".into(),
        title: "Build a CAP App".into(),
        status: Some("ACTIVE".into()),
        primary_tag: Some("software-product>sap-btp".into()),
        repository_name: Some("sap-tutorials/btp-foundation".into()),
        reviewed_date: Some("2026-10-01T00:00:00Z".into()),
        notification_date: None,
        notification_number: 2,
        has_meta: true,
    });
    store.add_ownership("u-author", "tut-1", 1);
    store.add_tag(TagRow {
        id: "tag-1".into(),
        name: Some("software-product>sap-btp".into()),
        label: Some("SAP BTP".into()),
        title_path: Some("Software Product : SAP BTP".into()),
        semaphore_id: Some("73554900100800002142".into()),
    });
    store.add_naming_entry(NamingEntry {
        id: Some("ne-1".into()),
        request_id: Some("REQ-BTP".into()),
        slug: Some("sap-btp".into()),
        canonical_name: Some("SAP Business Technology Platform".into()),
        approved_abbreviation: Some("SAP BTP".into()),
        definition: Some("SAP's unified platform".into()),
        formerly_known_as: vec!["SAP Cloud Platform".into()],
        is_in_local_bundle: true,
        ..Default::default()
    });
    store.add_naming_rule(NamingRule {
        request_id: Some("REQ-BTP".into()),
        canonical_name: Some("SAP Business Technology Platform".into()),
        brand_url: Some("https://brand.sap.com/btp".into()),
        term: "SAP Cloud Platform".into(),
        kind: "DEPRECATED_NAME".into(),
        replacement_text: Some("SAP Business Technology Platform".into()),
        first_mention_text: Some("SAP Business Technology Platform (SAP BTP)".into()),
        confidence: "HIGH".into(),
        case_sensitive: false,
        rule_summary: Some("Use SAP Business Technology Platform".into()),
    });
    store.add_publish_run_dto(PublishMonitorRunDto {
        id: "run-db-1".into(),
        github_run_id: Some("998877".into()),
        channel: "qa".into(),
        status: "SUCCEEDED".into(),
        phase: Some("commit".into()),
        progress_pct: 100,
        slug: Some("cap-intro".into()),
        slugs: vec!["cap-intro".into()],
        initiated_by: Some("I809764".into()),
        ..Default::default()
    });
    store.add_publish_log(
        "run-db-1",
        PublishMonitorLogEntry {
            id: "log-1".into(),
            seq: 1,
            timestamp: Some("2026-12-19T10:00:00Z".into()),
            phase: Some("commit".into()),
            level: "INFO".into(),
            slug: Some("cap-intro".into()),
            message: "Committed version 42".into(),
            details: None,
        },
    );
    store.add_sage_release(
        SageReleaseRecord {
            version: "2.0.0".into(),
            title: Some("SAGE 2.0.0".into()),
            release_notes: "Required baseline".into(),
            published_at: Some("2026-11-15T00:00:00Z".into()),
            is_required: true,
            is_latest: false,
            has_asset: true,
            ..Default::default()
        },
        Some(b"PK\x03\x04base200".to_vec()),
    );
    store.add_sage_release(
        SageReleaseRecord {
            version: "2.1.0".into(),
            title: Some("SAGE 2.1.0".into()),
            release_notes: "Faster Rust backend".into(),
            published_at: Some("2026-12-01T00:00:00Z".into()),
            is_required: false,
            is_latest: true,
            filename: Some("sage-2.1.0.vsix".into()),
            byte_size: Some(12),
            content_hash: Some("abcdef123456".into()),
            mime_type: Some("application/octet-stream".into()),
            has_asset: true,
            ..Default::default()
        },
        Some(b"PK\x03\x04fakevsix".to_vec()),
    );

    let jwt = Arc::new(TestJwtBackend {
        principals: vec![
            (
                "author-jwt".into(),
                author_principal("sap.default", "I809764", vec!["tutorials.Tutorial.Author"]),
            ),
            (
                "social-jwt".into(),
                author_principal("sap.ids", "I809764", vec!["tutorials.Tutorial.Author"]),
            ),
            (
                "no-role-jwt".into(),
                author_principal("sap.default", "I809764", vec!["openid"]),
            ),
        ],
    });

    let state = SageAppState::new(
        store,
        Some(jwt),
        None,
        PreviewGate::new(max_concurrent, queue_timeout_ms, 50 * 1024 * 1024),
        Arc::new(NativePreviewRenderer::standalone()),
        "com.sap.developers.ims",
    );
    build_router(state)
}

async fn send(
    router: &axum::Router,
    method: Method,
    uri: &str,
    auth: Option<&str>,
    sage_ver: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(a) = auth {
        builder = builder.header("authorization", a);
    }
    if let Some(v) = sage_ver {
        builder = builder.header("x-sage-version", v);
    }
    let req = if let Some(b) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&b).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, bytes)
}

#[tokio::test]
async fn version_gate_426_healthz_version_and_vsix_download() {
    let router = build_test_app(4, 10_000);

    // /healthz and /api/sage/version are anonymous and exempt from 426 even with old X-Sage-Version
    let (s, _, bytes) = send(&router, Method::GET, "/healthz", None, Some("1.0.0"), None).await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v, json!({ "status": "ok", "channel": "sage" }));

    let (s, hdrs, bytes) = send(
        &router,
        Method::GET,
        "/api/sage/version?current=1.5.0",
        None,
        Some("1.5.0"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(hdrs.get("cache-control").unwrap(), "no-store");
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["latestVersion"], "2.1.0");
    assert_eq!(v["updateRequired"], true);

    // Old X-Sage-Version on /author/* → 426 Upgrade Required!
    let (s, _, _) = send(
        &router,
        Method::GET,
        "/author/Tags",
        Some("Bearer author-jwt"),
        Some("1.9.9"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::UPGRADE_REQUIRED);

    // Release download is exempt from 426 (so old SAGE can self-upgrade!), requires SAP-default author
    let (s, hdrs, bytes) = send(
        &router,
        Method::GET,
        "/api/sage/releases/latest/download",
        Some("Bearer author-jwt"),
        Some("1.0.0"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(bytes, b"PK\x03\x04fakevsix");
    assert_eq!(hdrs.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(hdrs.get("x-sage-content-hash").unwrap(), "abcdef123456");

    // Non-sap.default principal → 403
    let (s, _, _) = send(
        &router,
        Method::GET,
        "/author/Tags",
        Some("Bearer social-jwt"),
        Some("2.1.0"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Missing Tutorial.Author role → 403
    let (s, _, _) = send(
        &router,
        Method::GET,
        "/author/Tags",
        Some("Bearer no-role-jwt"),
        Some("2.1.0"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn author_odata_naming_audit_bundle_etag_rules_vr_and_publish_monitor() {
    let router = build_test_app(4, 10_000);
    let auth = Some("Bearer author-jwt");
    let ver = Some("2.1.0");

    // Owned tutorials + Tags
    let (s, _, bytes) = send(
        &router,
        Method::GET,
        "/author/MyOwnedTutorials",
        auth,
        ver,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["value"].as_array().unwrap().len(), 1);
    assert_eq!(v["value"][0]["slug"], "cap-intro");

    // Both bare and AuthorSageService.-qualified actions work
    let (s, _, bytes) = send(
        &router,
        Method::POST,
        "/author/AuthorSageService.isSlugAvailable",
        auth,
        ver,
        Some(json!({ "slug": "CAP-INTRO" })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["value"], false);

    // Naming bundle + ETag notModified: true
    let (s, _, bytes) = send(
        &router,
        Method::GET,
        "/author/getNamingBundle(etag='')",
        auth,
        ver,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let b1: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(b1["notModified"], false);
    assert_eq!(b1["rulesCount"], 1);
    let etag = b1["etag"].as_str().unwrap();

    let (s, _, bytes) = send(
        &router,
        Method::GET,
        &format!("/author/getNamingBundle(etag='{etag}')"),
        auth,
        ver,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let b2: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(b2["notModified"], true);
    assert!(b2["rules"].as_array().unwrap().is_empty());

    // aho-corasick auditMarkdownNaming (ignores fenced code, flags prose!)
    let (s, _, bytes) = send(
        &router,
        Method::POST,
        "/author/auditMarkdownNaming",
        auth,
        ver,
        Some(json!({
            "markdown": "Deploy to SAP Cloud Platform.\n```\nSAP Cloud Platform\n```"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    let diags = v["value"].as_array().unwrap();
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0]["matchedText"], "SAP Cloud Platform");
    assert_eq!(
        diags[0]["replacementText"],
        "SAP Business Technology Platform"
    );

    // rules.vr save → hydrate round-trip
    let raw_vr = "[VALIDATE_1]\n###Rule\nsingle-choice\n\n###Question\nWhat is CAP?\n\n###Match\n[x] Cloud Application Programming Model\n[ ] Coffee App\n[VALIDATE_1]\n";
    let (s, _, bytes) = send(
        &router,
        Method::POST,
        "/author/saveRulesVrAnswers",
        auth,
        ver,
        Some(json!({ "slug": "cap-intro", "rulesVrContent": raw_vr })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let saved: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(saved["hadCleartextAnswers"], true);
    assert_eq!(saved["savedValidationRules"], 1);
    let sanitized = saved["sanitizedContent"].as_str().unwrap();
    assert!(sanitized.contains("# @ims-stage: "));
    assert!(!sanitized.contains("[x]"));

    let (s, _, bytes) = send(
        &router,
        Method::POST,
        "/author/hydrateRulesVr",
        auth,
        ver,
        Some(json!({ "slug": "cap-intro", "rulesVrContent": sanitized })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let hydrated: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(hydrated["foundRules"], 1);
    assert!(
        hydrated["hydratedContent"]
            .as_str()
            .unwrap()
            .contains("[x] Cloud Application Programming Model")
    );

    // Publish Monitor runs & run detail by GitHub run ID
    let (s, _, bytes) = send(
        &router,
        Method::GET,
        "/author/getPublishMonitorRuns(scope='mine',channel='qa',limit=10)",
        auth,
        ver,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let pm: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(pm["runs"].as_array().unwrap().len(), 1);

    let (s, _, bytes) = send(
        &router,
        Method::GET,
        "/author/getPublishMonitorRunDetail(runId='998877')",
        auth,
        ver,
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let detail: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(detail["logs"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn preview_render_allows_raster_data_url_blocks_svg_data_url_and_renders_rules_vr() {
    let router = build_test_app(2, 5_000);
    let md = "---\ntitle: My Preview\nparser: v2\n---\n\n### First Step {time=3m}\n\nClick :ui[Save]{type=button}.\n\n![ok](data:image/png;base64,iVBORw0KGgo=)\n![xss](data:image/svg+xml;base64,PHN2Zz4=)\n\n<script>alert(1)</script>\n\n[VALIDATE_1]\n";
    let vr =
        "[VALIDATE_1]\n###Rule\nsingle-choice\n###Question\nQ?\n###Match\n[x] A\n[VALIDATE_1]\n";

    let (s, hdrs, bytes) = send(
        &router,
        Method::POST,
        "/preview/render",
        Some("Bearer author-jwt"),
        Some("2.1.0"),
        Some(json!({ "markdown": md, "rulesVr": vr })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        hdrs.get("content-type").unwrap(),
        "text/html; charset=utf-8"
    );
    let html = String::from_utf8(bytes).unwrap();
    assert!(html.contains(r#"<h1 class="op-header__title tutorial-hero-title">My Preview</h1>"#));
    assert!(html.contains(r#"<main class="tutorial-main op-twocol">"#));
    assert!(html.contains(r#"<div id="step-1" class="tutorial-step" data-step="1""#));
    assert!(
        html.contains(r#"<span class="tut-ui tut-ui--button" data-ui-type="button">Save</span>"#)
    );
    assert!(html.contains("data:image/png;base64,iVBORw0KGgo="));
    assert!(!html.contains("data:image/svg+xml"));
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains(r#"class="step-validation-mount""#));
}

#[tokio::test]
async fn get_preview_shell_returns_etag_and_not_modified_when_unchanged() {
    let store = Arc::new(InMemorySageStore::new());
    store.add_user(SeedAuthorUser {
        id: "u-author".into(),
        sap_id: Some("I809764".into()),
        email: Some("author@sap.com".into()),
        ..Default::default()
    });
    let sample_shell = concat!(
        "<!doctype html><html lang=\"en\"><head><title>_shell</title></head>",
        "<body><!-- MAIN --></body></html>"
    );
    store.set_active_shell_html(sample_shell);

    let jwt = Arc::new(TestJwtBackend {
        principals: vec![(
            "author-jwt".into(),
            author_principal("sap.default", "I809764", vec!["tutorials.Tutorial.Author"]),
        )],
    });
    let state = SageAppState::new(
        store.clone(),
        Some(jwt),
        None,
        PreviewGate::new(2, 5_000, 50 * 1024 * 1024),
        Arc::new(NativePreviewRenderer::with_store(store)),
        "AuthorSageService",
    );
    let router = build_router(state);

    let (s, _, bytes) = send(
        &router,
        Method::GET,
        "/author/getPreviewShell",
        Some("Bearer author-jwt"),
        Some("2.2.0"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    let etag = body["etag"].as_str().unwrap();
    assert!(etag.starts_with(r#"W/""#));
    assert_eq!(body["notModified"], false);
    assert_eq!(body["shellHtml"], sample_shell);

    // Second request with matching etag returns notModified=true & null shellHtml
    let encoded_etag = etag.replace('"', "%22");
    let (s2, _, bytes2) = send(
        &router,
        Method::GET,
        &format!("/author/previewShell?etag={encoded_etag}"),
        Some("Bearer author-jwt"),
        Some("2.2.0"),
        None,
    )
    .await;
    assert_eq!(s2, StatusCode::OK);
    let body2: Value = serde_json::from_slice(&bytes2).unwrap();
    assert_eq!(body2["etag"], etag);
    assert_eq!(body2["notModified"], true);
    assert!(body2["shellHtml"].is_null());
}

#[tokio::test]
async fn preview_escapes_mixed_case_script_breakouts_in_rules_vr_losslessly() {
    let app = build_test_app(2, 5_000);
    let md = "---\ntitle: Safe Preview\nparser: v2\n---\n\n### Step 1\n\nHello.\n[VALIDATE_1]\n";
    let malicious_vr = concat!(
        "[VALIDATE_1]\n###Rule\nsingle-choice\n###Question\n",
        "Try </ScRiPt><img src=x onerror=alert(1)> </SCRIPT/x> <!--<script>\n",
        "###Match\n[x] Safe\n[ ] Unsafe\n[VALIDATE_1]\n"
    );

    let (s, _, bytes) = send(
        &app,
        Method::POST,
        "/preview/render",
        Some("Bearer author-jwt"),
        Some("2.2.0"),
        Some(json!({
            "markdown": md,
            "rulesVr": malicious_vr
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let html = String::from_utf8(bytes).unwrap();
    assert!(!html.contains("</ScRiPt>"));
    assert!(!html.contains("</SCRIPT/x>"));
    assert!(!html.contains("<img src=x onerror=alert(1)>"));

    let open_marker = r#"<script id="rules-vr-source" type="application/json">"#;
    let start = html.find(open_marker).expect("rules-vr-source script") + open_marker.len();
    let end = html[start..].find("</script>").expect("closing script") + start;
    let payload = &html[start..end];
    assert!(!payload.contains('<') && !payload.contains('>'));
    let roundtrip: String = serde_json::from_str(payload).unwrap();
    assert_eq!(roundtrip, malicious_vr);
}
