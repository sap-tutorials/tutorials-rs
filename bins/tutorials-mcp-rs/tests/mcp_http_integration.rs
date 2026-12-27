use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use flate2::Compression;
use flate2::write::GzEncoder;
use http_body_util::BodyExt as _;
use sap_btp_xssec::{AuthProvider, AuthenticatedPrincipal};
use serde_json::{Value, json};
use std::future::Future;
use std::io::Write as _;
use std::pin::Pin;
use std::sync::Arc;
use tower::ServiceExt as _;
use tutorials_mcp_db::{
    HttpWriteForwarder, InMemoryMcpStore, SeedBlob, SeedConcept, SeedIdentity, SeedMission,
    SeedPat, SeedSapTerm, SeedStep, SeedTag, SeedTutorial, SeedTutorialConceptLink, SeedUser,
};
use tutorials_mcp_rs::auth::JwtAuthBackend;
use tutorials_mcp_rs::build_router;
use tutorials_mcp_rs::handlers::McpAppState;
use tutorials_step_slicer::StepSliceCache;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

struct StaticJwtBackend {
    valid_token: String,
    principal: AuthenticatedPrincipal,
}

impl JwtAuthBackend for StaticJwtBackend {
    fn verify_bearer<'a>(
        &'a self,
        raw_token: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<AuthenticatedPrincipal, String>> + Send + 'a>> {
        let ok = raw_token == self.valid_token;
        let principal = self.principal.clone();
        Box::pin(async move {
            if ok {
                Ok(principal)
            } else {
                Err("invalid jwt".into())
            }
        })
    }
}

fn gzip(s: &str) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(s.as_bytes()).unwrap();
    enc.finish().unwrap()
}

fn sample_principal() -> AuthenticatedPrincipal {
    AuthenticatedPrincipal {
        provider: AuthProvider::Ias,
        subject: "ias-sub-42".into(),
        user_uuid: None,
        user_name: Some("I809764".into()),
        email: Some("dev@sap.com".into()),
        given_name: Some("Thomas".into()),
        family_name: Some("Jung".into()),
        origin: Some("sap.default".into()),
        zone_uuid: Some("tenant-1".into()),
        client_id: Some("client-1".into()),
        issuer: "https://ias.example.com".into(),
        scopes: vec!["openid".into()],
        xsappname: None,
    }
}

fn seeded_store() -> Arc<InMemoryMcpStore> {
    let store = Arc::new(InMemoryMcpStore::new());
    store.add_user(SeedUser {
        id: "u-1".into(),
        sap_id: Some("I809764".into()),
        email: Some("dev@sap.com".into()),
        display_name: Some("Thomas Jung".into()),
        ..Default::default()
    });
    store.add_identity(SeedIdentity {
        issuer: "https://ias.example.com".into(),
        subject: "ias-sub-42".into(),
        user_id: "u-1".into(),
    });
    store.add_pat(SeedPat::from_raw_token(
        "pat-ro",
        "u-1",
        "pat_readonly_token",
        vec!["read".into()],
    ));
    store.add_pat(SeedPat::from_raw_token(
        "pat-rw",
        "u-1",
        "pat_readwrite_token",
        vec!["read".into(), "write".into()],
    ));
    let mut revoked = SeedPat::from_raw_token(
        "pat-revoked",
        "u-1",
        "pat_revoked_token",
        vec!["read".into()],
    );
    revoked.revoked_at = Some("2026-01-01T00:00:00Z".into());
    store.add_pat(revoked);

    store.add_tutorial(SeedTutorial {
        id: "t-1".into(),
        legacy_id: 1001,
        slug: "cap-intro".into(),
        title: "Build a CAP App".into(),
        description: Some("Hands-on SAP CAP introduction".into()),
        experience_tag: Some("Beginner".into()),
        primary_tag: Some("software-product>sap-btp".into()),
        author_id: Some("u-1".into()),
        owner_email: Some("dev@sap.com".into()),
        repo_name: Some("sap-tutorials/btp-foundation".into()),
        repo_branch: Some("main".into()),
        reviewed_date: Some("2026-10-01".into()),
        ..Default::default()
    });
    store.add_step(SeedStep {
        tutorial_id: "t-1".into(),
        legacy_id: 2001,
        step_order: 1,
        title: "Initialize CAP project".into(),
        ..Default::default()
    });
    store.add_step(SeedStep {
        tutorial_id: "t-1".into(),
        legacy_id: 2002,
        step_order: 2,
        title: "Run cds watch".into(),
        ..Default::default()
    });

    let md = "---\ntitle: Build a CAP App\n---\n\n### Initialize CAP project {time=5}\n\n[OPTION BEGIN [Node.js] sync=runtime]\nRun `cds init` with Node.js.\n[OPTION END]\n\n[OPTION BEGIN [Java] sync=runtime]\nRun `mvn archetype:generate` with Java.\n[OPTION END]\n\n### Run cds watch {optional}\n\nStart local server.\n";
    let html = r#"<main><section class="step" data-step-number="1"><h2 class="step-title">Initialize CAP project</h2><p>Run cds init.</p></section><section class="step" data-step-number="2"><h2 class="step-title">Run cds watch</h2><p>Start local server.</p></section></main>"#;
    store.add_blob(SeedBlob {
        version: 7,
        slug: "cap-intro".into(),
        gzipped_html: Some(gzip(html)),
        gzipped_source: Some(gzip(md)),
    });

    store.add_mission(SeedMission {
        id: "m-1".into(),
        slug: "mission-cap".into(),
        title: "Get Started with SAP CAP".into(),
        description: Some("Full CAP learning mission".into()),
        primary_tag: Some("software-product>sap-btp".into()),
        tutorial_items: vec![("cap-intro".into(), 1)],
        ..Default::default()
    });
    store.add_concept(SeedConcept {
        id: "c-1".into(),
        slug: "sap-cap".into(),
        name: "SAP Cloud Application Programming Model".into(),
        status: "ACTIVE".into(),
        ..Default::default()
    });
    store.add_tutorial_concept_link(SeedTutorialConceptLink {
        tutorial_id: "t-1".into(),
        concept_id: Some("c-1".into()),
        predicate: "teaches".into(),
        ..Default::default()
    });
    store.add_tag(SeedTag {
        name: Some("software-product>sap-btp".into()),
        label: Some("SAP BTP".into()),
        title_path: Some("Software Product : SAP BTP".into()),
    });
    store.add_sap_term(SeedSapTerm {
        request_id: Some("REQ-1".into()),
        slug: Some("sap-btp".into()),
        canonical_name: Some("SAP Business Technology Platform".into()),
        name_type: Some("Product".into()),
        product_category: Some("Platform".into()),
        approved_abbreviation: Some("SAP BTP".into()),
        definition: Some("SAP's unified platform".into()),
        formerly_known_as: vec!["SAP Cloud Platform".into()],
        public_docs_url: Some("https://help.sap.com/btp".into()),
        ..Default::default()
    });

    store
}

async fn post_rpc(
    router: &axum::Router,
    uri: &str,
    auth: Option<&str>,
    accept: Option<&str>,
    payload: Value,
) -> (StatusCode, String, String) {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(a) = auth {
        builder = builder.header("authorization", a);
    }
    if let Some(acc) = accept {
        builder = builder.header("accept", acc);
    }
    let req = builder
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        content_type,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

#[tokio::test]
async fn mcp_auth_tools_list_reads_step_slicing_and_write_forwarding() {
    sap_btp_env::ensure_rustls_ring_provider();
    let main_srv = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/completeStepFor"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "completedSteps": [1],
            "points": 10
        })))
        .expect(1)
        .mount(&main_srv)
        .await;

    let store = seeded_store();
    let state = McpAppState {
        store,
        forwarder: Arc::new(HttpWriteForwarder::new(main_srv.uri(), None).unwrap()),
        jwt_backend: Some(Arc::new(StaticJwtBackend {
            valid_token: "good-ias-jwt".into(),
            principal: sample_principal(),
        })),
        slice_cache: StepSliceCache::default(),
        http_client: reqwest::Client::new(),
        mcp_auth_enabled: true,
        mcp_resources_enabled: true,
        mcp_prompts_enabled: true,
        kg_step_slicer_enabled: true,
        prompt_optimizer_enabled: true,
        namespace: "com.sap.developers.ims".into(),
    };
    let router = build_router(state);

    // Unauthorized request → 401
    let (status, _, _) = post_rpc(
        &router,
        "/mcp-auth/api",
        None,
        None,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // tools/list returns all 14 DeveloperService tools
    let (status, _, raw) = post_rpc(
        &router,
        "/mcp-auth/api",
        Some("Bearer good-ias-jwt"),
        None,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["result"]["tools"].as_array().unwrap().len(), 14);

    // get_tutorial_step (HTML format, pure Rust slicer — zero Cheerio)
    let (status, _, raw) = post_rpc(
        &router,
        "/mcp-auth/api",
        Some("Bearer good-ias-jwt"),
        None,
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": "get_tutorial_step", "arguments": { "slug": "cap-intro", "stepNumber": 1, "format": "html" } }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["result"]["isError"], false);
    assert_eq!(
        body["result"]["structuredContent"]["stepTitle"],
        "Initialize CAP project"
    );
    assert_eq!(body["result"]["structuredContent"]["totalSteps"], 2);

    // complete_step forwards to main-srv /api/completeStepFor
    let (status, _, raw) = post_rpc(
        &router,
        "/mcp-auth/api",
        Some("Bearer good-ias-jwt"),
        None,
        json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": { "name": "complete_step", "arguments": { "slug": "cap-intro", "stepNumber": 1 } }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["result"]["structuredContent"]["points"], 10);
}

#[tokio::test]
async fn mcp_pat_enforces_prefix_revocation_and_write_scope() {
    sap_btp_env::ensure_rustls_ring_provider();
    let main_srv = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/completeStepFor"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "completedSteps": [1], "points": 5 })),
        )
        .expect(1)
        .mount(&main_srv)
        .await;

    let store = seeded_store();
    let router = build_router(McpAppState {
        store,
        forwarder: Arc::new(HttpWriteForwarder::new(main_srv.uri(), None).unwrap()),
        jwt_backend: None,
        slice_cache: StepSliceCache::default(),
        http_client: reqwest::Client::new(),
        mcp_auth_enabled: true,
        mcp_resources_enabled: true,
        mcp_prompts_enabled: true,
        kg_step_slicer_enabled: true,
        prompt_optimizer_enabled: true,
        namespace: "com.sap.developers.ims".into(),
    });

    // Missing pat_ prefix → 401 JSON-RPC -32001
    let (status, _, raw) = post_rpc(
        &router,
        "/mcp-pat/api",
        Some("Bearer not-a-pat"),
        None,
        json!({ "jsonrpc": "2.0", "id": 7, "method": "ping" }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["error"]["code"], -32001);
    assert_eq!(v["id"], 7);

    // Revoked PAT → 401 invalid_token
    let (status, _, raw) = post_rpc(
        &router,
        "/mcp-pat/api",
        Some("Bearer pat_revoked_token"),
        None,
        json!({ "jsonrpc": "2.0", "id": 8, "method": "ping" }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(raw.contains("invalid_token"));

    // Read-only PAT calling complete_step → tool isError: true (write scope denied)
    let (status, _, raw) = post_rpc(
        &router,
        "/mcp-pat/api",
        Some("Bearer pat_readonly_token"),
        None,
        json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": { "name": "complete_step", "arguments": { "slug": "cap-intro", "stepNumber": 1 } }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["result"]["isError"], true);
    assert!(
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("write scope")
    );

    // Read+write PAT calling complete_step → succeeds via forwarder
    let (status, _, raw) = post_rpc(
        &router,
        "/mcp-pat/api",
        Some("Bearer pat_readwrite_token"),
        None,
        json!({
            "jsonrpc": "2.0", "id": 10, "method": "tools/call",
            "params": { "name": "complete_step", "arguments": { "slug": "cap-intro", "stepNumber": 1 } }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["result"]["isError"], false);
    assert_eq!(v["result"]["structuredContent"]["points"], 5);
}

#[tokio::test]
async fn public_search_variant_slicing_graph_resources_prompts_sse_and_ssrf_guard() {
    sap_btp_env::ensure_rustls_ring_provider();
    let store = seeded_store();
    let router = build_router(McpAppState {
        store,
        forwarder: Arc::new(HttpWriteForwarder::new("http://127.0.0.1:1", None).unwrap()),
        jwt_backend: None,
        slice_cache: StepSliceCache::default(),
        http_client: reqwest::Client::new(),
        mcp_auth_enabled: true,
        mcp_resources_enabled: true,
        mcp_prompts_enabled: true,
        kg_step_slicer_enabled: true,
        prompt_optimizer_enabled: true,
        namespace: "com.sap.developers.ims".into(),
    });

    // /mcp/search get_tutorial_step with OPTION variant filtering (Node.js only, Java stripped)
    let (status, _, raw) = post_rpc(
        &router,
        "/mcp/search",
        None,
        None,
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "get_tutorial_step",
                "arguments": {
                    "slug": "cap-intro",
                    "stepNumber": 1,
                    "format": "markdown",
                    "variants": "{\"runtime\":\"Node\"}"
                }
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_str(&raw).unwrap();
    let content = v["result"]["structuredContent"]["content"]
        .as_str()
        .unwrap();
    assert!(content.contains("cds init"));
    assert!(!content.contains("mvn archetype:generate"));

    // /mcp/graph SSE framing + resources/read + prompts/get
    let (status, ct, raw) = post_rpc(
        &router,
        "/mcp/graph",
        None,
        Some("text/event-stream"),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": { "uri": "tutorial://cap-intro" } }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(ct.starts_with("text/event-stream"));
    assert!(raw.starts_with("event: message\ndata: "));
    assert!(raw.contains("Build a CAP App"));

    let (status, _, raw) = post_rpc(
        &router,
        "/mcp/graph",
        None,
        None,
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "prompts/get",
            "params": { "name": "explain_concept", "arguments": { "concept_id": "sap-cap" } }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert!(
        v["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("concept://sap-cap")
    );

    // /mcp/homepage get_news_detail rejects non-allowlisted SSRF host
    let (status, _, raw) = post_rpc(
        &router,
        "/mcp/homepage",
        None,
        None,
        json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": { "name": "get_news_detail", "arguments": { "url": "https://169.254.169.254/latest/meta-data" } }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["result"]["isError"], true);
    assert!(
        v["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("not allowlisted")
    );
}

#[tokio::test]
async fn mcp_auth_enforces_sap_default_tier2_gate_and_local_admin_scope() {
    sap_btp_env::ensure_rustls_ring_provider();
    let store = Arc::new(InMemoryMcpStore::new());
    // Unlinked SAP user (no UserIdentities row) -> Tier 2 only!
    store.add_user(SeedUser {
        id: "u-victim".into(),
        sap_id: Some("I809764".into()),
        email: Some("victim@sap.com".into()),
        display_name: Some("Victim User".into()),
        ..Default::default()
    });

    // 1. IAS token with spoofed `origin="sap.default"` and `user_name="I809764"` MUST return 401!
    let spoofed_ias = AuthenticatedPrincipal {
        provider: AuthProvider::Ias,
        subject: "unlinked-ias-sub".into(),
        user_uuid: None,
        user_name: Some("I809764".into()),
        email: Some("attacker@example.com".into()),
        given_name: None,
        family_name: None,
        origin: Some("sap.default".into()),
        zone_uuid: Some("tenant-1".into()),
        client_id: Some("client-1".into()),
        issuer: "https://ias.example.com".into(),
        scopes: vec!["openid".into()],
        xsappname: Some("tutorials!t1".into()),
    };
    let router_ias = build_router(McpAppState {
        store: store.clone(),
        forwarder: Arc::new(HttpWriteForwarder::new("http://127.0.0.1:1", None).unwrap()),
        jwt_backend: Some(Arc::new(StaticJwtBackend {
            valid_token: "ias-tok".into(),
            principal: spoofed_ias,
        })),
        slice_cache: StepSliceCache::default(),
        http_client: reqwest::Client::new(),
        mcp_auth_enabled: true,
        mcp_resources_enabled: true,
        mcp_prompts_enabled: true,
        kg_step_slicer_enabled: true,
        prompt_optimizer_enabled: true,
        namespace: "com.sap.developers.ims".into(),
    });
    let (s_ias, _, _) = post_rpc(
        &router_ias,
        "/mcp-auth/api",
        Some("Bearer ias-tok"),
        None,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
    )
    .await;
    assert_eq!(s_ias, StatusCode::UNAUTHORIZED);

    // 2. XSUAA `sap.default` with `user_uuid="I809764"` resolves, while `KnowledgeGraph.Admin` is NOT admin!
    store.add_tutorial(SeedTutorial {
        id: "t-other".into(),
        legacy_id: 2001,
        slug: "other-author-tut".into(),
        title: "Other Author Tutorial".into(),
        author_id: Some("u-someone-else".into()),
        ..Default::default()
    });
    let xsuaa_kg_admin = AuthenticatedPrincipal {
        provider: AuthProvider::Xsuaa,
        subject: "unlinked-xsuaa-sub".into(),
        user_uuid: Some("I809764".into()),
        user_name: Some("victim@sap.com".into()),
        email: Some("victim@sap.com".into()),
        given_name: None,
        family_name: None,
        origin: Some("sap.default".into()),
        zone_uuid: Some("zone-1".into()),
        client_id: Some("sb-tutorials!t1".into()),
        issuer: "https://uaa.example.com/oauth/token".into(),
        scopes: vec!["tutorials!t1.KnowledgeGraph.Admin".into()],
        xsappname: Some("tutorials!t1".into()),
    };
    let router_xsuaa = build_router(McpAppState {
        store,
        forwarder: Arc::new(HttpWriteForwarder::new("http://127.0.0.1:1", None).unwrap()),
        jwt_backend: Some(Arc::new(StaticJwtBackend {
            valid_token: "xsuaa-tok".into(),
            principal: xsuaa_kg_admin,
        })),
        slice_cache: StepSliceCache::default(),
        http_client: reqwest::Client::new(),
        mcp_auth_enabled: true,
        mcp_resources_enabled: true,
        mcp_prompts_enabled: true,
        kg_step_slicer_enabled: true,
        prompt_optimizer_enabled: true,
        namespace: "com.sap.developers.ims".into(),
    });
    let (s_fb, _, raw_fb) = post_rpc(
        &router_xsuaa,
        "/mcp-auth/api",
        Some("Bearer xsuaa-tok"),
        None,
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "get_my_tutorial_feedback", "arguments": { "slug": "other-author-tut" } }
        }),
    )
    .await;
    assert_eq!(s_fb, StatusCode::OK);
    let v_fb: Value = serde_json::from_str(&raw_fb).unwrap();
    assert_eq!(v_fb["result"]["isError"], true);
}
