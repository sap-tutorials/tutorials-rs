//! Offline `wiremock` integration tests for `tutorials-images`.

use sap_btp_env::SecretString;
use tutorials_images::{
    BackfillConfig, BackfillWorker, GitHubAuth, ImageRef, extract_img_cdn_urls,
};
use wiremock::matchers::{
    body_bytes, header, header_exists, method, path, query_param, query_param_is_missing,
};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Exact PNG magic header + non-UTF-8 binary payload to prove raw byte preservation (not JSON/base64).
const SAMPLE_PNG_BYTES: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0xFF, 0xFE, 0x80, 0x7F,
];

const SAMPLE_SVG_BYTES: &[u8] =
    b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"16\" height=\"16\"/>";

fn test_rsa_private_pem() -> SecretString {
    let header = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
    let footer = ["-----END ", "PRIVATE KEY-----"].concat();
    let body = "\
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCXlGtXnbyfsvqK\n\
AxqO4QaSSOk4/SOG3DkzDtnTk545IrGuco08WhadhiZ//Lf9UuE4cl+8lLJ2wq7f\n\
rk4TeJcVtspQ3Erz4JGAzBDc3UnhnHeA1efzg/jRtFKPxdLMnGa5/GgU8XyVbn5O\n\
pNWcXHOm31I5ytWB+rBEC+No2ZP2/MR56zfm7K0iIXkuTRllUCTwVPIXgU84u2ua\n\
tzG33bWZdRaub2LigaWNVMVlPql1PcJYSos1l8WP0AAGzsvHb/TBPJmGh8kfFmOT\n\
A4456yj5WBhss4yCuctLZLqdNWeeP+wXfCxWvWlNYu7aiL1VyxS5x46v8VpAzmek\n\
A7J/60aTAgMBAAECggEAFxhooJFql4ScMuIVLlbv+uL8EhBT1O0CFBr7qoaP8ZGt\n\
M/DFP0BUuMyjWhXl7MWvhju7BY88f+ba4T78K3BQyOCwg9CE5RK+6LpvCU/4PVVr\n\
SeiNrmdZxo3slHZmT4G3Dzh7nVFME7KhsRbhazEU+ASH0UFr9aF+MOgEzsl0B4ow\n\
tofJ05q+dZYVsQ0pEQNrM4jL1tS9OyA5zQXoI5jxnYes/2uo1G5Tkfg7M+XCZkE0\n\
pjUd5JFJJpUrvu0jHrV/BzBBhYNGd6oAuyJeStmgBH7GqIB81eYPBJ6ect9XPY6E\n\
Oh2OPQAglXBQ6dKg5sTBP2jqSD37wqcBuagZis/W7QKBgQDSdABq3UHUVWsHq6py\n\
BrbSPiKn1SABrYpyx4OIKTPqh2dqcXAPI545yG245VS4Y3V1AKhHOJW3nj2lyJ/O\n\
G3YFgb0+QskqqIpPTC5IB4U5fPBrlYG1WFrXGN3w8uyqmTQ+tS0xv2FhHp2Ez+xG\n\
t+63u51Idb3j/mUgoaQ9Kc8bDwKBgQC4YpUtKsamFLNirPqcphNjkQjqOBxCqgiv\n\
Xj1cogEe7i32TTV3Z5b71GR5angkul6qpqqbn8/0LoDFEg1ajyg6rkFv9bKLXWxr\n\
hDgBPXZ2SHtv/xhfxq74Owwf/Fqn5bXcxV0Bk3DB6NXj0IDig2l7j5nD9flD9/eD\n\
+6xaGWDsPQKBgQDLEuKAO+ZUxOPVcAG1q+Ln9sssFgyfcdzhqsGyNsgA7A2Pecy+\n\
3wjECzJNMwXQMzDY6Px4VRKrLwefnHsPwBHfeHSqynkhL6beo80Y9iDI+1VnCsox\n\
ugNWAYnQAij66YCvbdYhZeHKfGdVC+mbx8qTAnffvrWwdf8RQMihuGE/YwKBgBra\n\
AG97c0JscVNFbZmyddBiJrI1SahLqsgfKUB8Nz2R4g+kXszswQgbfiZQYv62RWME\n\
soPHWjltLEOGxXsSrgEdr1nmpgG1sTxXHPDRSpcfJxrAQ4RvIrvznWhrD6izwzBL\n\
baf1GM6kYcGzc5GJIatk1je7cnl7ewg1dnwIhhzhAoGBAJwaVEXnlHZ4Y42kA0Hd\n\
vdDh/B10Jh50DlktxRfUG6Y+nOXcjW0ri1Y7t+7IXc7tSayGrrXsGwh6Xyn+L/co\n\
RAST4whKdh0bULGOvkmadmZiX0y77O6SWbdqXWWHMvRBh2WgkppNaHKd4/OJjAGS\n\
NVaShSFt80GoAKVMAYkFHMQk";
    SecretString::new(format!("{header}\n{body}\n{footer}"))
}

#[test]
fn html_extraction_handles_quoted_unquoted_entities_and_dedupe() {
    let html = r#"
        <main>
            <img src="/img-cdn?u=https%3A%2F%2Fraw.githubusercontent.com%2Fsap-tutorials%2FTutorials%2Fmaster%2Ftutorials%2Fdemo%2F01.png&amp;w=800">
            <img src='/img-cdn?w=400&amp;u=https%3A%2F%2Fraw.githubusercontent.com%2Fsap-tutorials%2FTutorials%2Fmaster%2Ftutorials%2Fdemo%2F02.webp'>
            <img src=/img-cdn?u=https%3A%2F%2Fraw.githubusercontent.com%2Fsap-tutorials%2FTutorials%2Fmaster%2Ftutorials%2Fdemo%2F03.svg>
            <img src="/content/img-cdn?u=https%3A%2F%2Fraw.githubusercontent.com%2Fsap-tutorials%2FTutorials%2Fmaster%2Ftutorials%2Fdemo%2F01.png">
        </main>
    "#;

    let refs = extract_img_cdn_urls(html, "demo");
    assert_eq!(refs.len(), 3);
    assert_eq!(
        refs[0].source_url,
        "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/demo/01.png"
    );
    assert_eq!(
        refs[1].source_url,
        "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/demo/02.webp"
    );
    assert_eq!(
        refs[2].source_url,
        "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/demo/03.svg"
    );
}

#[tokio::test]
async fn anonymous_fetch_and_binary_post_stored_unchanged_and_force() {
    let github_server = MockServer::start().await;
    let ingest_server = MockServer::start().await;

    let url_png =
        "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/demo/01.png";
    let url_svg =
        "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/demo/02.svg";

    // Public PNG returns image/png
    Mock::given(method("GET"))
        .and(path(
            "/sap-tutorials/Tutorials/master/tutorials/demo/01.png",
        ))
        .and(header("User-Agent", "tutorials-backfill"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "image/png")
                .set_body_bytes(SAMPLE_PNG_BYTES),
        )
        .expect(2)
        .mount(&github_server)
        .await;

    // Public SVG returns text/plain (as GitHub raw sometimes does) — worker must infer image/svg+xml
    Mock::given(method("GET"))
        .and(path(
            "/sap-tutorials/Tutorials/master/tutorials/demo/02.svg",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "text/plain; charset=utf-8")
                .set_body_bytes(SAMPLE_SVG_BYTES),
        )
        .expect(1)
        .mount(&github_server)
        .await;

    // Non-force ingest: PNG -> stored, SVG -> unchanged (verify exact binary body + headers + no force)
    Mock::given(method("POST"))
        .and(path("/content/image"))
        .and(query_param("u", url_png))
        .and(query_param("slug", "demo"))
        .and(query_param_is_missing("force"))
        .and(header("Authorization", "Bearer test-ingest-key"))
        .and(header("Content-Type", "image/png"))
        .and(body_bytes(SAMPLE_PNG_BYTES))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "action": "stored",
            "contentHash": "abc123"
        })))
        .expect(1)
        .mount(&ingest_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/content/image"))
        .and(query_param("u", url_svg))
        .and(query_param("slug", "demo"))
        .and(query_param_is_missing("force"))
        .and(header("Authorization", "Bearer test-ingest-key"))
        .and(header("Content-Type", "image/svg+xml"))
        .and(body_bytes(SAMPLE_SVG_BYTES))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "action": "unchanged",
            "contentHash": "def456"
        })))
        .expect(1)
        .mount(&ingest_server)
        .await;

    let mut cfg = BackfillConfig::new(ingest_server.uri(), SecretString::new("test-ingest-key"));
    cfg.concurrency = 4;

    let worker = BackfillWorker::new(cfg, GitHubAuth::Anonymous)
        .expect("build worker")
        .with_github_raw_base_url(github_server.uri());

    // Pass duplicate item to verify worker-level deduplication.
    let items = vec![
        ImageRef {
            slug: "demo".to_string(),
            source_url: url_png.to_string(),
        },
        ImageRef {
            slug: "demo".to_string(),
            source_url: url_png.to_string(),
        },
        ImageRef {
            slug: "demo".to_string(),
            source_url: url_svg.to_string(),
        },
    ];

    let summary = worker.backfill(items).await;
    assert_eq!(summary.total, 2);
    assert_eq!(summary.stored, 1);
    assert_eq!(summary.unchanged, 1);
    assert_eq!(summary.skipped_dry_run, 0);
    assert_eq!(summary.failed, 0);
    assert!(summary.errors.is_empty());

    // Verify camelCase serialization of BackfillSummary
    let json_val = serde_json::to_value(&summary).expect("serialize summary");
    assert_eq!(json_val["total"], 2);
    assert_eq!(json_val["stored"], 1);
    assert_eq!(json_val["unchanged"], 1);
    assert_eq!(json_val["skippedDryRun"], 0);
    assert!(json_val["durationMs"].is_u64());

    // Now test with force = true and verify `&force=1` is appended.
    Mock::given(method("POST"))
        .and(path("/content/image"))
        .and(query_param("u", url_png))
        .and(query_param("slug", "demo"))
        .and(query_param("force", "1"))
        .and(header("Authorization", "Bearer test-ingest-key"))
        .and(header("Content-Type", "image/png"))
        .and(body_bytes(SAMPLE_PNG_BYTES))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "action": "stored",
            "contentHash": "abc123"
        })))
        .expect(1)
        .mount(&ingest_server)
        .await;

    let mut force_cfg =
        BackfillConfig::new(ingest_server.uri(), SecretString::new("test-ingest-key"));
    force_cfg.force = true;

    let force_worker = BackfillWorker::new(force_cfg, GitHubAuth::Anonymous)
        .expect("build force worker")
        .with_github_raw_base_url(github_server.uri());

    let force_summary = force_worker
        .backfill(vec![ImageRef {
            slug: "demo".to_string(),
            source_url: url_png.to_string(),
        }])
        .await;
    assert_eq!(force_summary.total, 1);
    assert_eq!(force_summary.stored, 1);
    assert_eq!(force_summary.failed, 0);
}

#[tokio::test]
async fn anonymous_404_retries_with_github_app_token_and_caches_it() {
    let github_raw_server = MockServer::start().await;
    let github_api_server = MockServer::start().await;
    let ingest_server = MockServer::start().await;

    let private_url_1 = "https://raw.githubusercontent.com/sap-tutorials/cap-Contribution/main/tutorials/qa-demo/step1.png";
    let private_url_2 = "https://raw.githubusercontent.com/sap-tutorials/cap-Contribution/main/tutorials/qa-demo/step2.png";

    // GitHub App token exchange endpoint — must be called ONLY ONCE for both images (cached!)
    Mock::given(method("POST"))
        .and(path("/app/installations/777888/access_tokens"))
        .and(header("Accept", "application/vnd.github+json"))
        .and(header("User-Agent", "tutorials-publisher-rs"))
        .and(header_exists("Authorization"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "token": "ghs_private_qa_token_xyz",
            "expires_at": "2099-01-01T00:00:00Z"
        })))
        .expect(1)
        .mount(&github_api_server)
        .await;

    // Authenticated requests succeed (higher priority = lower number in wiremock: 1)
    Mock::given(method("GET"))
        .and(path(
            "/sap-tutorials/cap-Contribution/main/tutorials/qa-demo/step1.png",
        ))
        .and(header("Authorization", "Bearer ghs_private_qa_token_xyz"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "image/png")
                .set_body_bytes(SAMPLE_PNG_BYTES),
        )
        .with_priority(1)
        .expect(1)
        .mount(&github_raw_server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/sap-tutorials/cap-Contribution/main/tutorials/qa-demo/step2.png",
        ))
        .and(header("Authorization", "Bearer ghs_private_qa_token_xyz"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "image/png")
                .set_body_bytes(SAMPLE_PNG_BYTES),
        )
        .with_priority(1)
        .expect(1)
        .mount(&github_raw_server)
        .await;

    // Anonymous requests return 404 (step1) and 403 (step2)
    Mock::given(method("GET"))
        .and(path(
            "/sap-tutorials/cap-Contribution/main/tutorials/qa-demo/step1.png",
        ))
        .respond_with(ResponseTemplate::new(404))
        .with_priority(2)
        .expect(1)
        .mount(&github_raw_server)
        .await;

    Mock::given(method("GET"))
        .and(path(
            "/sap-tutorials/cap-Contribution/main/tutorials/qa-demo/step2.png",
        ))
        .respond_with(ResponseTemplate::new(403))
        .with_priority(2)
        .expect(1)
        .mount(&github_raw_server)
        .await;

    // Ingest server accepts both
    Mock::given(method("POST"))
        .and(path("/content/image"))
        .and(header("Authorization", "Bearer ingest-secret"))
        .and(header("Content-Type", "image/png"))
        .and(body_bytes(SAMPLE_PNG_BYTES))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "action": "stored",
            "contentHash": "hash_ok"
        })))
        .expect(2)
        .mount(&ingest_server)
        .await;

    let mut cfg = BackfillConfig::new(ingest_server.uri(), SecretString::new("ingest-secret"));
    cfg.concurrency = 2;

    let auth = GitHubAuth::GitHubApp {
        app_id: "112233".to_string(),
        installation_id: "777888".to_string(),
        private_key_pem: test_rsa_private_pem(),
        api_base_url: github_api_server.uri(),
    };

    let worker = BackfillWorker::new(cfg, auth)
        .expect("build worker")
        .with_github_raw_base_url(github_raw_server.uri());

    let summary = worker
        .backfill(vec![
            ImageRef {
                slug: "qa-demo".to_string(),
                source_url: private_url_1.to_string(),
            },
            ImageRef {
                slug: "qa-demo".to_string(),
                source_url: private_url_2.to_string(),
            },
        ])
        .await;

    assert_eq!(summary.total, 2);
    assert_eq!(summary.stored, 2);
    assert_eq!(summary.failed, 0);
    assert!(summary.errors.is_empty());
}

#[tokio::test]
async fn non_github_404_never_sends_github_bearer_token() {
    let third_party_server = MockServer::start().await;
    let ingest_server = MockServer::start().await;

    let non_github_url = format!("{}/private/secret.png", third_party_server.uri());

    // Only one anonymous request should ever hit the non-GitHub host.
    Mock::given(method("GET"))
        .and(path("/private/secret.png"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&third_party_server)
        .await;

    let cfg = BackfillConfig::new(ingest_server.uri(), SecretString::new("ingest-secret"));
    let worker = BackfillWorker::new(
        cfg,
        GitHubAuth::StaticToken(SecretString::new("ghp_must_never_leak")),
    )
    .expect("build worker");

    let summary = worker
        .backfill(vec![ImageRef {
            slug: "leak-check".to_string(),
            source_url: non_github_url,
        }])
        .await;

    assert_eq!(summary.total, 1);
    assert_eq!(summary.failed, 1);
    assert!(summary.errors[0].reason.contains("404"));

    let reqs = third_party_server
        .received_requests()
        .await
        .expect("received requests");
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].headers.get("authorization").is_none());
}

#[tokio::test]
async fn oversized_and_empty_images_rejected_cleanly_without_crashing_batch() {
    let image_server = MockServer::start().await;
    let ingest_server = MockServer::start().await;

    let oversized_url = format!("{}/huge.png", image_server.uri());
    let empty_url = format!("{}/empty.png", image_server.uri());
    let ok_url = format!("{}/ok.png", image_server.uri());

    let huge_payload = vec![0xABu8; 1024];

    Mock::given(method("GET"))
        .and(path("/huge.png"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "image/png")
                .set_body_bytes(huge_payload),
        )
        .expect(1)
        .mount(&image_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/empty.png"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "image/png")
                .set_body_bytes(Vec::<u8>::new()),
        )
        .expect(1)
        .mount(&image_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/ok.png"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "image/png")
                .set_body_bytes(SAMPLE_PNG_BYTES),
        )
        .expect(1)
        .mount(&image_server)
        .await;

    // Only the valid image should be POSTed to /content/image.
    Mock::given(method("POST"))
        .and(path("/content/image"))
        .and(query_param("u", ok_url.as_str()))
        .and(query_param("slug", "batch-test"))
        .and(body_bytes(SAMPLE_PNG_BYTES))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "action": "stored",
            "contentHash": "ok_hash"
        })))
        .expect(1)
        .mount(&ingest_server)
        .await;

    let mut cfg = BackfillConfig::new(ingest_server.uri(), SecretString::new("api-key"));
    cfg.max_image_bytes = 256; // Reject the 1024-byte image while allowing the 16-byte PNG.
    cfg.concurrency = 3;

    let worker = BackfillWorker::new(cfg, GitHubAuth::Anonymous).expect("build worker");
    let summary = worker
        .backfill(vec![
            ImageRef {
                slug: "batch-test".to_string(),
                source_url: oversized_url.clone(),
            },
            ImageRef {
                slug: "batch-test".to_string(),
                source_url: empty_url.clone(),
            },
            ImageRef {
                slug: "batch-test".to_string(),
                source_url: ok_url,
            },
        ])
        .await;

    assert_eq!(summary.total, 3);
    assert_eq!(summary.stored, 1);
    assert_eq!(summary.failed, 2);
    assert_eq!(summary.errors.len(), 2);

    let huge_err = summary
        .errors
        .iter()
        .find(|e| e.source_url == oversized_url)
        .expect("oversized error recorded");
    assert!(huge_err.reason.contains("exceeds max size"));

    let empty_err = summary
        .errors
        .iter()
        .find(|e| e.source_url == empty_url)
        .expect("empty error recorded");
    assert!(empty_err.reason.contains("empty"));
}

#[tokio::test]
async fn dry_run_mode_skips_fetching_and_posting() {
    let ingest_server = MockServer::start().await;

    // Zero requests should ever reach the ingest server in dry-run mode.
    Mock::given(method("POST"))
        .and(path("/content/image"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&ingest_server)
        .await;

    let mut cfg = BackfillConfig::new(ingest_server.uri(), SecretString::new("api-key"));
    cfg.dry_run = true;

    let worker = BackfillWorker::new(cfg, GitHubAuth::Anonymous).expect("build worker");
    let summary = worker
        .backfill(vec![
            ImageRef {
                slug: "dry-demo".to_string(),
                source_url: "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/dry-demo/1.png".to_string(),
            },
            ImageRef {
                slug: "dry-demo".to_string(),
                source_url: "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/dry-demo/2.png".to_string(),
            },
            // Duplicate should be deduped before counting skipped_dry_run.
            ImageRef {
                slug: "dry-demo".to_string(),
                source_url: "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/dry-demo/1.png".to_string(),
            },
        ])
        .await;

    assert_eq!(summary.total, 2);
    assert_eq!(summary.skipped_dry_run, 2);
    assert_eq!(summary.stored, 0);
    assert_eq!(summary.unchanged, 0);
    assert_eq!(summary.failed, 0);
    assert!(summary.errors.is_empty());
}
