//! Runtime configuration for `tutorials-publisher-rs`.

use clap::Parser;

/// Command-line and environment configuration for the Rust publish engine.
#[derive(Debug, Clone, Parser)]
#[command(name = "tutorials-publisher-rs", version, about)]
pub struct PublisherArgs {
    /// Listen port (defaults to CF `PORT` or 8080).
    #[arg(long, env = "PORT", default_value_t = 8080)]
    pub port: u16,

    /// Bind address.
    #[arg(long, env = "BIND_ADDR", default_value = "0.0.0.0")]
    pub bind_addr: String,

    /// CDS content namespace (`com.sap.developers.ims` for PROD/DEV, `com.sap.developers.ims.qa` for QA).
    #[arg(
        long,
        env = "CONTENT_NAMESPACE",
        default_value = "com.sap.developers.ims"
    )]
    pub content_namespace: String,

    /// BTP HANA service binding name in `VCAP_SERVICES`.
    #[arg(long, env = "HANA_SERVICE_NAME", default_value = "tutorials-hana")]
    pub hana_service_name: String,

    /// BTP Credential Store service name in `VCAP_SERVICES` (optional).
    #[arg(
        long,
        env = "CREDSTORE_SERVICE_NAME",
        default_value = "tutorials-credstore"
    )]
    pub credstore_service_name: String,

    /// BTP Credential Store namespace containing `CONTENT_API_KEY`.
    #[arg(long, env = "CREDSTORE_NAMESPACE", default_value = "tutorials-ims")]
    pub credstore_namespace: String,

    /// Static fallback `CONTENT_API_KEY` when Credential Store is unavailable.
    #[arg(long, env = "CONTENT_API_KEY")]
    pub content_api_key: Option<String>,

    /// Option B: write fresh slugs into `ContentCurrent` + `ContentHistory` on commit.
    #[arg(long, env = "CONTENT_DELTA_WRITE", default_value_t = true)]
    pub delta_write: bool,

    /// Option B: prefer `ContentCurrent` when reading `__shell__`.
    #[arg(long, env = "CONTENT_DELTA_READ", default_value_t = false)]
    pub delta_read: bool,

    /// Option B: skip `ContentFiles` carry-forward on commit (requires `delta_read=true`).
    #[arg(
        long,
        env = "CONTENT_DELTA_SKIP_CARRY_FORWARD",
        default_value_t = false
    )]
    pub delta_skip_carry_forward: bool,

    /// Toggle Level-1 concept phase-token skip (default ON).
    #[arg(long, env = "CONCEPT_PHASE_DELTA", default_value_t = true)]
    pub concept_phase_delta: bool,

    /// Optional URLs (comma-separated) of `cap-edge-rs` `/_edge/invalidate` endpoints
    /// to notify fail-open immediately after commit.
    #[arg(long, env = "EDGE_INVALIDATE_URLS", default_value = "")]
    pub edge_invalidate_urls: String,

    /// Target base URL for `/content/image` binary ingest when running `/content/images/backfill`.
    #[arg(long, env = "IMAGE_INGEST_BASE_URL", default_value = "")]
    pub image_ingest_base_url: String,

    /// Optional GitHub token fallback for private/404 raw image retries during backfill.
    #[arg(long, env = "TUTORIALS_GITHUB_TOKEN")]
    pub github_token: Option<String>,

    /// Optional GitHub webhook HMAC secret (`X-Hub-Signature-256`) for `/content/webhook/tutorial-updated`.
    #[arg(long, env = "GITHUB_WEBHOOK_SECRET")]
    pub github_webhook_secret: Option<String>,

    /// Base URL for raw GitHub tutorial source fetches (defaults to `https://raw.githubusercontent.com`).
    #[arg(
        long,
        env = "GITHUB_RAW_BASE_URL",
        default_value = "https://raw.githubusercontent.com"
    )]
    pub github_raw_base_url: String,

    /// Maximum HTTP body size in MiB for `/content/publish/append`.
    #[arg(long, env = "APPEND_MAX_BODY_MIB", default_value_t = 100)]
    pub append_max_body_mib: usize,

    /// Use an in-memory store instead of HANA (for local smoke testing without HANA).
    #[arg(long, env = "USE_IN_MEMORY_STORE", default_value_t = false)]
    pub use_in_memory_store: bool,
}

impl PublisherArgs {
    pub fn parsed_edge_invalidate_urls(&self) -> Vec<String> {
        self.edge_invalidate_urls
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    }
}
