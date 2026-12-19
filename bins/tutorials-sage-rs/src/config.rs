//! Runtime configuration for `tutorials-sage-rs`.

use clap::Parser;

#[derive(Debug, Clone, Parser)]
#[command(name = "tutorials-sage-rs", version, about)]
pub struct SageServerArgs {
    /// Listen port (defaults to CF `PORT` or 8080).
    #[arg(long, env = "PORT", default_value_t = 8080)]
    pub port: u16,

    /// Bind address.
    #[arg(long, env = "BIND_ADDR", default_value = "0.0.0.0")]
    pub bind_addr: String,

    /// CDS content namespace.
    #[arg(
        long,
        env = "CONTENT_NAMESPACE",
        default_value = "com.sap.developers.ims"
    )]
    pub content_namespace: String,

    /// BTP HANA service binding name in `VCAP_SERVICES`.
    #[arg(long, env = "HANA_SERVICE_NAME", default_value = "tutorials-hana")]
    pub hana_service_name: String,

    /// BTP Credential Store namespace containing `PRINCIPAL_FINGERPRINT_KEYRING`.
    #[arg(
        long,
        env = "CREDSTORE_NAMESPACE",
        default_value = "tutorials-principals"
    )]
    pub credstore_namespace: String,

    /// Optional env fallback for `PRINCIPAL_FINGERPRINT_KEYRING` JSON.
    #[arg(long, env = "PRINCIPAL_FINGERPRINT_KEYRING")]
    pub principal_fingerprint_keyring: Option<String>,

    /// Maximum concurrent `/preview/render` requests (acquired BEFORE body buffering!).
    #[arg(long, env = "PREVIEW_MAX_CONCURRENT", default_value_t = 4)]
    pub preview_max_concurrent: usize,

    /// Maximum time (ms) a `/preview/render` request waits for a semaphore slot before HTTP 503.
    #[arg(long, env = "PREVIEW_QUEUE_TIMEOUT_MS", default_value_t = 10_000)]
    pub preview_queue_timeout_ms: u64,

    /// Maximum `/preview/render` JSON payload size in MiB (default 50 MiB).
    #[arg(long, env = "PREVIEW_MAX_BODY_MIB", default_value_t = 50)]
    pub preview_max_body_mib: usize,

    /// Hugo subprocess timeout (ms) when `PREVIEW_HUGO_BIN` is configured.
    #[arg(long, env = "PREVIEW_HUGO_TIMEOUT_MS", default_value_t = 5_000)]
    pub preview_hugo_timeout_ms: u64,

    /// Optional path to `hugo` binary + preview-site directory (if unset, uses native Rust preview renderer).
    #[arg(long, env = "PREVIEW_HUGO_BIN")]
    pub preview_hugo_bin: Option<String>,

    /// Path to Hugo preview-site scaffold directory.
    #[arg(long, env = "PREVIEW_SITE_DIR", default_value = "./preview-site")]
    pub preview_site_dir: String,

    /// Use an in-memory store instead of HANA (for local smoke testing without HANA).
    #[arg(long, env = "USE_IN_MEMORY_STORE", default_value_t = false)]
    pub use_in_memory_store: bool,
}
