//! Standalone pure-Rust SAP BTP Cloud Foundry publish & catalog render engine.

use clap::Parser;
use sap_btp_credstore::CredStoreClient;
use sap_btp_env::{BtpEnvironment, SecretString};
use sap_btp_observability::{LoggingConfig, init_logging};
use sap_hdbhelper_pool::{HanaPool, HanaPoolConfig};
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::{info, warn};
use tutorials_images::GitHubAuth;
use tutorials_publish_db::{
    DEFAULT_LOCK_TTL_SECS, HanaPublishStore, InMemoryPublishStore, PublishConfig, PublishStore,
};
use tutorials_publisher_rs::auth::ApiKeyVerifier;
use tutorials_publisher_rs::build_router;
use tutorials_publisher_rs::config::PublisherArgs;
use tutorials_publisher_rs::handlers::AppState;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Initialize pure-Rust rustls/ring crypto provider once at startup.
    sap_btp_env::ensure_rustls_ring_provider();

    let args = PublisherArgs::parse();
    let btp_env =
        BtpEnvironment::load().unwrap_or_else(|_| BtpEnvironment::from_vcap_json("{}").unwrap());
    let _ = init_logging(&LoggingConfig::new());

    let publish_config = PublishConfig {
        namespace: args.content_namespace.clone(),
        delta_write: args.delta_write,
        delta_read: args.delta_read,
        delta_skip_carry_forward: args.delta_skip_carry_forward,
        lock_ttl_secs: DEFAULT_LOCK_TTL_SECS,
    };

    let store: Arc<dyn PublishStore> = if args.use_in_memory_store {
        warn!("starting tutorials-publisher-rs with InMemoryPublishStore (non-production mode)");
        Arc::new(InMemoryPublishStore::new(publish_config))
    } else {
        let pool = HanaPool::from_btp_env(
            &btp_env,
            Some(&args.hana_service_name),
            HanaPoolConfig::default(),
        )?;
        info!(
            service = %args.hana_service_name,
            namespace = %args.content_namespace,
            "connected HANA pool for tutorials-publisher-rs"
        );
        Arc::new(HanaPublishStore::new(pool, publish_config))
    };

    let fallback_key = args
        .content_api_key
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(SecretString::new);

    let auth = match btp_env.credstore() {
        Ok(creds) => match CredStoreClient::new(&creds, &args.credstore_namespace) {
            Ok(client) => {
                info!(
                    service = %args.credstore_service_name,
                    namespace = %args.credstore_namespace,
                    "using BTP Credential Store for CONTENT_API_KEY"
                );
                ApiKeyVerifier::with_credstore(Arc::new(client), "CONTENT_API_KEY", fallback_key)
            }
            Err(err) => {
                warn!(error = %err, "failed to initialize CredStoreClient; falling back to env CONTENT_API_KEY");
                ApiKeyVerifier::from_static(fallback_key)
            }
        },
        Err(_) => {
            info!("no CredStore binding found; using CONTENT_API_KEY env fallback");
            ApiKeyVerifier::from_static(fallback_key)
        }
    };

    let github_auth = match args.github_token.as_deref().filter(|s| !s.is_empty()) {
        Some(tok) => GitHubAuth::StaticToken(SecretString::new(tok)),
        None => GitHubAuth::Anonymous,
    };

    let http_client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()?;

    let webhook_secret = match btp_env.credstore() {
        Ok(creds) => match CredStoreClient::new(&creds, &args.credstore_namespace) {
            Ok(client) => match client.read_password_value("GITHUB_WEBHOOK_SECRET").await {
                Ok(Some(secret)) if !secret.expose().trim().is_empty() => {
                    info!(
                        namespace = %args.credstore_namespace,
                        "loaded GITHUB_WEBHOOK_SECRET from CredStore"
                    );
                    Some(secret)
                }
                _ => args
                    .github_webhook_secret
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(SecretString::new),
            },
            Err(_) => args
                .github_webhook_secret
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(SecretString::new),
        },
        Err(_) => args
            .github_webhook_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(SecretString::new),
    };

    let state = AppState {
        store,
        auth,
        concept_phase_delta: args.concept_phase_delta,
        edge_invalidate_urls: args.parsed_edge_invalidate_urls(),
        http_client,
        image_ingest_base_url: args.image_ingest_base_url.clone(),
        github_auth,
        webhook_secret,
        github_raw_base_url: args.github_raw_base_url.clone(),
        append_max_body_bytes: args.append_max_body_mib * 1024 * 1024,
    };

    let router = build_router(state);
    let addr: SocketAddr = format!("{}:{}", args.bind_addr, args.port).parse()?;
    info!(%addr, "tutorials-publisher-rs listening");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    info!("received shutdown signal; draining in-flight requests");
}
