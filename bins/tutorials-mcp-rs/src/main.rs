//! Standalone unified pure-Rust MCP server for SAP Developers Tutorials.

use clap::Parser;
use sap_btp_destination::DestinationClient;
use sap_btp_env::BtpEnvironment;
use sap_btp_observability::{LoggingConfig, init_logging};
use sap_btp_xssec::JwtValidator;
use sap_hdbhelper_pool::{HanaPool, HanaPoolConfig};
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::{info, warn};
use tutorials_mcp_db::{
    DestinationWriteForwarder, HanaMcpStore, HttpWriteForwarder, InMemoryMcpStore, McpStore,
    WriteForwarder,
};
use tutorials_mcp_rs::auth::{JwtAuthBackend, XssecJwtBackend};
use tutorials_mcp_rs::build_router;
use tutorials_mcp_rs::config::McpServerArgs;
use tutorials_mcp_rs::handlers::McpAppState;
use tutorials_step_slicer::StepSliceCache;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    sap_btp_env::ensure_rustls_ring_provider();

    let args = McpServerArgs::parse();
    let btp_env =
        BtpEnvironment::load().unwrap_or_else(|_| BtpEnvironment::from_vcap_json("{}").unwrap());
    let _ = init_logging(&LoggingConfig::new());

    let store: Arc<dyn McpStore> = if args.use_in_memory_store {
        warn!("starting tutorials-mcp-rs with InMemoryMcpStore (non-production mode)");
        Arc::new(InMemoryMcpStore::new())
    } else {
        let pool = HanaPool::from_btp_env(
            &btp_env,
            Some(&args.hana_service_name),
            HanaPoolConfig::default(),
        )?;
        info!(service = %args.hana_service_name, "connected HANA pool for tutorials-mcp-rs");
        Arc::new(HanaMcpStore::new(pool))
    };

    let jwt_backend: Option<Arc<dyn JwtAuthBackend>> = match JwtValidator::from_env(&btp_env) {
        Ok(validator) => {
            info!("initialized hybrid IAS/XSUAA JwtValidator from BTP environment");
            Some(Arc::new(XssecJwtBackend::new(validator)))
        }
        Err(err) => {
            warn!(error = %err, "no IAS/XSUAA binding found; /mcp-auth/* will return 503");
            None
        }
    };

    let forwarder: Arc<dyn WriteForwarder> = if let Some(ref static_url) = args.main_srv_base_url {
        info!(url = %static_url, "using static HttpWriteForwarder for main-srv writes");
        Arc::new(HttpWriteForwarder::new(static_url.clone(), None)?)
    } else {
        let dest_client = DestinationClient::from_env(&btp_env)?;
        info!(destination = %args.main_srv_destination, "using BTP DestinationWriteForwarder");
        Arc::new(DestinationWriteForwarder::new(
            dest_client,
            args.main_srv_destination.clone(),
        )?)
    };

    let http_client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()?;

    let state = McpAppState {
        store,
        forwarder,
        jwt_backend,
        slice_cache: StepSliceCache::default(),
        http_client,
        mcp_auth_enabled: args.mcp_auth_enabled,
        mcp_resources_enabled: args.mcp_resources_enabled,
        mcp_prompts_enabled: args.mcp_prompts_enabled,
        kg_step_slicer_enabled: args.kg_step_slicer_enabled,
        prompt_optimizer_enabled: args.prompt_optimizer_enabled,
        namespace: args.content_namespace,
    };

    let router = build_router(state);
    let addr: SocketAddr = format!("{}:{}", args.bind_addr, args.port).parse()?;
    info!(%addr, "tutorials-mcp-rs listening");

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
    info!("received shutdown signal; draining in-flight MCP requests");
}
