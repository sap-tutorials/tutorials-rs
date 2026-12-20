//! Standalone pure-Rust SAGE author backend replacing `tutorials-srv-sage`.

use clap::Parser;
use sap_btp_credstore::CredStoreClient;
use sap_btp_env::BtpEnvironment;
use sap_btp_observability::{LoggingConfig, init_logging};
use sap_btp_xssec::JwtValidator;
use sap_hdbhelper_pool::{HanaPool, HanaPoolConfig};
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::{info, warn};
use tutorials_sage_db::{
    HanaSageStore, InMemorySageStore, PrincipalKeyring, S3ObjectStore, SageStore,
};
use tutorials_sage_rs::auth::{SageJwtBackend, XssecSageJwtBackend};
use tutorials_sage_rs::build_router;
use tutorials_sage_rs::config::SageServerArgs;
use tutorials_sage_rs::handlers::SageAppState;
use tutorials_sage_rs::preview::{NativePreviewRenderer, PreviewGate};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    sap_btp_env::ensure_rustls_ring_provider();

    let args = SageServerArgs::parse();
    let btp_env =
        BtpEnvironment::load().unwrap_or_else(|_| BtpEnvironment::from_vcap_json("{}").unwrap());
    let _ = init_logging(&LoggingConfig::new());

    let store: Arc<dyn SageStore> = if args.use_in_memory_store {
        warn!("starting tutorials-sage-rs with InMemorySageStore (non-production mode)");
        Arc::new(InMemorySageStore::new())
    } else {
        let pool = HanaPool::from_btp_env(
            &btp_env,
            Some(&args.hana_service_name),
            HanaPoolConfig::default(),
        )?;
        info!(service = %args.hana_service_name, "connected HANA pool for tutorials-sage-rs");
        let mut hana_store = HanaSageStore::new(pool);
        match S3ObjectStore::from_btp_env(&btp_env) {
            Ok(Some(s3)) => {
                info!("initialized S3 objectstore client for SAGE release downloads");
                hana_store = hana_store.with_object_store(s3);
            }
            Ok(None) => {
                warn!(
                    "no objectstore binding found; SAGE release downloads require HANA BLOB content"
                );
            }
            Err(err) => {
                warn!(error = %err, "failed to initialize S3 objectstore client");
            }
        }
        Arc::new(hana_store)
    };

    let jwt_backend: Option<Arc<dyn SageJwtBackend>> = match JwtValidator::from_env(&btp_env) {
        Ok(validator) => {
            info!("initialized hybrid IAS/XSUAA JwtValidator for tutorials-sage-rs");
            Some(Arc::new(XssecSageJwtBackend::new(validator)))
        }
        Err(err) => {
            warn!(error = %err, "no IAS/XSUAA binding found; authenticated SAGE routes will return 503");
            None
        }
    };

    // Resolve PRINCIPAL_FINGERPRINT_KEYRING from CredStore (tutorials-principals) or env fallback.
    let keyring: Option<Arc<PrincipalKeyring>> = load_keyring(&btp_env, &args).await;

    let preview_gate = PreviewGate::new(
        args.preview_max_concurrent,
        args.preview_queue_timeout_ms,
        args.preview_max_body_mib * 1024 * 1024,
    );

    let preview_renderer = Arc::new(NativePreviewRenderer::with_store(store.clone()));
    let state = SageAppState::new(
        store,
        jwt_backend,
        keyring,
        preview_gate,
        preview_renderer,
        args.content_namespace,
    );

    let router = build_router(state);
    let addr: SocketAddr = format!("{}:{}", args.bind_addr, args.port).parse()?;
    info!(%addr, "tutorials-sage-rs listening");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn load_keyring(
    btp_env: &BtpEnvironment,
    args: &SageServerArgs,
) -> Option<Arc<PrincipalKeyring>> {
    if let Ok(creds) = btp_env.credstore()
        && let Ok(client) = CredStoreClient::new(&creds, &args.credstore_namespace)
    {
        match client
            .read_password_value("PRINCIPAL_FINGERPRINT_KEYRING")
            .await
        {
            Ok(Some(secret)) => match PrincipalKeyring::from_json(secret.expose()) {
                Ok(kr) => {
                    info!(namespace = %args.credstore_namespace, "loaded PRINCIPAL_FINGERPRINT_KEYRING from CredStore");
                    return Some(Arc::new(kr));
                }
                Err(err) => {
                    warn!(error = %err, "invalid PRINCIPAL_FINGERPRINT_KEYRING in CredStore")
                }
            },
            Ok(None) => warn!("PRINCIPAL_FINGERPRINT_KEYRING not found in CredStore"),
            Err(err) => {
                warn!(error = %err, "CredStore read for PRINCIPAL_FINGERPRINT_KEYRING failed")
            }
        }
    }
    if let Some(ref raw) = args.principal_fingerprint_keyring {
        match PrincipalKeyring::from_json(raw) {
            Ok(kr) => {
                info!("loaded PRINCIPAL_FINGERPRINT_KEYRING from environment fallback");
                return Some(Arc::new(kr));
            }
            Err(err) => warn!(error = %err, "invalid PRINCIPAL_FINGERPRINT_KEYRING env value"),
        }
    }
    None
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
    info!("received shutdown signal; draining in-flight SAGE requests");
}
