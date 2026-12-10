//! The gRPC server.
//!
//! Binds the private network only (see `config::Grpc::bind`): Portal is the
//! platform's single public entry point and forwards everything here, the
//! same shape ais_auth and ais_secretserver already have.
//!
//! This is subsystem 2 of the three described in the crate root doc. Its
//! entry point, [`serve`], is also where subsystem 3 (the async job
//! worker) starts once it exists: both will share the one
//! [`sqlx::MySqlPool`] and [`crate::config::Config`]/[`crate::config::Secrets`]
//! pair built here, so the worker begins as one more `tokio::spawn` call in
//! this function rather than a second binary -- splitting it into its own
//! process later is a deployment change, not a code change, because the
//! `jobs` table (not this process boundary) is what makes concurrent
//! claims safe.

pub mod authz;
pub mod service;

use artisan_middleware::dusa_collection_utils::core::logger::LogLevel;
use artisan_middleware::dusa_collection_utils::log;
use artisan_middleware::mtls::{MtlsConfig, load_mtls_material};
use sqlx::MySqlPool;
use std::net::SocketAddr;
use tonic::transport::Server;

use crate::config::{Config, Secrets};
use crate::error::{Error, Result};
use crate::proto::domains::FILE_DESCRIPTOR_SET;
use crate::proto::domains::domain_service_server::DomainServiceServer;

pub async fn serve(config: Config, secrets: Secrets, pool: MySqlPool) -> Result<()> {
    let addr: SocketAddr = config
        .grpc
        .bind
        .parse()
        .map_err(|e| Error::Config(format!("grpc.bind {:?}: {e}", config.grpc.bind)))?;

    // Load mTLS material from environment variables with defaults
    let mtls_cert_path = std::env::var("MTLS_CERT_PATH").unwrap_or_else(|_| "/etc/artisan/tls/ais_domain.crt".into());
    let mtls_key_path = std::env::var("MTLS_KEY_PATH").unwrap_or_else(|_| "/etc/artisan/tls/ais_domain.key".into());
    let mtls_ca_path = std::env::var("MTLS_CA_PATH").unwrap_or_else(|_| "/etc/artisan/tls/ca.crt".into());

    let mtls_config = MtlsConfig {
        cert_path: std::path::PathBuf::from(mtls_cert_path),
        key_path: std::path::PathBuf::from(mtls_key_path),
        ca_cert_path: std::path::PathBuf::from(mtls_ca_path),
    };

    let mtls_material = load_mtls_material(&mtls_config)
        .map_err(|e| Error::Config(format!("failed to load mTLS material: {e}")))?;

    let identity = tonic::transport::Identity::from_pem(&mtls_material.cert_pem, &mtls_material.key_pem);
    let ca_cert = tonic::transport::Certificate::from_pem(&mtls_material.ca_pem);
    let tls_config = tonic::transport::ServerTlsConfig::new()
        .identity(identity)
        .client_ca_root(ca_cert);

    // Spawned before `config`/`secrets`/`pool` are consumed below: the
    // worker (subsystem 3) needs its own clones of the same three --
    // `Config`/`Secrets` are `Clone`, and `MySqlPool` is a cheap handle to
    // the same pool by design -- and there is nothing left to clone from
    // once `Domains::new` has taken ownership of the originals.
    let worker = crate::worker::Worker::new(pool.clone(), config.clone(), secrets.clone())?;
    let worker_task = tokio::spawn(worker.run());

    let tenants = crate::tenant_source::TenantSourceService::new(
        pool.clone(),
        crate::billing::BillingClient::new(&config.billing.grpc_addr)?,
    );
    let reflection_enabled = config.grpc.reflection;
    let rest_config = config.rest.clone();
    let rest_pool = pool.clone();
    // Shared by the gRPC server and, when enabled, the REST channel: both
    // serve the very same handlers.
    let service = std::sync::Arc::new(service::Domains::new(config, secrets, pool)?);

    // One shutdown signal, fanned out to both listeners.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let rest_task = if rest_config.enabled {
        // Checked here, before anything is served, so a bad `rest` block
        // stops startup instead of failing quietly in a background task.
        crate::rest::validate(&rest_config)?;
        let rest = crate::rest::serve(rest_config, service.clone(), rest_pool, shutdown_rx.clone());
        Some(tokio::spawn(async move {
            if let Err(err) = rest.await {
                log!(LogLevel::Error, "REST channel stopped: {err}");
            }
        }))
    } else {
        None
    };
    let grpc_shutdown = {
        let mut rx = shutdown_rx;
        async move {
            let _ = rx.changed().await;
        }
    };
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    let mut builder = Server::builder()
        .tls_config(tls_config)
        .map_err(|e| Error::Config(format!("failed to configure TLS: {e}")))?;

    let mut router = builder
        .add_service(DomainServiceServer::from_arc(service))
        .add_service(crate::proto::tenant_source::tenant_source_server::TenantSourceServer::new(tenants));

    if reflection_enabled {
        let reflection = tonic_reflection::server::Builder::configure()
            .register_encoded_file_descriptor_set(FILE_DESCRIPTOR_SET)
            .build_v1()
            .map_err(|e| Error::Config(format!("reflection: {e}")))?;
        router = router.add_service(reflection);
    }

    log!(LogLevel::Info, "gRPC listening on {}", addr);

    let result = router
        .serve_with_shutdown(addr, grpc_shutdown)
        .await
        .map_err(|e| Error::Config(format!("gRPC server: {e}")));

    // `Worker::run` never returns on its own; once the server itself has
    // stopped accepting connections there is nothing left for it to serve
    // a result to, so its task is aborted rather than awaited.
    worker_task.abort();
    if let Some(mut rest_task) = rest_task {
        // Normally already told to stop by the same signal; this waits for
        // the accept loop to notice. If gRPC stopped on its own (an error),
        // nothing told REST, so it is aborted rather than left running.
        if tokio::time::timeout(std::time::Duration::from_secs(5), &mut rest_task).await.is_err() {
            rest_task.abort();
        }
    }

    result
}

/// SIGINT or SIGTERM. systemd sends SIGTERM, so ignoring it means every
/// restart is a kill.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(err) => log!(LogLevel::Error, "cannot listen for SIGTERM: {}", err),
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => log!(LogLevel::Info, "SIGINT received, shutting down"),
        _ = terminate => log!(LogLevel::Info, "SIGTERM received, shutting down"),
    }
}
