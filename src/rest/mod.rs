//! The REST channel: the `DomainService` RPCs as JSON over HTTPS, for a
//! trusted integration that cannot (or should not) hold an ais_auth session.
//!
//! * **Who:** a bearer token this service minted (`ais_domains api-token
//!   create`), pinned to one organization, narrowed by scopes. See
//!   [`principal`].
//! * **Where from:** only peers in `rest.allowed_ips`, checked against the
//!   TCP peer address before the TLS handshake and again per request.
//!   Forwarding headers are ignored.
//! * **What:** `POST /v1/<RpcName>` with the proto request as JSON. The
//!   handler is the same one gRPC serves (see [`dispatch`]).
//!
//! Off unless `rest.enabled` is set. Started from `grpc::serve`, sharing its
//! database pool and service instance.

pub mod dispatch;
pub mod principal;

use artisan_middleware::dusa_collection_utils::core::logger::LogLevel;
use artisan_middleware::dusa_collection_utils::log;
use axum::Router;
use axum::extract::{Extension, Path, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use ipnet::IpNet;
use sqlx::MySqlPool;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::config::Rest;
use crate::db::{api_tokens, audit};
use crate::error::{Error, Result};
use crate::grpc::service::Domains;
use dispatch::{CallError, Class};
use principal::{API_PRINCIPAL, ApiPrincipal};

/// The connecting peer's address, attached to every request of a connection.
#[derive(Debug, Clone, Copy)]
pub struct PeerIp(pub IpAddr);

#[derive(Clone)]
pub struct RestState {
    pub svc: Arc<Domains>,
    pub pool: MySqlPool,
    pub allowed: Arc<Vec<IpNet>>,
    pub timeout: Duration,
}

/// Parses `rest.allowed_ips`: exact addresses or CIDRs.
pub fn parse_allowed(entries: &[String]) -> Result<Vec<IpNet>> {
    entries
        .iter()
        .map(|entry| {
            let entry = entry.trim();
            entry
                .parse::<IpNet>()
                .or_else(|_| entry.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| Error::Config(format!("rest.allowed_ips: {entry:?} is not an IP or CIDR")))
        })
        .collect()
}

/// An IPv4 client on a dual-stack socket shows up as `::ffff:a.b.c.d`.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

pub fn is_allowed(allowed: &[IpNet], ip: IpAddr) -> bool {
    let ip = canonical(ip);
    allowed.iter().any(|net| net.contains(&ip))
}

fn error_response(err: CallError) -> Response {
    let body = serde_json::json!({"code": err.code, "message": err.message});
    (err.http, axum::Json(body)).into_response()
}

/// The routes, with the IP and token checks in front. Each connection adds
/// its own [`PeerIp`] extension before requests reach this.
pub fn router(state: RestState) -> Router {
    Router::new()
        .route("/v1/{method}", post(call))
        .route("/healthz", get(|| async { "ok" }))
        .layer(middleware::from_fn_with_state(state.clone(), authenticate))
        .layer(middleware::from_fn_with_state(state.clone(), check_peer))
        .with_state(state)
}

async fn check_peer(State(state): State<RestState>, request: Request, next: Next) -> Response {
    let peer = request.extensions().get::<PeerIp>().copied();
    match peer {
        Some(PeerIp(ip)) if is_allowed(&state.allowed, ip) => next.run(request).await,
        other => {
            log!(LogLevel::Warn, "rest: refused peer {:?}", other.map(|p| p.0));
            error_response(CallError::new(StatusCode::FORBIDDEN, "PermissionDenied", "address not allowed"))
        }
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim()).filter(|t| !t.is_empty())
}

async fn authenticate(State(state): State<RestState>, mut request: Request, next: Next) -> Response {
    if request.uri().path() == "/healthz" {
        return next.run(request).await;
    }
    let unauthenticated =
        || error_response(CallError::new(StatusCode::UNAUTHORIZED, "Unauthenticated", "missing or invalid token"));

    let Some(token) = bearer(request.headers()) else { return unauthenticated() };
    if !token.starts_with(api_tokens::TOKEN_PREFIX) {
        return unauthenticated();
    }
    let principal = match api_tokens::find_active_by_hash(&state.pool, &api_tokens::hash(token)).await {
        Ok(Some(principal)) => principal,
        Ok(None) => return unauthenticated(),
        Err(err) => {
            log!(LogLevel::Error, "rest: token lookup failed: {err}");
            return error_response(CallError::new(StatusCode::SERVICE_UNAVAILABLE, "Unavailable", "token store unavailable"));
        }
    };
    if let Err(err) = api_tokens::touch(&state.pool, principal.token_id).await {
        log!(LogLevel::Warn, "rest: could not record use of token {}: {err}", principal.name);
    }
    request.extensions_mut().insert(principal);
    next.run(request).await
}

async fn call(
    State(state): State<RestState>,
    Path(method): Path<String>,
    Extension(principal): Extension<ApiPrincipal>,
    peer: Option<Extension<PeerIp>>,
    body: axum::body::Bytes,
) -> Response {
    let Some(class) = dispatch::class_of(&method) else {
        return error_response(CallError::new(StatusCode::NOT_FOUND, "NotFound", format!("no method {method:?}")));
    };
    let permitted = dispatch::permits(&principal.scopes, &method, class);
    if !permitted {
        return error_response(CallError::new(
            StatusCode::FORBIDDEN,
            "PermissionDenied",
            format!("this token's scopes do not allow {method}"),
        ));
    }

    let mut body: serde_json::Value = if body.is_empty() {
        serde_json::json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(value) => value,
            Err(e) => {
                return error_response(CallError::new(StatusCode::BAD_REQUEST, "InvalidArgument", format!("request body: {e}")));
            }
        }
    };
    dispatch::strip_tokens(&mut body);
    let target = dispatch::target_of(&body);

    let svc = state.svc.clone();
    let work = API_PRINCIPAL.scope(principal.clone(), {
        let method = method.clone();
        async move { dispatch::call(&svc, &method, body).await }
    });
    let outcome = match tokio::time::timeout(state.timeout, work).await {
        Ok(outcome) => outcome,
        Err(_) => Err(CallError::new(StatusCode::GATEWAY_TIMEOUT, "DeadlineExceeded", "the call took too long")),
    };

    let http = match &outcome {
        Ok(_) => StatusCode::OK,
        Err(err) => err.http,
    };
    if class == Class::Write {
        let detail = serde_json::json!({
            "channel": "rest",
            "client_ip": peer.map(|Extension(PeerIp(ip))| ip.to_string()),
            "http_status": http.as_u16(),
        });
        if let Err(err) = audit::record(
            &state.pool,
            &principal.actor(),
            Some(&principal.organization_id),
            &method,
            target.as_deref(),
            &detail,
        )
        .await
        {
            log!(LogLevel::Error, "rest: audit write failed for {method} by {}: {err}", principal.actor());
        }
    }

    match outcome {
        Ok(value) => (StatusCode::OK, axum::Json(value)).into_response(),
        Err(err) => error_response(err),
    }
}

fn load_tls(config: &Rest) -> Result<Arc<tokio_rustls::rustls::ServerConfig>> {
    use tokio_rustls::rustls;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

    let cert_path = if config.tls_cert.is_empty() {
        std::env::var("MTLS_CERT_PATH").unwrap_or_else(|_| "/etc/artisan/tls/ais_domain.crt".into())
    } else {
        config.tls_cert.clone()
    };
    let key_path = if config.tls_key.is_empty() {
        std::env::var("MTLS_KEY_PATH").unwrap_or_else(|_| "/etc/artisan/tls/ais_domain.key".into())
    } else {
        config.tls_key.clone()
    };

    let certs = CertificateDer::pem_file_iter(&cert_path)
        .and_then(|iter| iter.collect::<std::result::Result<Vec<_>, _>>())
        .map_err(|e| Error::Config(format!("rest TLS certificate {cert_path}: {e}")))?;
    let key = PrivateKeyDer::from_pem_file(&key_path)
        .map_err(|e| Error::Config(format!("rest TLS key {key_path}: {e}")))?;

    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Config(format!("rest TLS: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| Error::Config(format!("rest TLS: {e}")))?;
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(tls))
}

/// Checks `rest.*` and returns the bind address. Refuses settings that would
/// quietly expose the channel: no allowlist, or plain HTTP off loopback.
pub fn validate(config: &Rest) -> Result<(SocketAddr, Vec<IpNet>)> {
    let addr: SocketAddr = config
        .bind
        .parse()
        .map_err(|e| Error::Config(format!("rest.bind {:?}: {e}", config.bind)))?;
    let allowed = parse_allowed(&config.allowed_ips)?;
    if allowed.is_empty() {
        return Err(Error::Config("rest.allowed_ips is empty; list the address(es) the integration connects from".into()));
    }
    if config.plaintext && !addr.ip().is_loopback() {
        return Err(Error::Config(format!(
            "rest.plaintext is only allowed on a loopback bind, not {addr}; tokens must not cross a network in the clear"
        )));
    }
    Ok((addr, allowed))
}

/// Serves until `shutdown` flips to true.
pub async fn serve(
    config: Rest,
    svc: Arc<Domains>,
    pool: MySqlPool,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let (addr, allowed) = validate(&config)?;
    let tls = if config.plaintext { None } else { Some(tokio_rustls::TlsAcceptor::from(load_tls(&config)?)) };

    let state = RestState {
        svc,
        pool,
        allowed: Arc::new(allowed),
        timeout: Duration::from_secs(config.request_timeout_secs.max(1)),
    };
    let app = router(state.clone());

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| Error::Config(format!("rest: binding {addr}: {e}")))?;
    log!(
        LogLevel::Info,
        "REST listening on {addr} ({}), allowed peers: {}",
        if tls.is_some() { "TLS" } else { "plaintext, loopback" },
        config.allowed_ips.join(", ")
    );

    loop {
        let (stream, peer) = tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => match accepted {
                Ok(pair) => pair,
                Err(err) => {
                    log!(LogLevel::Warn, "rest: accept failed: {err}");
                    continue;
                }
            },
        };

        let ip = canonical(peer.ip());
        if !is_allowed(&state.allowed, ip) {
            // Dropped before any TLS work is spent on it.
            log!(LogLevel::Warn, "rest: refused connection from {ip}");
            continue;
        }

        let app = app.clone().layer(Extension(PeerIp(ip)));
        let tls = tls.clone();
        tokio::spawn(async move {
            let result = match tls {
                Some(acceptor) => match acceptor.accept(stream).await {
                    Ok(stream) => serve_connection(stream, app).await,
                    Err(err) => {
                        log!(LogLevel::Warn, "rest: TLS handshake with {ip} failed: {err}");
                        return;
                    }
                },
                None => serve_connection(stream, app).await,
            };
            if let Err(err) = result {
                log!(LogLevel::Debug, "rest: connection from {ip} ended: {err}");
            }
        });
    }

    log!(LogLevel::Info, "REST listener stopped");
    Ok(())
}

async fn serve_connection<I>(io: I, app: Router) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper_util::service::TowerToHyperService::new(app);
    hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
        .serve_connection(hyper_util::rt::TokioIo::new(io), service)
        .await
}

#[cfg(test)]
mod tests;
