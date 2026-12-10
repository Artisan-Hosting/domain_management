//! Router checks that run before the token store is touched. The database-
//! backed paths (token lookup, scopes against real handlers, audit rows) are
//! in `tests/rest_channel.rs`.

use super::*;
use axum::body::Body;
use axum::http::Request as HttpRequest;
use std::path::Path as FsPath;
use tower::ServiceExt;

fn state() -> RestState {
    let secrets = crate::config::Secrets::load(Some(FsPath::new("/nonexistent/ais_domains.env"))).unwrap();
    let pool = sqlx::MySqlPool::connect_lazy("mysql://unused:unused@127.0.0.1:1/unused").unwrap();
    let mut config = crate::config::Config::default();
    config.auth.grpc_addr = "http://127.0.0.1:1".to_owned();
    config.billing.grpc_addr = "http://127.0.0.1:1".to_owned();
    let svc = Arc::new(Domains::new(config, secrets, pool.clone()).unwrap());
    RestState {
        svc,
        pool,
        allowed: Arc::new(parse_allowed(&["10.0.0.0/24".into(), "192.168.1.7".into()]).unwrap()),
        timeout: Duration::from_secs(5),
    }
}

fn request(path: &str, peer: &str, auth: Option<&str>) -> HttpRequest<Body> {
    let mut builder = HttpRequest::post(path);
    if let Some(auth) = auth {
        builder = builder.header("authorization", auth);
    }
    let mut req = builder.body(Body::from("{}")).unwrap();
    req.extensions_mut().insert(PeerIp(peer.parse().unwrap()));
    req
}

#[test]
fn allowlist_matches_cidrs_exact_ips_and_mapped_v4() {
    let allowed = parse_allowed(&["10.0.0.0/24".into(), "192.168.1.7".into()]).unwrap();
    assert!(is_allowed(&allowed, "10.0.0.9".parse().unwrap()));
    assert!(is_allowed(&allowed, "192.168.1.7".parse().unwrap()));
    assert!(is_allowed(&allowed, "::ffff:192.168.1.7".parse().unwrap()));
    assert!(!is_allowed(&allowed, "192.168.1.8".parse().unwrap()));
    assert!(!is_allowed(&allowed, "10.0.1.1".parse().unwrap()));
    assert!(parse_allowed(&["not-an-ip".into()]).is_err());
}

#[test]
fn settings_that_would_expose_the_channel_are_refused() {
    let mut rest = Rest { allowed_ips: vec!["10.0.0.5".into()], bind: "10.0.0.1:8444".into(), ..Rest::default() };
    assert!(validate(&rest).is_ok());
    rest.plaintext = true;
    assert!(validate(&rest).is_err(), "plaintext off loopback");
    rest.bind = "127.0.0.1:8444".into();
    assert!(validate(&rest).is_ok());
    rest.allowed_ips.clear();
    assert!(validate(&rest).is_err(), "empty allowlist");
}

#[tokio::test]
async fn a_peer_outside_the_allowlist_is_refused_before_auth() {
    let response = router(state())
        .oneshot(request("/v1/GetDomain", "203.0.113.4", Some("Bearer aisd_x")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_request_with_no_peer_is_refused() {
    let req = HttpRequest::post("/v1/GetDomain").body(Body::empty()).unwrap();
    let response = router(state()).oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn missing_or_foreign_tokens_are_401_without_touching_the_store() {
    for auth in [None, Some("Bearer "), Some("Basic abc"), Some("Bearer not-one-of-ours")] {
        let response = router(state()).oneshot(request("/v1/GetDomain", "10.0.0.2", auth)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{auth:?}");
    }
}

#[tokio::test]
async fn healthz_needs_an_allowed_peer_but_no_token() {
    let req = |peer: &str| {
        let mut req = HttpRequest::get("/healthz").body(Body::empty()).unwrap();
        req.extensions_mut().insert(PeerIp(peer.parse().unwrap()));
        req
    };
    assert_eq!(router(state()).oneshot(req("10.0.0.2")).await.unwrap().status(), StatusCode::OK);
    assert_eq!(router(state()).oneshot(req("203.0.113.4")).await.unwrap().status(), StatusCode::FORBIDDEN);
}
