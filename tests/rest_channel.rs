//! The REST channel against a real MariaDB: token storage, and the router
//! driving the real `DomainService` handlers with a REST principal. ais_auth
//! is pointed at an unreachable address, so any handler that still asked it
//! anything would fail these tests.

use ais_domains::db;
use ais_domains::rest::principal::Scopes;
use ais_domains::rest::{PeerIp, RestState, parse_allowed, router};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use sqlx::Row;
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};
use sqlx::MySqlPool;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

fn have_mariadb() -> bool {
    Command::new("mariadb-install-db").arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
        && Command::new("mariadbd").arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

struct TestDb {
    dir: PathBuf,
    server: Child,
    pool: MySqlPool,
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl TestDb {
    async fn start(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ais_domains_rest_{name}_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let data = dir.join("data");
        std::fs::create_dir_all(&data).unwrap();
        let tmp = dir.join("tmp");
        std::fs::create_dir_all(&tmp).unwrap();

        // Same install-step race `tests/worker.rs` guards against: two
        // instances starting at once collide on `mariadb-install-db`'s
        // unprefixed bootstrap temp tables under `/var/tmp`.
        static INSTALL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let install = {
            let _guard = INSTALL_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            Command::new("mariadb-install-db")
                .arg(format!("--datadir={}", data.display()))
                .arg(format!("--tmpdir={}", tmp.display()))
                .arg("--auth-root-authentication-method=normal")
                .arg("--skip-test-db")
                .output()
                .expect("run mariadb-install-db")
        };
        assert!(
            install.status.success(),
            "mariadb-install-db failed: {}",
            String::from_utf8_lossy(&install.stderr)
        );

        let socket = dir.join("mysql.sock");
        let server = Command::new("mariadbd")
            .arg(format!("--datadir={}", data.display()))
            .arg(format!("--socket={}", socket.display()))
            .arg(format!("--tmpdir={}", tmp.display()))
            .arg("--skip-networking")
            .arg("--skip-grant-tables")
            .arg(format!("--pid-file={}", dir.join("mysqld.pid").display()))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start mariadbd");

        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(socket.exists(), "mariadbd never created its socket in time");

        let base_options = MySqlConnectOptions::new().socket(&socket).username("root");

        let admin_pool = wait_for_connection(base_options.clone()).await;
        sqlx::query("CREATE DATABASE rest_test").execute(&admin_pool).await.expect("create test database");
        admin_pool.close().await;

        let pool = MySqlPoolOptions::new()
            .max_connections(5)
            .connect_with(base_options.database("rest_test"))
            .await
            .expect("connect to the test database");
        // `db::migrate` is a deliberate no-op (migrations are applied by hand
        // in production), so apply the same files the same way here.
        let mut files: Vec<_> = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations"))
            .expect("read migrations/")
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "sql"))
            .collect();
        files.sort();
        for file in files {
            let sql = std::fs::read_to_string(&file).unwrap();
            sqlx::raw_sql(&sql).execute(&pool).await.unwrap_or_else(|e| panic!("{}: {e}", file.display()));
        }

        Self { dir: dir.clone(), server, pool }
    }
}

async fn wait_for_connection(options: MySqlConnectOptions) -> MySqlPool {
    for _ in 0..50 {
        if let Ok(pool) = MySqlPoolOptions::new().max_connections(1).connect_with(options.clone()).await {
            return pool;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("mariadbd never accepted a connection");
}

const ORG_A: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const ORG_B: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

async fn mint(pool: &MySqlPool, name: &str, org: &str, scopes: &str) -> String {
    let token = db::api_tokens::generate();
    db::api_tokens::insert(pool, name, &db::api_tokens::hash(&token), org, Scopes::parse(scopes).unwrap(), &[])
        .await
        .unwrap();
    token
}

fn state(pool: &MySqlPool) -> RestState {
    let secrets = ais_domains::config::Secrets::load(Some(std::path::Path::new("/nonexistent/ais_domains.env"))).unwrap();
    let mut config = ais_domains::config::Config::default();
    config.auth.grpc_addr = "http://127.0.0.1:1".to_owned();
    config.billing.grpc_addr = "http://127.0.0.1:1".to_owned();
    RestState {
        svc: Arc::new(ais_domains::grpc::service::Domains::new(config, secrets, pool.clone()).unwrap()),
        pool: pool.clone(),
        allowed: Arc::new(parse_allowed(&["10.0.0.0/24".into()]).unwrap()),
        timeout: Duration::from_secs(30),
    }
}

async fn post(state: &RestState, method: &str, token: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
    let mut req = Request::post(format!("/v1/{method}"))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut().insert(PeerIp("10.0.0.2".parse().unwrap()));
    let response = router(state.clone()).oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
}

#[tokio::test]
async fn tokens_are_stored_hashed_found_and_revoked() {
    if !have_mariadb() {
        eprintln!("skipping: mariadb-install-db/mariadbd not available");
        return;
    }
    let db = TestDb::start("tokens").await;

    let token = db::api_tokens::generate();
    let hash = db::api_tokens::hash(&token);
    let id = db::api_tokens::insert(&db.pool, "tool", &hash, ORG_A, Scopes::parse("read,write").unwrap(), &["r1".into()])
        .await
        .unwrap();

    let stored: String = sqlx::query("SELECT token_hash FROM api_tokens WHERE id = ?")
        .bind(id)
        .fetch_one(&db.pool)
        .await
        .unwrap()
        .get("token_hash");
    assert_eq!(stored, hash);
    assert_ne!(stored, token, "the token itself is never stored");

    let principal = db::api_tokens::find_active_by_hash(&db.pool, &hash).await.unwrap().expect("active");
    assert_eq!(principal.name, "tool");
    assert_eq!(principal.organization_id, ORG_A);
    assert!(principal.scopes.read && principal.scopes.write && !principal.scopes.elevated);
    assert_eq!(principal.runner_ids, vec!["r1"]);

    db::api_tokens::touch(&db.pool, id).await.unwrap();
    let listed = db::api_tokens::list(&db.pool).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].last_used_at.is_some());

    assert!(db::api_tokens::revoke(&db.pool, "tool").await.unwrap());
    assert!(!db::api_tokens::revoke(&db.pool, "tool").await.unwrap(), "already revoked");
    assert!(db::api_tokens::find_active_by_hash(&db.pool, &hash).await.unwrap().is_none());
}

#[tokio::test]
async fn the_router_drives_real_handlers_within_the_tokens_org_and_scopes() {
    if !have_mariadb() {
        eprintln!("skipping: mariadb-install-db/mariadbd not available");
        return;
    }
    let db = TestDb::start("router").await;
    let state = state(&db.pool);

    let own = db::domains::insert_byo(&db.pool, "ours.example.com", ORG_A, "", "proof-a", "a.acme.example.net")
        .await
        .unwrap();
    db::domains::insert_byo(&db.pool, "theirs.example.com", ORG_B, "", "proof-b", "b.acme.example.net")
        .await
        .unwrap();

    let reader = mint(&db.pool, "reader", ORG_A, "read").await;
    let writer = mint(&db.pool, "writer", ORG_A, "read,write").await;
    let revoked = mint(&db.pool, "gone", ORG_A, "read,write").await;
    db::api_tokens::revoke(&db.pool, "gone").await.unwrap();

    // Unknown and revoked tokens.
    let (status, _) = post(&state, "GetDomain", "aisd_unknown", serde_json::json!({"id_or_fqdn": "ours.example.com"})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = post(&state, "GetDomain", &revoked, serde_json::json!({"id_or_fqdn": "ours.example.com"})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Own org: readable, and the response is the proto `Domain` as JSON.
    let (status, body) = post(&state, "GetDomain", &reader, serde_json::json!({"id_or_fqdn": "ours.example.com"})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["fqdn"], "ours.example.com");
    assert_eq!(body["id"], own.to_string());

    // Another org's domain: refused by the same authz the gRPC path uses.
    let (status, body) = post(&state, "GetDomain", &writer, serde_json::json!({"id_or_fqdn": "theirs.example.com"})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!body["message"].as_str().unwrap_or("").contains(ORG_B), "never leaks the other org: {body}");

    // Listing is pinned to the token's org, whatever is asked for.
    let (status, body) = post(&state, "ListDomains", &reader, serde_json::json!({"organization_id": ORG_B})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let names: Vec<_> = body["domains"].as_array().unwrap().iter().map(|d| d["fqdn"].as_str().unwrap().to_owned()).collect();
    assert_eq!(names, vec!["ours.example.com"]);

    // A read-only token cannot change anything, and is not audited for trying.
    let (status, _) = post(&state, "AddDomain", &reader, serde_json::json!({"fqdn": "new.example.com"})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // RemoveDomain needs the elevated scope; a write token gets 403 and the
    // domain is untouched.
    let (status, body) = post(&state, "RemoveDomain", &writer, serde_json::json!({"id_or_fqdn": "ours.example.com"})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let row = db::domains::find_full(&db.pool, own).await.unwrap().unwrap();
    assert_ne!(row.status, "removed");

    // Not served over REST at all.
    let (status, _) = post(&state, "CreateOrder", &writer, serde_json::json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Write calls are audited with the token's actor and org.
    let rows = sqlx::query("SELECT actor, organization_id, action, target, CAST(detail AS CHAR) AS detail FROM audit_log ORDER BY id")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "only the RemoveDomain attempt is a write that reached dispatch");
    assert_eq!(rows[0].get::<String, _>("actor"), "api:writer");
    assert_eq!(rows[0].get::<Option<String>, _>("organization_id").as_deref(), Some(ORG_A));
    assert_eq!(rows[0].get::<String, _>("action"), "RemoveDomain");
    assert_eq!(rows[0].get::<Option<String>, _>("target").as_deref(), Some("ours.example.com"));
    let detail: serde_json::Value = serde_json::from_str(&rows[0].get::<String, _>("detail")).unwrap();
    assert_eq!(detail["http_status"], 403);
    assert_eq!(detail["client_ip"], "10.0.0.2");
}
