//! The HTTP API against a real Postgres.
//!
//! These tests need `DATABASE_URL` pointing at a Postgres server where the
//! user may create databases; each test creates its own database and drops
//! it when it passes. Without `DATABASE_URL` they pass without running.
//! `just share-test` starts a Postgres container and runs them.

use std::net::SocketAddr;
use std::str::FromStr;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use bytes::Bytes;
use http_body_util::BodyExt;
use km003c_lib::capture::{Capture, CaptureWriter};
use km003c_share::captures::{CaptureFilter, CaptureStore, MIGRATOR};
use km003c_share::client::ip_hash;
use km003c_share::config::ShareConfig;
use km003c_share::id::CaptureId;
use km003c_share::server::{AppState, MetaResponse, UploadResponse, router};
use km003c_share::storage::{Storage, sha256_hex};
use km003c_share::summary::ANALYZER_VERSION;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{ConnectOptions, Connection};
use tower::ServiceExt;

const NEGOTIATION: &[u8] = include_bytes!("fixtures/negotiation.km003c");
const PHONE: &[u8] = include_bytes!("fixtures/phone-live.km003c");
const BASE_URL: &str = "https://pd.example";
const SALT: &str = "test salt";

struct TestApp {
    router: Router,
    store: CaptureStore,
    storage_dir: tempfile::TempDir,
    admin_options: PgConnectOptions,
    database: String,
}

impl TestApp {
    /// A server on a new database, or `None` without `DATABASE_URL`.
    async fn start(configure: impl FnOnce(&mut ShareConfig)) -> Option<Self> {
        let Ok(url) = std::env::var("DATABASE_URL") else {
            eprintln!("DATABASE_URL is not set; skipping a Postgres test");
            return None;
        };
        let admin_options = PgConnectOptions::from_str(&url).expect("DATABASE_URL parses");
        let database = format!("km003c_share_test_{}", CaptureId::random());
        let mut admin = admin_options.connect().await.expect("connect to DATABASE_URL");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE \"{database}\"")))
            .execute(&mut admin)
            .await
            .expect("create a test database");
        admin.close().await.ok();

        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect_with(admin_options.clone().database(&database))
            .await
            .expect("connect to the test database");
        MIGRATOR.run(&pool).await.expect("migrations run");
        let storage_dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(storage_dir.path().join("captures")).unwrap();
        let store = CaptureStore::new(pool, storage);

        let mut config = ShareConfig::new(BASE_URL, SALT);
        config.min_free_bytes = 0;
        config.web_app_url = "https://app.example/".into();
        configure(&mut config);
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let router = router(AppState::new(store.clone(), config)).layer(MockConnectInfo(peer));
        Some(Self {
            router,
            store,
            storage_dir,
            admin_options,
            database,
        })
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, HeaderMap, Bytes) {
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, headers, body)
    }

    async fn get(&self, path: &str) -> (StatusCode, HeaderMap, Bytes) {
        self.send(Request::get(path).body(Body::empty()).unwrap()).await
    }

    async fn upload_as(
        &self,
        query: &str,
        bytes: &[u8],
        forwarded_for: Option<&str>,
    ) -> (StatusCode, HeaderMap, Bytes) {
        let mut request = Request::post(format!("/api/v1/captures{query}"))
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_LENGTH, bytes.len());
        if let Some(address) = forwarded_for {
            request = request.header("x-forwarded-for", address);
        }
        self.send(request.body(Body::from(bytes.to_vec())).unwrap()).await
    }

    async fn upload(&self, bytes: &[u8]) -> UploadResponse {
        let (status, _, body) = self.upload_as("?terms_version=1&name=phone-live", bytes, None).await;
        assert_eq!(status, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));
        serde_json::from_slice(&body).unwrap()
    }

    async fn delete(&self, id: &str, token: Option<&str>) -> StatusCode {
        let mut request = Request::builder()
            .method(Method::DELETE)
            .uri(format!("/api/v1/captures/{id}"));
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        self.send(request.body(Body::empty()).unwrap()).await.0
    }

    fn stored_file(&self, sha256: &str) -> std::path::PathBuf {
        self.storage_dir
            .path()
            .join("captures")
            .join(Storage::path_for(sha256).as_ref())
    }

    /// Drop the test database.
    async fn finish(self) {
        self.store.pool().close().await;
        let mut admin = self.admin_options.connect().await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)",
            self.database
        )))
        .execute(&mut admin)
        .await
        .unwrap();
    }
}

fn error_code(body: &[u8]) -> String {
    let value: serde_json::Value = serde_json::from_slice(body).unwrap();
    value["code"].as_str().unwrap_or_default().to_string()
}

/// `capture` with the meter's serial number and UUID stored, as when the
/// recorder opted in.
fn with_identity(bytes: &[u8]) -> Vec<u8> {
    let mut capture = Capture::read(bytes).unwrap();
    capture.metadata.serial = Some("SERIAL-31415926".into());
    capture.metadata.uuid = Some("UUID-27182818".into());
    let mut writer = CaptureWriter::new(std::io::Cursor::new(Vec::new()), &capture.metadata, false).unwrap();
    writer.write_capture(&capture).unwrap();
    writer.finish().unwrap().into_inner()
}

#[tokio::test]
async fn upload_view_and_delete() {
    let Some(app) = TestApp::start(|_| {}).await else {
        return;
    };
    let uploaded = app.upload(PHONE).await;
    assert!(CaptureId::parse(&uploaded.id).is_some());
    assert_eq!(uploaded.url, format!("{BASE_URL}/c/{}", uploaded.id));
    assert_eq!(uploaded.file_url, format!("{BASE_URL}/api/v1/captures/{}", uploaded.id));
    assert_eq!(uploaded.sha256, sha256_hex(PHONE));
    assert!(app.stored_file(&uploaded.sha256).is_file());

    // The file, cacheable forever, readable from other origins.
    let file_path = format!("/api/v1/captures/{}", uploaded.id);
    let request = Request::get(&file_path)
        .header(header::ORIGIN, "https://okhsunrog.github.io")
        .body(Body::empty())
        .unwrap();
    let (status, headers, body) = app.send(request).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], PHONE);
    assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
    assert_eq!(headers[header::CACHE_CONTROL], "public, max-age=31536000, immutable");
    let etag = headers[header::ETAG].to_str().unwrap().to_string();
    assert_eq!(etag, format!("\"{}\"", uploaded.sha256));
    assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    let request = Request::get(&file_path)
        .header(header::IF_NONE_MATCH, &etag)
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = app.send(request).await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(body.is_empty());

    // The summary.
    let (status, _, body) = app.get(&format!("{file_path}/meta")).await;
    assert_eq!(status, StatusCode::OK);
    let meta: MetaResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(meta.id, uploaded.id);
    assert_eq!(meta.name.as_deref(), Some("phone-live"));
    assert_eq!(meta.size_bytes, PHONE.len() as i64);
    assert_eq!(meta.analyzer_version, ANALYZER_VERSION);
    let summary = meta.summary.unwrap();
    assert_eq!(summary.duration_ms, 22_284);
    assert_eq!(summary.pd.messages.get("Request"), Some(&16));
    assert!(summary.pd.identities.iter().any(|identity| identity.vid == "0x29CF"));

    // The link page.
    let (status, headers, body) = app.get(&format!("/c/{}", uploaded.id)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/html"));
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        html.contains(r#"<meta property="og:title" content="phone-live · 22 s · 16× Request, 2× Not_Supported">"#),
        "{html}"
    );
    assert!(html.contains(&format!("https://app.example/?share={}", uploaded.id)));
    assert!(html.contains("location.hash"));

    // Deleting needs the right token.
    assert_eq!(app.delete(&uploaded.id, None).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        app.delete(&uploaded.id, Some("not-the-token")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.delete(&uploaded.id, Some(&uploaded.delete_token)).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(app.get(&file_path).await.0, StatusCode::NOT_FOUND);
    assert_eq!(app.get(&format!("{file_path}/meta")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(app.get(&format!("/c/{}", uploaded.id)).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        app.delete(&uploaded.id, Some(&uploaded.delete_token)).await,
        StatusCode::NOT_FOUND
    );
    assert!(!app.stored_file(&uploaded.sha256).exists());
    app.finish().await;
}

#[tokio::test]
async fn identical_uploads_share_one_file() {
    let Some(app) = TestApp::start(|_| {}).await else {
        return;
    };
    let first = app.upload(NEGOTIATION).await;
    let second = app.upload(NEGOTIATION).await;
    assert_ne!(first.id, second.id);
    assert_ne!(first.delete_token, second.delete_token);
    assert_eq!(first.sha256, second.sha256);

    // A token deletes only its own upload.
    assert_eq!(
        app.delete(&first.id, Some(&second.delete_token)).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.delete(&first.id, Some(&first.delete_token)).await,
        StatusCode::NO_CONTENT
    );
    assert!(app.stored_file(&first.sha256).is_file());
    let (status, _, body) = app.get(&format!("/api/v1/captures/{}", second.id)).await;
    assert_eq!((status, &body[..]), (StatusCode::OK, NEGOTIATION));

    // The file goes with the last upload of it.
    assert!(app.store.delete(&CaptureId::parse(&second.id).unwrap()).await.unwrap());
    assert!(!app.stored_file(&second.sha256).exists());
    app.finish().await;
}

#[tokio::test]
async fn the_meter_identity_is_never_public() {
    let Some(app) = TestApp::start(|_| {}).await else {
        return;
    };
    let identified = with_identity(NEGOTIATION);
    let uploaded = app.upload(&identified).await;
    for path in [
        format!("/api/v1/captures/{}/meta", uploaded.id),
        format!("/c/{}", uploaded.id),
    ] {
        let (status, _, body) = app.get(&path).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("31415926") && !text.contains("27182818"),
            "{path}: {text}"
        );
    }
    app.finish().await;
}

#[tokio::test]
async fn uploads_are_checked() {
    let Some(app) = TestApp::start(|config| {
        config.max_upload_bytes = 15_000;
        config.max_duration = std::time::Duration::from_secs(25);
        config.terms_version = "2026-12".into();
    })
    .await
    else {
        return;
    };
    let cases: [(&str, &[u8], StatusCode, &str); 6] = [
        ("", NEGOTIATION, StatusCode::BAD_REQUEST, "terms_required"),
        (
            "?terms_version=1",
            NEGOTIATION,
            StatusCode::BAD_REQUEST,
            "terms_outdated",
        ),
        (
            "?terms_version=2026-12",
            b"not a capture",
            StatusCode::BAD_REQUEST,
            "invalid_capture",
        ),
        ("?terms_version=2026-12", b"", StatusCode::BAD_REQUEST, "empty"),
        // 30 s of capture against a 25 s limit.
        (
            "?terms_version=2026-12",
            NEGOTIATION,
            StatusCode::BAD_REQUEST,
            "capture_too_long",
        ),
        // 17 KB against a 15 KB limit.
        ("?terms_version=2026-12", PHONE, StatusCode::PAYLOAD_TOO_LARGE, ""),
    ];
    for (query, bytes, status, code) in cases {
        let (got, _, body) = app.upload_as(query, bytes, None).await;
        assert_eq!(got, status, "{query}: {}", String::from_utf8_lossy(&body));
        if !code.is_empty() {
            assert_eq!(error_code(&body), code);
        }
    }

    // A body larger than it said is cut off at the limit too.
    let request = Request::post("/api/v1/captures?terms_version=2026-12")
        .body(Body::from(PHONE.to_vec()))
        .unwrap();
    assert_eq!(app.send(request).await.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        app.store
            .search(&CaptureFilter {
                limit: 10,
                ..CaptureFilter::default()
            })
            .await
            .unwrap()
            .is_empty()
    );
    app.finish().await;
}

#[tokio::test]
async fn uploads_stop_when_storage_is_nearly_full() {
    let Some(app) = TestApp::start(|config| config.min_free_bytes = u64::MAX).await else {
        return;
    };
    let (status, _, body) = app.upload_as("?terms_version=1", PHONE, None).await;
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(error_code(&body), "storage_full");
    app.finish().await;
}

#[tokio::test]
async fn uploads_are_limited_per_client() {
    let Some(app) = TestApp::start(|config| {
        config.uploads_per_day = 1;
        config.trusted_proxies = vec!["127.0.0.1".parse().unwrap()];
    })
    .await
    else {
        return;
    };
    let (status, _, body) = app.upload_as("?terms_version=1", PHONE, Some("203.0.113.1")).await;
    assert_eq!(status, StatusCode::CREATED);
    let uploaded: UploadResponse = serde_json::from_slice(&body).unwrap();
    let (status, headers, body) = app.upload_as("?terms_version=1", PHONE, Some("203.0.113.1")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(error_code(&body), "rate_limited");
    assert!(headers[header::RETRY_AFTER].to_str().unwrap().parse::<u64>().unwrap() > 0);
    let (status, _, _) = app.upload_as("?terms_version=1", PHONE, Some("203.0.113.2")).await;
    assert_eq!(status, StatusCode::CREATED);

    let record = app
        .store
        .find(&CaptureId::parse(&uploaded.id).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        record.uploader_ip_hash.as_deref(),
        Some(ip_hash(SALT, "203.0.113.1".parse().unwrap()).as_str())
    );
    assert_eq!(record.terms_version, "1");
    app.finish().await;
}

#[tokio::test]
async fn unknown_captures_and_routes() {
    let Some(app) = TestApp::start(|_| {}).await else {
        return;
    };
    let unused = CaptureId::random();
    for path in [
        "/api/v1/captures/not-an-id".to_string(),
        format!("/api/v1/captures/{unused}"),
        format!("/api/v1/captures/{unused}/meta"),
        format!("/c/{unused}"),
        "/c/not-an-id".to_string(),
        "/nothing-here".to_string(),
    ] {
        let (status, headers, _) = app.get(&path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store", "{path}");
    }
    assert_eq!(app.get("/healthz").await.0, StatusCode::OK);
    // The service's own address leads to the web app.
    let (status, headers, _) = app.get("/").await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(headers[header::LOCATION], "https://app.example/");
    let (status, _, body) = app.get("/api/v1/info").await;
    assert_eq!(status, StatusCode::OK);
    let info: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(info["terms_version"], "1");
    app.finish().await;
}

#[tokio::test]
async fn admin_search_and_reanalyze() {
    let Some(app) = TestApp::start(|_| {}).await else {
        return;
    };
    let phone = app.upload(PHONE).await;
    let negotiation = app.upload(NEGOTIATION).await;

    let search = |text: &str| CaptureFilter {
        text: Some(text.to_string()),
        limit: 10,
        ..CaptureFilter::default()
    };
    let ids = |records: Vec<km003c_share::captures::CaptureRecord>| -> Vec<String> {
        records.into_iter().map(|record| record.id).collect()
    };
    assert_eq!(
        ids(app.store.search(&search("0x29CF")).await.unwrap()),
        vec![phone.id.clone()]
    );
    assert_eq!(
        ids(app.store.search(&search("synthetic negotiation")).await.unwrap()),
        vec![negotiation.id.clone()]
    );
    assert_eq!(app.store.search(&search("100%")).await.unwrap().len(), 0);
    let all = app
        .store
        .search(&CaptureFilter {
            limit: 10,
            ..CaptureFilter::default()
        })
        .await
        .unwrap();
    assert_eq!(ids(all), vec![negotiation.id.clone(), phone.id.clone()]);
    let later = CaptureFilter {
        uploaded_after: Some(chrono::Utc::now() + chrono::Duration::hours(1)),
        limit: 10,
        ..CaptureFilter::default()
    };
    assert!(app.store.search(&later).await.unwrap().is_empty());

    sqlx::query("UPDATE captures SET analyzer_version = 0, summary = '{}'::jsonb WHERE id = $1")
        .bind(&phone.id)
        .execute(app.store.pool())
        .await
        .unwrap();
    let record = app
        .store
        .find(&CaptureId::parse(&phone.id).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(record.summary().is_none());
    let report = app.store.reanalyze(false).await.unwrap();
    assert_eq!(report.updated, 1);
    assert!(report.failed.is_empty());
    let record = app
        .store
        .find(&CaptureId::parse(&phone.id).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.analyzer_version, ANALYZER_VERSION);
    assert_eq!(record.summary().unwrap().duration_ms, 22_284);
    assert_eq!(app.store.reanalyze(true).await.unwrap().updated, 2);
    app.finish().await;
}
