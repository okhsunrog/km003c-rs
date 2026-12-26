//! The HTTP API and the link pages.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::captures::{CaptureRecord, CaptureStore, NewCapture, StoreError};
use crate::client::{UploadLimiter, client_ip, ip_hash};
use crate::config::ShareConfig;
use crate::id::{CaptureId, DeleteToken};
use crate::page::{self, LinkPage};
use crate::storage::sha256_hex;
use crate::summary::{ANALYZER_NAME, ANALYZER_VERSION, AnalyzeError, CaptureSummary, analyze, format_duration};

/// Longest display name kept from an upload's `name` parameter.
const MAX_NAME_CHARS: usize = 100;

/// Everything the handlers share.
#[derive(Debug, Clone)]
pub struct AppState {
    pub store: CaptureStore,
    pub config: Arc<ShareConfig>,
    pub limiter: Arc<UploadLimiter>,
    analyses: Arc<Semaphore>,
}

impl AppState {
    pub fn new(store: CaptureStore, config: ShareConfig) -> Self {
        Self {
            store,
            limiter: Arc::new(UploadLimiter::per_day(config.uploads_per_day)),
            analyses: Arc::new(Semaphore::new(config.max_concurrent_analyses.max(1))),
            config: Arc::new(config),
        }
    }
}

/// The service's routes with their middleware. Serve it with
/// `into_make_service_with_connect_info::<SocketAddr>()`: uploads need the
/// peer address.
pub fn router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::HEAD, Method::POST, Method::DELETE])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
        .expose_headers([header::ETAG, header::CONTENT_LENGTH, header::RETRY_AFTER])
        .max_age(std::time::Duration::from_secs(24 * 60 * 60));
    let body_limit = state.config.max_upload_bytes;
    let timeout = state.config.request_timeout;
    Router::new()
        .route("/", get(home))
        .route("/healthz", get(health))
        .route("/api/v1/info", get(info))
        .route("/api/v1/captures", axum::routing::post(upload))
        .route("/api/v1/captures/{id}", get(download).delete(remove))
        .route("/api/v1/captures/{id}/meta", get(meta))
        .route("/c/{id}", get(link_page))
        .fallback(not_found)
        .with_state(state)
        .layer(RequestBodyLimitLayer::new(body_limit))
        .layer(cors)
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, timeout))
        .layer(TraceLayer::new_for_http())
}

/// The service has no pages of its own: its address leads to the web app.
async fn home(State(state): State<AppState>) -> axum::response::Redirect {
    axum::response::Redirect::temporary(&state.config.web_app_url)
}

/// An error answer: `{"error": "...", "code": "..."}`.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    retry_after_secs: Option<u64>,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retry_after_secs: None,
        }
    }

    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "no such recording")
    }
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        tracing::error!(%error, "request failed");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "internal error")
    }
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
    code: &'a str,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(ErrorBody {
            error: &self.message,
            code: self.code,
        });
        let mut response = (self.status, body).into_response();
        let headers = response.headers_mut();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Some(seconds) = self.retry_after_secs {
            headers.insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}

async fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found")
}

async fn health(State(state): State<AppState>) -> Response {
    match state.store.ping().await {
        Ok(()) => (StatusCode::OK, "ok\n").into_response(),
        Err(error) => {
            tracing::error!(%error, "health check failed");
            (StatusCode::SERVICE_UNAVAILABLE, "database unavailable\n").into_response()
        }
    }
}

#[derive(Serialize)]
struct InfoResponse {
    terms_version: String,
    terms_url: Option<String>,
    max_upload_bytes: usize,
    max_duration_secs: u64,
    uploads_per_day: u32,
    analyzer: &'static str,
    analyzer_version: i32,
}

/// Limits and the current terms version, for clients to check before an
/// upload.
async fn info(State(state): State<AppState>) -> Json<InfoResponse> {
    let config = &state.config;
    Json(InfoResponse {
        terms_version: config.terms_version.clone(),
        terms_url: config.terms_url.clone(),
        max_upload_bytes: config.max_upload_bytes,
        max_duration_secs: config.max_duration.as_secs(),
        uploads_per_day: config.uploads_per_day,
        analyzer: ANALYZER_NAME,
        analyzer_version: ANALYZER_VERSION,
    })
}

#[derive(Debug, Deserialize)]
struct UploadParams {
    /// The terms version the uploader accepted; must be the current one.
    terms_version: Option<String>,
    /// A display name, such as the file name without its extension.
    name: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UploadResponse {
    pub id: String,
    /// The link to share: the link page.
    pub url: String,
    pub file_url: String,
    pub meta_url: String,
    /// Deletes the capture through `DELETE /api/v1/captures/{id}`; shown
    /// only in this answer.
    pub delete_token: String,
    pub sha256: String,
    pub size_bytes: usize,
}

async fn upload(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(params): Query<UploadParams>,
    headers: HeaderMap,
    body: Body,
) -> Result<(StatusCode, Json<UploadResponse>), ApiError> {
    let config = &state.config;
    let terms_version = match params.terms_version.as_deref().map(str::trim) {
        Some(version) if version == config.terms_version => version.to_string(),
        Some(version) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "terms_outdated",
                format!(
                    "terms version {version:?} is not the current one; accept version {:?}",
                    config.terms_version
                ),
            ));
        }
        None => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "terms_required",
                format!(
                    "accept the terms by adding ?terms_version={} to the request",
                    config.terms_version
                ),
            ));
        }
    };
    let declared_length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared_length.is_some_and(|length| length > config.max_upload_bytes as u64) {
        return Err(too_large(config));
    }

    let client = client_ip(peer.ip(), &headers, &config.trusted_proxies);
    if let Err(wait) = state.limiter.check(client) {
        let mut error = ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!(
                "upload limit of {} per day reached; try again later",
                config.uploads_per_day
            ),
        );
        error.retry_after_secs = Some(wait.as_secs().max(1));
        return Err(error);
    }

    match state.store.storage().available_space() {
        Ok(free) if free >= config.min_free_bytes => {}
        Ok(free) => {
            tracing::warn!(free, "refusing an upload: storage is nearly full");
            return Err(ApiError::new(
                StatusCode::INSUFFICIENT_STORAGE,
                "storage_full",
                "the service is out of storage space; try again later",
            ));
        }
        Err(error) => {
            tracing::error!(%error, "cannot read the free space of the storage");
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "internal error",
            ));
        }
    }

    let bytes = read_body(body, config).await?;
    if bytes.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "empty",
            "the request body is empty",
        ));
    }

    let summary = {
        let _permit = state
            .analyses
            .acquire()
            .await
            .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "shutting_down", "shutting down"))?;
        let parsed = bytes.clone();
        tokio::task::spawn_blocking(move || analyze(&parsed))
            .await
            .map_err(|error| {
                tracing::error!(%error, "capture analysis panicked");
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_capture",
                    "the file could not be read as a recording",
                )
            })?
            .map_err(|error| {
                let code = match error {
                    AnalyzeError::Empty => "empty_capture",
                    AnalyzeError::TooLarge => "capture_too_long",
                    AnalyzeError::Invalid(_) | AnalyzeError::Pd(_) => "invalid_capture",
                };
                ApiError::new(StatusCode::BAD_REQUEST, code, error.to_string())
            })?
    };
    let max_ms = u64::try_from(config.max_duration.as_millis()).unwrap_or(u64::MAX);
    if summary.duration_ms > max_ms {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "capture_too_long",
            format!(
                "the recording runs {}; the limit is {}",
                format_duration(summary.duration_ms),
                format_duration(max_ms)
            ),
        ));
    }

    let sha256 = sha256_hex(&bytes);
    let size_bytes = bytes.len();
    let name = params
        .name
        .map(|name| {
            name.trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_NAME_CHARS)
                .collect::<String>()
        })
        .filter(|name| !name.is_empty());
    let (id, token) = state
        .store
        .insert(NewCapture {
            bytes,
            sha256: sha256.clone(),
            summary,
            terms_version,
            name,
            uploader_ip_hash: Some(ip_hash(&config.ip_salt, client)),
        })
        .await?;
    tracing::info!(id = %id, sha256, size_bytes, "stored an upload");
    Ok((
        StatusCode::CREATED,
        Json(UploadResponse {
            url: config.page_url(id.as_str()),
            file_url: config.file_url(id.as_str()),
            meta_url: config.meta_url(id.as_str()),
            id: id.to_string(),
            delete_token: token.as_str().to_string(),
            sha256,
            size_bytes,
        }),
    ))
}

fn too_large(config: &ShareConfig) -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "too_large",
        format!("the file is larger than {} bytes", config.max_upload_bytes),
    )
}

/// Read the body, stopping as soon as it passes the size limit.
async fn read_body(body: Body, config: &ShareConfig) -> Result<Bytes, ApiError> {
    let mut stream = body.into_data_stream();
    let mut buffer = BytesMut::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| {
            if is_length_limit(&error) {
                too_large(config)
            } else {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "body_error",
                    format!("reading the upload failed: {error}"),
                )
            }
        })?;
        if buffer.len() + chunk.len() > config.max_upload_bytes {
            return Err(too_large(config));
        }
        buffer.extend_from_slice(&chunk);
    }
    Ok(buffer.freeze())
}

/// Whether a body error came from the request body limit.
fn is_length_limit(error: &axum::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if current.is::<http_body_util::LengthLimitError>() {
            return true;
        }
        source = current.source();
    }
    false
}

/// Look up a capture by the id in the path.
async fn find(state: &AppState, id: &str) -> Result<(CaptureId, CaptureRecord), ApiError> {
    let id = CaptureId::parse(id).ok_or_else(ApiError::not_found)?;
    let record = state.store.find(&id).await?.ok_or_else(ApiError::not_found)?;
    Ok((id, record))
}

/// Record an opening in the background; a failure only gets logged.
fn touch(state: &AppState, id: CaptureId) {
    let store = state.store.clone();
    tokio::spawn(async move {
        if let Err(error) = store.touch(&id).await {
            tracing::warn!(%error, "could not record an opening");
        }
    });
}

async fn download(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let (id, record) = find(&state, &id).await?;
    let etag = format!("\"{}\"", record.sha256);
    let cache_headers = [
        (header::ETAG, etag.clone()),
        (header::CACHE_CONTROL, "public, max-age=31536000, immutable".to_string()),
    ];
    let unchanged = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.split(',').any(|tag| tag.trim() == etag || tag.trim() == "*"));
    if unchanged {
        return Ok((StatusCode::NOT_MODIFIED, cache_headers).into_response());
    }
    let bytes = state.store.file(&record).await?;
    touch(&state, id.clone());
    Ok((
        cache_headers,
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{id}.km003c\""),
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        bytes,
    )
        .into_response())
}

/// The public description of a capture. It never includes the meter's
/// serial number or UUID, the uploader or the delete token.
#[derive(Debug, Serialize, Deserialize)]
pub struct MetaResponse {
    pub id: String,
    pub url: String,
    pub file_url: String,
    pub name: Option<String>,
    pub size_bytes: i64,
    pub sha256: String,
    pub uploaded_at: chrono::DateTime<chrono::Utc>,
    /// The program that computed the summary.
    pub analyzer: String,
    pub analyzer_version: i32,
    /// `None` when the stored summary is from an analyzer this version
    /// cannot read.
    pub summary: Option<CaptureSummary>,
}

async fn meta(State(state): State<AppState>, Path(id): Path<String>) -> Result<Response, ApiError> {
    let (id, record) = find(&state, &id).await?;
    let config = &state.config;
    let body = MetaResponse {
        url: config.page_url(id.as_str()),
        file_url: config.file_url(id.as_str()),
        id: id.to_string(),
        summary: record.summary(),
        name: record.name,
        size_bytes: record.size_bytes,
        sha256: record.sha256,
        uploaded_at: record.uploaded_at,
        analyzer: ANALYZER_NAME.to_string(),
        analyzer_version: record.analyzer_version,
    };
    Ok(([(header::CACHE_CONTROL, "public, max-age=300")], Json(body)).into_response())
}

async fn remove(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(DeleteToken::from_text)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "token_required",
                "send the delete token as `Authorization: Bearer <token>`",
            )
        })?;
    let (id, record) = find(&state, &id).await?;
    if !token.matches(&record.delete_token_hash) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "wrong_token",
            "the delete token does not match",
        ));
    }
    if !state.store.delete(&id).await? {
        return Err(ApiError::not_found());
    }
    tracing::info!(id = %id, "deleted by its uploader");
    Ok(StatusCode::NO_CONTENT)
}

async fn link_page(State(state): State<AppState>, Path(id): Path<String>) -> Result<Response, ApiError> {
    let found = match CaptureId::parse(&id) {
        Some(id) => state.store.find(&id).await?.map(|record| (id, record)),
        None => None,
    };
    let Some((id, record)) = found else {
        return Ok((
            StatusCode::NOT_FOUND,
            [(header::CACHE_CONTROL, "no-store")],
            Html(page::not_found()),
        )
            .into_response());
    };
    let summary = record.summary();
    let title = summary.as_ref().map_or_else(
        || record.name.clone().unwrap_or_else(|| "KM003C recording".to_string()),
        |summary| summary.headline(record.name.as_deref()),
    );
    let description = summary.as_ref().map_or_else(
        || "A USB PD recording from a KM003C meter".to_string(),
        CaptureSummary::description,
    );
    let config = &state.config;
    let page = LinkPage {
        title: &title,
        description: &description,
        page_url: &config.page_url(id.as_str()),
        web_app_link: &config.web_app_link(id.as_str()),
    }
    .render();
    touch(&state, id);
    Ok(([(header::CACHE_CONTROL, "public, max-age=300")], Html(page)).into_response())
}
