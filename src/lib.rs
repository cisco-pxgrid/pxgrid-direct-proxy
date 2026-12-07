pub mod crowdstrike;

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Request, StatusCode},
    response::Response,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine};
use bytes::Bytes;
use futures_util::{stream, StreamExt};
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use thiserror::Error;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};
use url::Url;

static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub crowdstrike: Option<CrowdStrikeConfig>,
    pub listen: ListenConfig,
    pub target: TargetConfig,
    pub pagination: PaginationConfig,
    pub response: ResponseConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListenConfig {
    pub address: String,
    pub tls: TlsConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TlsConfig {
    pub certificate_directory: String,
    pub server_names: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CrowdStrikeConfig {
    #[serde(default)]
    pub enabled: bool,
    pub base_url: String,
    #[serde(default = "default_crowdstrike_timeout_seconds")]
    pub timeout_seconds: u64,
    #[serde(default = "default_crowdstrike_page_size")]
    pub page_size: u64,
    #[serde(default = "default_crowdstrike_lookback_days")]
    pub lookback_days: i64,
    #[serde(default = "default_crowdstrike_rate_limit_retries")]
    pub rate_limit_retries: u32,
    #[serde(default)]
    pub features: CrowdStrikeFeatures,
}

fn default_crowdstrike_timeout_seconds() -> u64 {
    120
}
fn default_crowdstrike_page_size() -> u64 {
    100
}
fn default_crowdstrike_lookback_days() -> i64 {
    7
}
fn default_crowdstrike_rate_limit_retries() -> u32 {
    3
}

#[derive(Debug, Clone, Deserialize)]
pub struct CrowdStrikeFeatures {
    #[serde(default = "default_true")]
    pub zta: bool,
    #[serde(default = "default_true")]
    pub alerts: bool,
    #[serde(default = "default_true")]
    pub detections: bool,
    #[serde(default = "default_true")]
    pub incidents: bool,
    #[serde(default = "default_true")]
    pub vulnerability_summary: bool,
    #[serde(default = "default_true")]
    pub policies: bool,
    #[serde(default = "default_true")]
    pub host_groups: bool,
    #[serde(default = "default_true")]
    pub unmanaged_assets: bool,
}

impl Default for CrowdStrikeFeatures {
    fn default() -> Self {
        Self {
            zta: true,
            alerts: true,
            detections: true,
            incidents: true,
            vulnerability_summary: true,
            policies: true,
            host_groups: true,
            unmanaged_assets: true,
        }
    }
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
pub struct TargetConfig {
    pub base_url: String,
    #[serde(default)]
    pub ca_bundle_path: Option<String>,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PaginationConfig {
    Offset {
        offset_parameter: String,
        page_size_parameter: String,
        start_offset: u64,
        page_size: u64,
    },
    Page {
        page_parameter: String,
        page_size_parameter: String,
        start_page: u64,
        page_size: u64,
    },
    NextLink {
        next_link_path: String,
    },
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResponseConfig {
    pub array_path: String,
    #[serde(default)]
    pub error_policy: ErrorPolicy,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ErrorPolicy {
    #[default]
    Terminate,
    Complete,
}

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("upstream request failed: {0}")]
    Upstream(UpstreamFailure),
    #[error("upstream returned HTTP {status}")]
    UpstreamStatus { status: StatusCode },
    #[error("upstream authentication failed with HTTP {status}")]
    Authentication { status: StatusCode },
    #[error("response JSON was invalid: {0}")]
    Json(#[from] serde_json::Error),
    #[error("JSON pointer {0:?} was not an array")]
    MissingArray(String),
    #[error("JSON pointer {0:?} was not a string")]
    MissingNext(String),
    #[error("next-page link points to a different origin")]
    UnsafeNextLink,
}

#[derive(Debug, Clone, Copy)]
pub enum UpstreamFailure {
    Timeout,
    Connection,
    ResponseBody,
    Request,
    CallerDisconnected,
}

impl std::fmt::Display for UpstreamFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Timeout => "timeout",
            Self::Connection => "connection",
            Self::ResponseBody => "response body read",
            Self::Request => "request",
            Self::CallerDisconnected => "caller disconnected",
        })
    }
}

pub async fn handle(request: Request<Body>, config: Arc<Config>, client: Client) -> Response {
    let request_id = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let query_parameter_count = request
        .uri()
        .query()
        .map(|query| query.matches('&').count() + 1)
        .unwrap_or(0);
    info!(request_id, %method, %path, query_parameter_count, "inbound request accepted");
    if request.method() != http::Method::GET {
        warn!(request_id, %method, "rejecting unsupported HTTP method");
        return plain_error(StatusCode::METHOD_NOT_ALLOWED, "GET only");
    }
    let query = request.uri().query().unwrap_or("").to_string();
    let authorization = match basic_authorization(request.headers()) {
        Ok(value) => value,
        Err(message) => {
            warn!(
                request_id,
                "rejecting request without valid HTTP Basic Authentication"
            );
            return basic_auth_error(&message);
        }
    };
    let incoming_header_count = request.headers().len();
    let headers = forward_headers(request.headers());
    info!(
        request_id,
        incoming_header_count,
        forwarded_header_count = headers.len(),
        "prepared inbound headers for upstream"
    );
    let (tx, mut rx) = mpsc::channel::<Result<Bytes, ProxyError>>(16);
    let task_config = config.clone();
    tokio::spawn(async move {
        if let Err(error) = stream_request(
            request_id,
            &client,
            &task_config,
            &path,
            &query,
            headers,
            authorization,
            tx.clone(),
        )
        .await
        {
            error!(
                request_id,
                error = %error_summary(&error),
                stop_reason = error_stop_reason(&error),
                "request failed"
            );
            let _ = tx.send(Err(error)).await;
        } else {
            info!(request_id, "request completed successfully");
        }
    });
    let first_chunk = match rx.recv().await {
        Some(Ok(chunk)) => chunk,
        Some(Err(error)) => return error_response(&error),
        None => return plain_error(StatusCode::BAD_GATEWAY, "upstream returned no response"),
    };
    let body = Body::from_stream(
        stream::once(async move { Ok::<Bytes, ProxyError>(first_chunk) })
            .chain(stream::unfold(rx, |mut rx| async {
                rx.recv().await.map(|item| (item, rx))
            })),
    );
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/json")
        .body(body)
        .unwrap()
}

pub fn load_config(path: &str) -> Result<Config, ProxyError> {
    let raw = std::fs::read_to_string(path).map_err(|e| ProxyError::Config(e.to_string()))?;
    serde_yaml::from_str(&raw).map_err(|e| ProxyError::Config(e.to_string()))
}

async fn stream_request(
    request_id: u64,
    client: &Client,
    config: &Config,
    path: &str,
    query: &str,
    headers: HeaderMap,
    authorization: HeaderValue,
    tx: mpsc::Sender<Result<Bytes, ProxyError>>,
) -> Result<(), ProxyError> {
    info!(
        request_id,
        mode = pagination_mode(&config.pagination),
        array_path = %config.response.array_path,
        error_policy = error_policy_name(&config.response.error_policy),
        query_parameter_names = %format_query_parameter_names(query),
        "starting paginated upstream request"
    );
    let mut query_pairs: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    match &config.pagination {
        PaginationConfig::Offset {
            offset_parameter,
            page_size_parameter,
            start_offset,
            page_size,
        } => {
            debug!(
                request_id,
                offset_parameter,
                page_size_parameter,
                start_offset,
                page_size,
                "configured offset pagination"
            );
            set_query(
                &mut query_pairs,
                offset_parameter,
                &start_offset.to_string(),
            );
            set_query(
                &mut query_pairs,
                page_size_parameter,
                &page_size.to_string(),
            );
        }
        PaginationConfig::Page {
            page_parameter,
            page_size_parameter,
            start_page,
            page_size,
        } => {
            debug!(
                request_id,
                page_parameter,
                page_size_parameter,
                start_page,
                page_size,
                "configured page pagination"
            );
            set_query(&mut query_pairs, page_parameter, &start_page.to_string());
            set_query(
                &mut query_pairs,
                page_size_parameter,
                &page_size.to_string(),
            );
        }
        PaginationConfig::NextLink { next_link_path } => {
            debug!(
                request_id,
                next_link_path, "configured next-link pagination"
            );
        }
    }
    let mut next_url: Option<String> = None;
    let mut first = true;
    let mut started = false;
    let mut emitted = false;
    let mut emitted_count = 0u64;
    let mut suffix = Bytes::new();
    let mut page_number = 0u64;
    loop {
        page_number += 1;
        let url = if let Some(next) = next_url.take() {
            next
        } else {
            build_url(&config.target.base_url, path, &query_pairs)?
        };
        let target_url = Url::parse(&url).map_err(|error| ProxyError::Config(error.to_string()))?;
        info!(
            request_id,
            page_number,
            target_path = %target_url.path(),
            query_parameter_names = %format_query_parameter_names_from_pairs(&query_pairs),
            "dispatching upstream page request"
        );
        let mut request = client
            .get(&url)
            .header(http::header::AUTHORIZATION, authorization.clone());
        for (name, value) in &headers {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(classify_request_error)?;
        let status = response.status();
        let upstream_headers = response.headers().clone();
        debug!(request_id, page_number, status = %status, "received upstream HTTP response");
        let body = response
            .text()
            .await
            .map_err(classify_response_body_error)?;
        if !status.is_success() {
            log_upstream_failure(
                request_id,
                page_number,
                status,
                &upstream_headers,
                body.len(),
                "unsuccessful HTTP status",
            );
            if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                error!(request_id, page_number, status = %status, "upstream rejected client credentials");
                return handle_error(
                    request_id,
                    page_number,
                    config,
                    tx,
                    ProxyError::Authentication { status },
                    started,
                    suffix.clone(),
                )
                .await;
            }
            warn!(request_id, page_number, status = %status, "upstream returned an error response");
            return handle_error(
                request_id,
                page_number,
                config,
                tx,
                ProxyError::UpstreamStatus { status },
                started,
                suffix.clone(),
            )
            .await;
        }
        let document: Value = match serde_json::from_str(&body) {
            Ok(document) => document,
            Err(error) => {
                log_upstream_failure(
                    request_id,
                    page_number,
                    status,
                    &upstream_headers,
                    body.len(),
                    "invalid JSON response",
                );
                error!(
                    request_id,
                    page_number,
                    line = error.line(),
                    column = error.column(),
                    "upstream JSON parsing failed"
                );
                return Err(ProxyError::Json(error));
            }
        };
        let items = document
            .pointer(&config.response.array_path)
            .and_then(Value::as_array)
            .ok_or_else(|| {
                log_upstream_failure(
                    request_id,
                    page_number,
                    status,
                    &upstream_headers,
                    body.len(),
                    "configured response array missing or not an array",
                );
                ProxyError::MissingArray(config.response.array_path.clone())
            })?;
        info!(
            request_id,
            page_number,
            item_count = items.len(),
            body_bytes = body.len(),
            "parsed upstream page"
        );
        if first {
            let (prefix, response_suffix) = split_document(&document, &config.response.array_path)?;
            suffix = response_suffix;
            send(&tx, prefix).await?;
            started = true;
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    send(&tx, Bytes::from(",")).await?;
                }
                send(&tx, serde_json::to_vec(item)?.into()).await?;
                emitted = true;
            }
            first = false;
        } else {
            // The first page already emitted the containing array's brackets. Append only items.
            for item in items {
                if emitted {
                    send(&tx, Bytes::from(",")).await?;
                }
                send(&tx, serde_json::to_vec(item)?.into()).await?;
                emitted = true;
            }
        }
        emitted_count += items.len() as u64;
        match &config.pagination {
            PaginationConfig::Offset {
                offset_parameter,
                page_size_parameter,
                start_offset,
                page_size,
            } => {
                let current = query_pairs
                    .iter()
                    .find(|(k, _)| k == offset_parameter)
                    .and_then(|(_, v)| v.parse::<u64>().ok())
                    .unwrap_or(*start_offset);
                if items.len() < *page_size as usize {
                    info!(
                        request_id,
                        page_number,
                        offset = current,
                        item_count = items.len(),
                        page_size,
                        stop_reason = "short_page",
                        "pagination stopped"
                    );
                    break;
                }
                set_query(
                    &mut query_pairs,
                    offset_parameter,
                    &(current + *page_size).to_string(),
                );
                debug!(
                    request_id,
                    page_number,
                    next_offset = current + *page_size,
                    page_size,
                    "offset pagination scheduled next page"
                );
                set_query(
                    &mut query_pairs,
                    page_size_parameter,
                    &page_size.to_string(),
                );
            }
            PaginationConfig::Page {
                page_parameter,
                page_size_parameter,
                start_page,
                page_size,
            } => {
                let current = query_pairs
                    .iter()
                    .find(|(k, _)| k == page_parameter)
                    .and_then(|(_, v)| v.parse::<u64>().ok())
                    .unwrap_or(*start_page);
                if items.len() < *page_size as usize {
                    info!(
                        request_id,
                        page_number,
                        page = current,
                        item_count = items.len(),
                        page_size,
                        stop_reason = "short_page",
                        "pagination stopped"
                    );
                    break;
                }
                set_query(&mut query_pairs, page_parameter, &(current + 1).to_string());
                set_query(
                    &mut query_pairs,
                    page_size_parameter,
                    &page_size.to_string(),
                );
                debug!(
                    request_id,
                    page_number,
                    next_page = current + 1,
                    page_size,
                    "page pagination scheduled next page"
                );
            }
            PaginationConfig::NextLink { next_link_path } => {
                next_url = match document.pointer(next_link_path) {
                    None | Some(Value::Null) => None,
                    Some(Value::String(value)) => {
                        match validated_next_url(&config.target.base_url, value) {
                            Ok(url) => {
                                let next_target = Url::parse(&url)
                                    .map_err(|error| ProxyError::Config(error.to_string()))?;
                                debug!(
                                    request_id,
                                    page_number,
                                    next_path = %next_target.path(),
                                    next_query_parameter_names = %format_query_parameter_names(
                                        next_target.query().unwrap_or("")
                                    ),
                                    "next-link pagination scheduled next page"
                                );
                                Some(url)
                            }
                            Err(error) => {
                                error!(
                                    request_id,
                                    page_number,
                                    stop_reason = "unsafe_next_link",
                                    error = %error_summary(&error),
                                    "pagination stopped"
                                );
                                return Err(error);
                            }
                        }
                    }
                    _ => {
                        log_upstream_failure(
                            request_id,
                            page_number,
                            status,
                            &upstream_headers,
                            body.len(),
                            "configured next-page link was not a string",
                        );
                        return Err(ProxyError::MissingNext(next_link_path.clone()));
                    }
                };
                if next_url.is_none() {
                    info!(
                        request_id,
                        page_number,
                        stop_reason = "no_next_link",
                        "pagination stopped"
                    );
                    break;
                }
                debug!(
                    request_id,
                    page_number, "next-link pagination found another page"
                );
            }
        }
    }
    if !first {
        send(&tx, suffix).await?;
    }
    info!(
        request_id,
        pages = page_number,
        items_emitted = emitted_count,
        completion_reason = "pagination_exhausted",
        "streamed consolidated JSON response"
    );
    Ok(())
}

async fn handle_error(
    request_id: u64,
    page_number: u64,
    config: &Config,
    tx: mpsc::Sender<Result<Bytes, ProxyError>>,
    error: ProxyError,
    emitted: bool,
    suffix: Bytes,
) -> Result<(), ProxyError> {
    if matches!(&error, ProxyError::Authentication { .. }) {
        error!(
            request_id,
            page_number,
            stop_reason = "authentication_failure",
            error = %error_summary(&error),
            "pagination stopped"
        );
        return Err(error);
    }
    match config.response.error_policy {
        ErrorPolicy::Complete if emitted => {
            warn!(
                request_id,
                page_number,
                stop_reason = "upstream_error_completed_partial",
                error = %error_summary(&error),
                "pagination stopped with a completed partial response"
            );
            send(&tx, suffix).await?;
            Ok(())
        }
        _ => {
            error!(
                request_id,
                page_number,
                stop_reason = "upstream_error_terminated",
                error = %error_summary(&error),
                "pagination stopped with an error"
            );
            Err(error)
        }
    }
}

async fn send(
    tx: &mpsc::Sender<Result<Bytes, ProxyError>>,
    bytes: Bytes,
) -> Result<(), ProxyError> {
    tx.send(Ok(bytes))
        .await
        .map_err(|_| ProxyError::Upstream(UpstreamFailure::CallerDisconnected))
}

fn build_url(base: &str, path: &str, pairs: &[(String, String)]) -> Result<String, ProxyError> {
    let mut url = Url::parse(base).map_err(|e| ProxyError::Config(e.to_string()))?;
    url.set_path(path);
    url.set_query(Some(
        &url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish(),
    ));
    Ok(url.to_string())
}

fn set_query(pairs: &mut Vec<(String, String)>, key: &str, value: &str) {
    pairs.retain(|(name, _)| name != key);
    pairs.push((key.into(), value.into()));
}

fn basic_authorization(headers: &HeaderMap) -> Result<HeaderValue, String> {
    let header = headers
        .get(http::header::AUTHORIZATION)
        .ok_or_else(|| "HTTP Basic Authentication is required".to_string())?;
    let value = header
        .to_str()
        .map_err(|_| "HTTP Basic Authentication is required".to_string())?;
    let (scheme, payload) = value
        .split_once(" ")
        .ok_or_else(|| "HTTP Basic Authentication is required".to_string())?;
    if !scheme.eq_ignore_ascii_case("basic") || payload.is_empty() {
        return Err("HTTP Basic Authentication is required".to_string());
    }
    let decoded = BASE64_STANDARD
        .decode(payload)
        .map_err(|_| "HTTP Basic Authentication is required".to_string())?;
    if !decoded.iter().any(|byte| *byte == 58) {
        return Err("HTTP Basic Authentication is required".to_string());
    }
    Ok(header.clone())
}

fn basic_auth_error(message: &str) -> Response {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header("content-type", "text/plain")
        .header("www-authenticate", r#"Basic realm="api-pagination-proxy""#)
        .body(Body::from(message.to_string()))
        .unwrap()
}

fn is_sensitive_header(name: &http::HeaderName) -> bool {
    let lower = name.as_str().to_ascii_lowercase();
    lower == "authorization"
        || lower == "proxy-authorization"
        || lower == "cookie"
        || lower == "set-cookie"
        || lower == "x-api-key"
        || lower == "api-key"
        || lower == "x-secret"
        || lower == "x-signature"
        || lower.contains("auth")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("credential")
}

fn validated_next_url(base: &str, next: &str) -> Result<String, ProxyError> {
    let base = Url::parse(base).map_err(|error| ProxyError::Config(error.to_string()))?;
    let next = Url::parse(next)
        .or_else(|_| base.join(next))
        .map_err(|error| ProxyError::MissingNext(error.to_string()))?;
    if next.scheme() != base.scheme()
        || next.host_str() != base.host_str()
        || next.port_or_known_default() != base.port_or_known_default()
    {
        return Err(ProxyError::UnsafeNextLink);
    }
    Ok(next.to_string())
}

fn forward_headers(input: &HeaderMap) -> HeaderMap {
    input
        .iter()
        .filter(|(name, _)| {
            name.as_str() != "host"
                && name.as_str() != "accept-encoding"
                && !is_sensitive_header(name)
        })
        .fold(HeaderMap::new(), |mut output, (name, value)| {
            output.append(name, value.clone());
            output
        })
}

fn plain_error(status: StatusCode, message: &str) -> Response {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain")
        .body(Body::from(message.to_string()))
        .unwrap()
}

fn log_upstream_failure(
    request_id: u64,
    page_number: u64,
    status: StatusCode,
    upstream_headers: &HeaderMap,
    response_bytes: usize,
    reason: &str,
) {
    error!(
        request_id,
        page_number,
        reason,
        status = %status,
        response_bytes,
        response_header_count = upstream_headers.len(),
        content_type = ?upstream_headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        "upstream response failed validation"
    );
}

fn error_response(error: &ProxyError) -> Response {
    let status = match error {
        ProxyError::Authentication { status } => *status,
        ProxyError::Config(_) => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_GATEWAY,
    };
    plain_error(status, client_error_message(error))
}

fn pagination_mode(pagination: &PaginationConfig) -> &'static str {
    match pagination {
        PaginationConfig::Offset { .. } => "offset",
        PaginationConfig::Page { .. } => "page",
        PaginationConfig::NextLink { .. } => "next_link",
    }
}

fn error_policy_name(policy: &ErrorPolicy) -> &'static str {
    match policy {
        ErrorPolicy::Terminate => "terminate",
        ErrorPolicy::Complete => "complete",
    }
}

fn error_summary(error: &ProxyError) -> String {
    match error {
        ProxyError::UpstreamStatus { status, .. } => format!("upstream HTTP status {status}"),
        ProxyError::Authentication { status } => {
            format!("upstream authentication failed with HTTP status {status}")
        }
        ProxyError::Config(_) => "configuration error".into(),
        ProxyError::Upstream(kind) => format!("upstream transport failure: {kind}"),
        ProxyError::Json(error) => {
            format!(
                "invalid upstream JSON at line {}, column {}",
                error.line(),
                error.column()
            )
        }
        ProxyError::MissingArray(path) => format!("missing array at JSON pointer {path:?}"),
        ProxyError::MissingNext(path) => format!("invalid next link at JSON pointer {path:?}"),
        ProxyError::UnsafeNextLink => "unsafe next-page link".into(),
    }
}

fn client_error_message(error: &ProxyError) -> &'static str {
    match error {
        ProxyError::Authentication { .. } => "upstream authentication failed",
        ProxyError::Config(_) => "proxy configuration error",
        ProxyError::UpstreamStatus { .. } => "upstream request failed",
        ProxyError::Upstream(_) => "upstream request failed",
        ProxyError::Json(_)
        | ProxyError::MissingArray(_)
        | ProxyError::MissingNext(_)
        | ProxyError::UnsafeNextLink => "upstream response was invalid",
    }
}

fn classify_request_error(error: reqwest::Error) -> ProxyError {
    let kind = if error.is_timeout() {
        UpstreamFailure::Timeout
    } else if error.is_connect() {
        UpstreamFailure::Connection
    } else {
        UpstreamFailure::Request
    };
    ProxyError::Upstream(kind)
}

fn classify_response_body_error(error: reqwest::Error) -> ProxyError {
    let kind = if error.is_timeout() {
        UpstreamFailure::Timeout
    } else {
        UpstreamFailure::ResponseBody
    };
    ProxyError::Upstream(kind)
}

fn format_query_parameter_names(query: &str) -> String {
    let pairs = url::form_urlencoded::parse(query.as_bytes());
    let names = pairs.map(|(name, _)| name.into_owned()).collect::<Vec<_>>();
    format_query_parameter_names_from_names(names)
}

fn format_query_parameter_names_from_pairs(pairs: &[(String, String)]) -> String {
    format_query_parameter_names_from_names(pairs.iter().map(|(name, _)| name.clone()).collect())
}

fn format_query_parameter_names_from_names(mut names: Vec<String>) -> String {
    names = names
        .into_iter()
        .map(|name| {
            let lower = name.to_ascii_lowercase();
            if lower.contains("auth")
                || lower.contains("credential")
                || lower.contains("password")
                || lower.contains("secret")
                || lower.contains("token")
                || lower.contains("api_key")
                || lower.contains("apikey")
            {
                "<redacted>".into()
            } else {
                name
            }
        })
        .collect();
    names.sort();
    names.dedup();
    if names.is_empty() {
        "<none>".into()
    } else {
        names.join(",")
    }
}

fn error_stop_reason(error: &ProxyError) -> &'static str {
    match error {
        ProxyError::Authentication { .. } => "authentication_failure",
        ProxyError::UpstreamStatus { .. } => "upstream_http_error",
        ProxyError::Upstream(_) => "upstream_transport_failure",
        ProxyError::Json(_) => "invalid_json",
        ProxyError::MissingArray(_) => "missing_array",
        ProxyError::MissingNext(_) => "invalid_next_link",
        ProxyError::UnsafeNextLink => "unsafe_next_link",
        ProxyError::Config(_) => "configuration_error",
    }
}

fn split_document(document: &Value, pointer: &str) -> Result<(Bytes, Bytes), ProxyError> {
    let array = document
        .pointer(pointer)
        .and_then(Value::as_array)
        .ok_or_else(|| ProxyError::MissingArray(pointer.into()))?;
    let mut prefix_doc = document.clone();
    let mut suffix_doc = document.clone();
    replace_pointer(
        &mut prefix_doc,
        pointer,
        Value::String("__STREAM_ARRAY__".into()),
    )?;
    replace_pointer(
        &mut suffix_doc,
        pointer,
        Value::String("__STREAM_ARRAY_END__".into()),
    )?;
    let serialized_prefix = String::from_utf8(serde_json::to_vec(&prefix_doc)?).unwrap();
    let marker = "\"__STREAM_ARRAY__\"";
    let marker_start = serialized_prefix
        .find(marker)
        .ok_or_else(|| ProxyError::MissingArray(pointer.into()))?;
    let prefix = format!("{}[", &serialized_prefix[..marker_start]);
    let serialized_suffix = String::from_utf8(serde_json::to_vec(&suffix_doc)?).unwrap();
    let end_marker = "\"__STREAM_ARRAY_END__\"";
    let end_start = serialized_suffix
        .find(end_marker)
        .ok_or_else(|| ProxyError::MissingArray(pointer.into()))?;
    let suffix = format!("]{}", &serialized_suffix[end_start + end_marker.len()..]);
    let _ = array;
    Ok((prefix.into(), suffix.into()))
}

fn replace_pointer(root: &mut Value, pointer: &str, replacement: Value) -> Result<(), ProxyError> {
    if pointer.is_empty() {
        *root = replacement;
        return Ok(());
    }
    let (parent, key) = pointer
        .rsplit_once('/')
        .ok_or_else(|| ProxyError::MissingArray(pointer.into()))?;
    let key = key.replace("~1", "/").replace("~0", "~");
    match root.pointer_mut(parent) {
        Some(Value::Object(map)) => {
            map.insert(key, replacement);
            Ok(())
        }
        _ => Err(ProxyError::MissingArray(pointer.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::get, Router};
    use std::convert::Infallible;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    #[test]
    fn preserves_document_shape_around_array() {
        let document: Value = serde_json::json!({"result": [{"id": 1}], "meta": {"ok": true}});
        let (prefix, suffix) = split_document(&document, "/result").unwrap();
        let output = format!(
            "{}{}{}",
            String::from_utf8(prefix.to_vec()).unwrap(),
            serde_json::json!({"id": 1}),
            String::from_utf8(suffix.to_vec()).unwrap()
        );
        assert_eq!(serde_json::from_str::<Value>(&output).unwrap(), document);
    }

    #[test]
    fn replaces_pagination_query_keys() {
        let mut pairs = vec![
            ("sysparm_limit".into(), "100".into()),
            ("x".into(), "y".into()),
        ];
        set_query(&mut pairs, "sysparm_limit", "10");
        assert_eq!(
            pairs,
            vec![
                ("x".into(), "y".into()),
                ("sysparm_limit".into(), "10".into())
            ]
        );
    }

    #[test]
    fn filters_authentication_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("host", "local.example".parse().unwrap());
        headers.insert("authorization", "Bearer secret".parse().unwrap());
        headers.insert("accept-encoding", "gzip".parse().unwrap());
        headers.insert("x-request-id", "abc".parse().unwrap());
        let forwarded = forward_headers(&headers);
        assert!(!forwarded.contains_key("host"));
        assert!(!forwarded.contains_key("authorization"));
        assert!(!forwarded.contains_key("accept-encoding"));
        assert_eq!(forwarded.get("x-request-id").unwrap(), "abc");
    }

    #[test]
    fn accepts_and_redacts_basic_authentication() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Basic dXNlcjpwYXNz".parse().unwrap());
        let authorization = basic_authorization(&headers).unwrap();
        assert_eq!(authorization, "Basic dXNlcjpwYXNz");
        assert!(is_sensitive_header(&http::HeaderName::from_static(
            "authorization"
        )));
        assert!(is_sensitive_header(&http::HeaderName::from_static(
            "cookie"
        )));
        assert!(is_sensitive_header(&http::HeaderName::from_static(
            "x-api-key"
        )));
    }

    #[test]
    fn rejects_non_basic_authentication() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer secret".parse().unwrap());
        assert!(basic_authorization(&headers).is_err());
    }

    #[test]
    fn next_link_must_stay_on_the_target_origin() {
        assert_eq!(
            validated_next_url("https://example.test/api", "/next").unwrap(),
            "https://example.test/next"
        );
        assert!(matches!(
            validated_next_url("https://example.test/api", "https://other.test/next"),
            Err(ProxyError::UnsafeNextLink)
        ));
    }

    #[tokio::test]
    async fn streaming_response_uses_valid_http_1_1_chunked_framing() {
        let app = Router::new().route(
            "/",
            get(|| async {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/plain")
                    .body(Body::from_stream(stream::iter([Ok::<Bytes, Infallible>(
                        Bytes::from_static(b"hello"),
                    )])))
                    .unwrap()
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        client.read_to_end(&mut raw).await.unwrap();
        server.abort();

        let response = String::from_utf8(raw).unwrap();
        assert!(
            response
                .to_ascii_lowercase()
                .contains("transfer-encoding: chunked\r\n"),
            "raw HTTP response: {response:?}"
        );
        assert!(response.ends_with("\r\n5\r\nhello\r\n0\r\n\r\n"));
    }
}
