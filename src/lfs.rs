use crate::auth::{AuthService, Operation};
use crate::config::ServerConfig;
use crate::error::{AppError, LFS_MEDIA_TYPE};
use crate::oss::OssClient;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use tracing::{debug, info, warn};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub auth: AuthService,
    pub oss: OssClient,
}

#[derive(Debug, Deserialize)]
pub struct BatchRequest {
    pub operation: String,
    #[serde(default)]
    pub transfers: Vec<String>,
    #[serde(default)]
    pub objects: Vec<RequestObject>,
    #[serde(default)]
    pub hash_algo: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RequestObject {
    pub oid: String,
    pub size: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BatchResponse {
    pub transfer: std::borrow::Cow<'static, str>,
    pub objects: Vec<ResponseObject>,
    pub hash_algo: std::borrow::Cow<'static, str>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ResponseObject {
    pub oid: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actions: Option<ObjectActions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ObjectError>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ObjectActions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download: Option<ActionLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload: Option<ActionLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify: Option<ActionLink>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ActionLink {
    pub href: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<HashMap<String, String>>,
    pub expires_in: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ObjectError {
    pub code: u16,
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub struct VerifyRequest {
    pub oid: String,
    pub size: i64,
}

pub fn build_router(state: AppState) -> Router {
    let trace_layer = TraceLayer::new_for_http().make_span_with(|req: &axum::http::Request<_>| {
        let redacted = redact_uri_path(req.uri().path());
        tracing::info_span!(
            "http_request",
            method = %req.method(),
            uri = %redacted,
        )
    });

    Router::new()
        .route("/healthz", get(healthz))
        .route("/{owner}/{repo}/objects/batch", post(handle_batch))
        .route("/{owner}/{repo}/info/lfs/objects/batch", post(handle_batch))
        .route("/{owner}/{repo}/verify", post(handle_verify))
        .route("/{owner}/{repo}/info/lfs/verify", post(handle_verify))
        .route("/{owner}/{repo}/locks/verify", post(handle_locks_verify))
        .route(
            "/{owner}/{repo}/info/lfs/locks/verify",
            post(handle_locks_verify),
        )
        // Optional repo-scoped path-token routes for zero-config private repositories
        .route(
            "/k/{path_token}/{owner}/{repo}/objects/batch",
            post(handle_path_token_batch),
        )
        .route(
            "/k/{path_token}/{owner}/{repo}/info/lfs/objects/batch",
            post(handle_path_token_batch),
        )
        .route(
            "/k/{path_token}/{owner}/{repo}/verify",
            post(handle_path_token_verify),
        )
        .route(
            "/k/{path_token}/{owner}/{repo}/info/lfs/verify",
            post(handle_path_token_verify),
        )
        .route(
            "/k/{path_token}/{owner}/{repo}/locks/verify",
            post(handle_path_token_locks_verify),
        )
        .route(
            "/k/{path_token}/{owner}/{repo}/info/lfs/locks/verify",
            post(handle_path_token_locks_verify),
        )
        .layer(RequestBodyLimitLayer::new(2 * 1024 * 1024))
        .layer(trace_layer)
        .with_state(state)
}

/// Redact the secret segment in `/k/<token>/...` URLs so tokens never appear in server logs.
pub fn redact_uri_path(path: &str) -> std::borrow::Cow<'_, str> {
    if let Some(rest) = path.strip_prefix("/k/") {
        if let Some((_, tail)) = rest.split_once('/') {
            return std::borrow::Cow::Owned(format!("/k/[REDACTED]/{tail}"));
        }
        return std::borrow::Cow::Borrowed("/k/[REDACTED]");
    }
    std::borrow::Cow::Borrowed(path)
}

/// Minimal no-op locks/verify handler so `git push` never emits noisy
/// "Remote does not support the Git LFS locking API" warnings on every push.
async fn handle_locks_verify(
    State(state): State<AppState>,
    Path((owner, raw_repo)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    serve_locks_verify(&state, &owner, &raw_repo, &headers, None).await
}

async fn handle_path_token_locks_verify(
    State(state): State<AppState>,
    Path((path_token, owner, raw_repo)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    serve_locks_verify(&state, &owner, &raw_repo, &headers, Some(&path_token)).await
}

async fn serve_locks_verify(
    state: &AppState,
    owner: &str,
    raw_repo: &str,
    headers: &HeaderMap,
    path_token: Option<&str>,
) -> Result<Response, AppError> {
    let repo = normalize_repo(raw_repo);
    validate_owner_repo(owner, repo)?;
    match path_token {
        Some(tok) => state
            .auth
            .authorize_path_token(tok, owner, repo, Operation::Upload)?,
        None => {
            state
                .auth
                .authorize(headers, owner, repo, Operation::Upload)
                .await?;
        }
    }

    let mut resp = (StatusCode::OK, r#"{"ours":[],"theirs":[]}"#).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(LFS_MEDIA_TYPE),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        r#"{"status":"ok"}"#,
    )
}

async fn handle_batch(
    State(state): State<AppState>,
    Path((owner, raw_repo)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    serve_batch(&state, &owner, &raw_repo, &headers, body, None).await
}

async fn handle_path_token_batch(
    State(state): State<AppState>,
    Path((path_token, owner, raw_repo)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    serve_batch(&state, &owner, &raw_repo, &headers, body, Some(&path_token)).await
}

async fn serve_batch(
    state: &AppState,
    owner: &str,
    raw_repo: &str,
    headers: &HeaderMap,
    body: Bytes,
    path_token: Option<&str>,
) -> Result<Response, AppError> {
    let repo = normalize_repo(raw_repo);
    validate_owner_repo(owner, repo)?;

    let req: BatchRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::Unprocessable(format!("invalid JSON body: {e}")))?;

    if let Some(algo) = &req.hash_algo {
        if algo != "sha256" {
            return Err(AppError::Unprocessable(format!(
                "unsupported hash_algo '{algo}', only 'sha256' is supported"
            )));
        }
    }

    if !req.transfers.is_empty() && !req.transfers.iter().any(|t| t == "basic") {
        return Err(AppError::Unprocessable(
            "only 'basic' transfer adapter is supported".to_string(),
        ));
    }

    if req.objects.len() > state.config.max_batch_objects {
        return Err(AppError::Unprocessable(format!(
            "batch contains {} objects, exceeding limit {}",
            req.objects.len(),
            state.config.max_batch_objects
        )));
    }

    let op = match req.operation.as_str() {
        "download" => Operation::Download,
        "upload" => Operation::Upload,
        other => {
            return Err(AppError::Unprocessable(format!(
                "unsupported operation '{other}'"
            )));
        }
    };

    match path_token {
        Some(tok) => state.auth.authorize_path_token(tok, owner, repo, op)?,
        None => state.auth.authorize(headers, owner, repo, op).await?,
    }

    let max_size = state.config.max_object_size_bytes;

    let objects = match op {
        Operation::Download => {
            process_download_batch(state, owner, repo, req.objects, max_size).await
        }
        Operation::Upload => {
            let auth_header = if path_token.is_some() {
                None
            } else {
                headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
            };
            process_upload_batch(state, owner, repo, req.objects, auth_header, path_token).await
        }
    };

    let auth_mode = if path_token.is_some() {
        "path_token"
    } else if op == Operation::Download && state.auth.is_public_read_repo(owner, repo) {
        "public_read"
    } else {
        "header"
    };

    info!(
        owner = %owner,
        repo = %repo,
        operation = %req.operation,
        count = objects.len(),
        auth_mode = auth_mode,
        "served LFS batch request"
    );

    let payload = serde_json::to_vec(&BatchResponse {
        transfer: std::borrow::Cow::Borrowed("basic"),
        objects,
        hash_algo: std::borrow::Cow::Borrowed("sha256"),
    })
    .map_err(|e| AppError::Internal(format!("failed to serialize response: {e}")))?;

    let mut resp = (StatusCode::OK, payload).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(LFS_MEDIA_TYPE),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn process_download_batch(
    state: &AppState,
    owner: &str,
    repo: &str,
    req_objects: Vec<RequestObject>,
    max_size: u64,
) -> Vec<ResponseObject> {
    let concurrency = state.config.oss_head_concurrency;
    if !state.config.download_check_exists {
        return stream::iter(req_objects)
            .map(|obj| async move {
                if let Some(err_obj) = validate_request_object(&obj, max_size) {
                    return err_obj;
                }
                let size = obj.size as u64;
                let key = state.config.oss.object_key(owner, repo, &obj.oid);
                match state.oss.presign_download(&key).await {
                    Ok(signed) => ResponseObject {
                        oid: obj.oid,
                        size,
                        authenticated: Some(true),
                        actions: Some(ObjectActions {
                            download: Some(ActionLink {
                                href: signed.href,
                                header: None,
                                expires_in: signed.expires_in,
                            }),
                            upload: None,
                            verify: None,
                        }),
                        error: None,
                    },
                    Err(e) => {
                        warn!(error = %e, oid = %obj.oid, "OSS presign failed during download batch");
                        ResponseObject {
                            oid: obj.oid,
                            size,
                            authenticated: None,
                            actions: None,
                            error: Some(ObjectError {
                                code: 500,
                                message: "Storage signing failed".to_string(),
                            }),
                        }
                    }
                }
            })
            .buffered(concurrency)
            .collect()
            .await;
    }

    stream::iter(req_objects)
        .map(|obj| async move {
            if let Some(err_obj) = validate_request_object(&obj, max_size) {
                return err_obj;
            }
            let size = obj.size as u64;
            let key = state.config.oss.object_key(owner, repo, &obj.oid);
            match state.oss.head_object(&key).await {
                Ok(Some(_)) => match state.oss.presign_download(&key).await {
                    Ok(signed) => ResponseObject {
                        oid: obj.oid,
                        size,
                        authenticated: Some(true),
                        actions: Some(ObjectActions {
                            download: Some(ActionLink {
                                href: signed.href,
                                header: None,
                                expires_in: signed.expires_in,
                            }),
                            upload: None,
                            verify: None,
                        }),
                        error: None,
                    },
                    Err(e) => {
                        warn!(error = %e, oid = %obj.oid, "OSS presign failed during download batch");
                        ResponseObject {
                            oid: obj.oid,
                            size,
                            authenticated: None,
                            actions: None,
                            error: Some(ObjectError {
                                code: 500,
                                message: "Storage signing failed".to_string(),
                            }),
                        }
                    }
                },
                Ok(None) => ResponseObject {
                    oid: obj.oid,
                    size,
                    authenticated: None,
                    actions: None,
                    error: Some(ObjectError {
                        code: 404,
                        message: "Object does not exist".to_string(),
                    }),
                },
                Err(e) => {
                    warn!(error = %e, oid = %obj.oid, "OSS HEAD check failed during download batch");
                    ResponseObject {
                        oid: obj.oid,
                        size,
                        authenticated: None,
                        actions: None,
                        error: Some(ObjectError {
                            code: 500,
                            message: "Storage availability check failed".to_string(),
                        }),
                    }
                }
            }
        })
        .buffered(concurrency)
        .collect()
        .await
}

async fn process_upload_batch(
    state: &AppState,
    owner: &str,
    repo: &str,
    req_objects: Vec<RequestObject>,
    auth_header: Option<String>,
    path_token: Option<&str>,
) -> Vec<ResponseObject> {
    let max_size = state.config.max_object_size_bytes;
    let concurrency = state.config.oss_head_concurrency;
    let verify_url_base = if state.config.enable_verify {
        state
            .config
            .public_url
            .as_ref()
            .map(|base| match path_token {
                Some(tok) => format!("{base}/k/{tok}/{owner}/{repo}/verify"),
                None => format!("{base}/{owner}/{repo}/verify"),
            })
    } else {
        None
    };

    stream::iter(req_objects)
        .map(|obj| {
            let verify_url = verify_url_base.clone();
            let auth_hdr = auth_header.clone();
            async move {
                if let Some(err_obj) = validate_request_object(&obj, max_size) {
                    return err_obj;
                }
                let size = obj.size as u64;
                let key = state.config.oss.object_key(owner, repo, &obj.oid);

                match state.oss.head_object(&key).await {
                    Ok(Some(meta)) if meta.size == size => {
                        debug!(oid = %obj.oid, size, "object already exists in OSS, skipping upload");
                        ResponseObject {
                            oid: obj.oid,
                            size,
                            authenticated: Some(true),
                            actions: None,
                            error: None,
                        }
                    }
                    Ok(_) => match state.oss.presign_upload(&key).await {
                        Ok(signed) => {
                            let verify = verify_url.map(|v_href| {
                                let mut h = HashMap::new();
                                if let Some(a) = auth_hdr {
                                    h.insert("Authorization".to_string(), a);
                                }
                                ActionLink {
                                    href: v_href,
                                    header: if h.is_empty() { None } else { Some(h) },
                                    expires_in: signed.expires_in,
                                }
                            });
                            let mut upload_headers = HashMap::new();
                            upload_headers.insert(
                                "Content-Type".to_string(),
                                "application/octet-stream".to_string(),
                            );
                            ResponseObject {
                                oid: obj.oid,
                                size,
                                authenticated: Some(true),
                                actions: Some(ObjectActions {
                                    download: None,
                                    upload: Some(ActionLink {
                                        href: signed.href,
                                        header: Some(upload_headers),
                                        expires_in: signed.expires_in,
                                    }),
                                    verify,
                                }),
                                error: None,
                            }
                        }
                        Err(e) => {
                            warn!(error = %e, oid = %obj.oid, "OSS presign failed during upload batch");
                            ResponseObject {
                                oid: obj.oid,
                                size,
                                authenticated: None,
                                actions: None,
                                error: Some(ObjectError {
                                    code: 500,
                                    message: "Storage signing failed".to_string(),
                                }),
                            }
                        }
                    },
                    Err(e) => {
                        warn!(error = %e, oid = %obj.oid, "OSS HEAD check failed during upload batch");
                        ResponseObject {
                            oid: obj.oid,
                            size,
                            authenticated: None,
                            actions: None,
                            error: Some(ObjectError {
                                code: 500,
                                message: "Storage availability check failed".to_string(),
                            }),
                        }
                    }
                }
            }
        })
        .buffered(concurrency)
        .collect()
        .await
}

async fn handle_verify(
    State(state): State<AppState>,
    Path((owner, raw_repo)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, AppError> {
    serve_verify(&state, &owner, &raw_repo, &headers, body, None).await
}

async fn handle_path_token_verify(
    State(state): State<AppState>,
    Path((path_token, owner, raw_repo)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, AppError> {
    serve_verify(&state, &owner, &raw_repo, &headers, body, Some(&path_token)).await
}

async fn serve_verify(
    state: &AppState,
    owner: &str,
    raw_repo: &str,
    headers: &HeaderMap,
    body: Bytes,
    path_token: Option<&str>,
) -> Result<StatusCode, AppError> {
    let repo = normalize_repo(raw_repo);
    validate_owner_repo(owner, repo)?;

    let req: VerifyRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::Unprocessable(format!("invalid JSON body: {e}")))?;

    if !is_valid_oid(&req.oid) || req.size < 0 {
        return Err(AppError::Unprocessable("invalid oid or size".to_string()));
    }

    match path_token {
        Some(tok) => state
            .auth
            .authorize_path_token(tok, owner, repo, Operation::Upload)?,
        None => {
            state
                .auth
                .authorize(headers, owner, repo, Operation::Upload)
                .await?;
        }
    }

    let expected_size = req.size as u64;
    let key = state.config.oss.object_key(owner, repo, &req.oid);
    match state.oss.head_object(&key).await {
        Ok(Some(meta)) if meta.size == expected_size => Ok(StatusCode::OK),
        Ok(Some(meta)) => Err(AppError::Unprocessable(format!(
            "object size mismatch: expected {expected_size}, stored {}",
            meta.size
        ))),
        Ok(None) => Err(AppError::NotFound(
            "uploaded object not found in storage".to_string(),
        )),
        Err(e) => {
            warn!(error = %e, oid = %req.oid, "verify HEAD request failed");
            Err(AppError::Upstream(
                "storage verification failed".to_string(),
            ))
        }
    }
}

fn normalize_repo(raw: &str) -> &str {
    raw.strip_suffix(".git").unwrap_or(raw)
}

fn validate_owner_repo(owner: &str, repo: &str) -> Result<(), AppError> {
    if !is_safe_segment(owner) || !is_safe_segment(repo) {
        return Err(AppError::BadRequest(
            "invalid owner or repository name".to_string(),
        ));
    }
    Ok(())
}

fn is_safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn validate_request_object(obj: &RequestObject, max_size: u64) -> Option<ResponseObject> {
    if !is_valid_oid(&obj.oid) {
        return Some(ResponseObject {
            oid: obj.oid.clone(),
            size: obj.size.max(0) as u64,
            authenticated: None,
            actions: None,
            error: Some(ObjectError {
                code: 422,
                message: "Invalid SHA-256 oid".to_string(),
            }),
        });
    }
    if obj.size < 0 || (obj.size as u64) > max_size {
        return Some(ResponseObject {
            oid: obj.oid.clone(),
            size: obj.size.max(0) as u64,
            authenticated: None,
            actions: None,
            error: Some(ObjectError {
                code: 422,
                message: format!("Object size must be between 0 and {max_size} bytes"),
            }),
        });
    }
    None
}

pub fn is_valid_oid(oid: &str) -> bool {
    oid.len() == 64 && oid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AuthConfig, EndpointSpec, OssAuthSource, OssConfig, StaticOssCredentials};
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    fn test_state() -> AppState {
        let oss_cfg = OssConfig {
            bucket: "example-bucket".to_string(),
            region: "cn-shanghai".to_string(),
            endpoint: EndpointSpec::parse("https://oss-cn-shanghai.aliyuncs.com").unwrap(),
            internal_endpoint: None,
            download_base_url: None,
            key_prefix: "lfs".to_string(),
            auth: OssAuthSource::Static(StaticOssCredentials {
                access_key_id: "AKIDTEST".to_string(),
                access_key_secret: "SECRETTEST".to_string(),
                security_token: None,
            }),
            presign_expires_secs: 900,
        };
        let cfg = ServerConfig {
            bind: "127.0.0.1:8080".parse().unwrap(),
            public_url: None,
            log_format: "pretty".to_string(),
            log_level: "info".to_string(),
            oss: oss_cfg.clone(),
            auth: AuthConfig {
                github_api_base_url: "https://api.github.com".to_string(),
                allowed_orgs: ["example-org".to_string()].into_iter().collect(),
                allowed_repos: Default::default(),
                public_read_repos: ["example-org/public-demo".to_string()]
                    .into_iter()
                    .collect(),
                cache_ttl_secs: 60,
                static_read_tokens: vec!["read-token".to_string()],
                static_write_tokens: vec!["write-token".to_string()],
                repo_path_tokens: vec![
                    crate::config::RepoPathToken {
                        repo_key: "example-org/demo".to_string(),
                        token: "demo_secret_rw_token_0123456789".to_string(),
                        allow_upload: true,
                    },
                    crate::config::RepoPathToken {
                        repo_key: "example-org/demo".to_string(),
                        token: "demo_secret_ro_token_0123456789".to_string(),
                        allow_upload: false,
                    },
                ],
            },
            download_check_exists: false,
            enable_verify: false,
            oss_head_concurrency: 8,
            max_batch_objects: 100,
            max_object_size_bytes: 1024 * 1024,
            auto_rotate: None,
        };
        AppState {
            auth: AuthService::new(cfg.auth.clone()).unwrap(),
            oss: OssClient::new(oss_cfg, false).unwrap(),
            config: Arc::new(cfg),
        }
    }

    #[tokio::test]
    async fn healthz_returns_ok() {
        let app = build_router(test_state());
        let resp = app
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn unauthenticated_batch_returns_401_with_www_authenticate() {
        let app = build_router(test_state());
        let oid = "a".repeat(64);
        let body = format!(r#"{{"operation":"download","objects":[{{"oid":"{oid}","size":10}}]}}"#);
        let resp = app
            .oneshot(
                Request::post("/example-org/demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));
    }

    #[tokio::test]
    async fn download_batch_returns_presigned_oss_url_and_strips_dot_git() {
        let app = build_router(test_state());
        let oid = "0123456789abcdef".repeat(4);
        let body = format!(
            r#"{{"operation":"download","transfers":["basic"],"objects":[{{"oid":"{oid}","size":42}}]}}"#
        );
        let resp = app
            .oneshot(
                Request::post("/example-org/demo.git/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .header(header::AUTHORIZATION, "Bearer read-token")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let parsed: BatchResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.transfer, "basic");
        assert_eq!(parsed.objects.len(), 1);
        let dl = parsed.objects[0]
            .actions
            .as_ref()
            .unwrap()
            .download
            .as_ref()
            .unwrap();
        assert!(dl.href.contains("/lfs/example-org/demo/objects/01/23/"));
        assert!(dl.href.contains("x-oss-signature-version=OSS4-HMAC-SHA256"));
    }

    #[tokio::test]
    async fn disallowed_org_returns_403() {
        let app = build_router(test_state());
        let oid = "a".repeat(64);
        let body = format!(r#"{{"operation":"download","objects":[{{"oid":"{oid}","size":10}}]}}"#);
        let resp = app
            .oneshot(
                Request::post("/other-org/demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .header(header::AUTHORIZATION, "Bearer read-token")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn readonly_static_token_cannot_upload() {
        let app = build_router(test_state());
        let oid = "b".repeat(64);
        let body = format!(r#"{{"operation":"upload","objects":[{{"oid":"{oid}","size":10}}]}}"#);
        let resp = app
            .oneshot(
                Request::post("/example-org/demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .header(header::AUTHORIZATION, "Bearer read-token")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        // Falls through static read token check to GitHub API where fake token gets 401/403/502
        assert_ne!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn redact_uri_path_masks_path_tokens() {
        assert_eq!(
            redact_uri_path("/k/super_secret_token_1234/org/repo/objects/batch"),
            "/k/[REDACTED]/org/repo/objects/batch"
        );
        assert_eq!(redact_uri_path("/k/onlytoken"), "/k/[REDACTED]");
        assert_eq!(
            redact_uri_path("/org/repo/objects/batch"),
            "/org/repo/objects/batch"
        );
    }

    #[tokio::test]
    async fn path_token_download_and_locks_verify_work_without_auth_header() {
        let app = build_router(test_state());
        let oid = "0123456789abcdef".repeat(4);
        let body = format!(
            r#"{{"operation":"download","transfers":["basic"],"objects":[{{"oid":"{oid}","size":42}}]}}"#
        );
        let resp = app
            .clone()
            .oneshot(
                Request::post("/k/demo_secret_rw_token_0123456789/example-org/demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let locks_resp = app
            .clone()
            .oneshot(
                Request::post("/k/demo_secret_rw_token_0123456789/example-org/demo/locks/verify")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(locks_resp.status(), StatusCode::OK);

        // Wrong token -> 403 (never 401 Basic challenge)
        let bad_resp = app
            .clone()
            .oneshot(
                Request::post("/k/wrong_token_0000000000/example-org/demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .body(Body::from(format!(
                        r#"{{"operation":"download","objects":[{{"oid":"{oid}","size":42}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::FORBIDDEN);

        // Cross-repo token -> 403
        let cross_resp = app
            .clone()
            .oneshot(
                Request::post(
                    "/k/demo_secret_rw_token_0123456789/example-org/other-repo/objects/batch",
                )
                .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                .body(Body::from(format!(
                    r#"{{"operation":"download","objects":[{{"oid":"{oid}","size":42}}]}}"#
                )))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_resp.status(), StatusCode::FORBIDDEN);

        // Read-only path token blocks upload -> 403
        let ro_up = app
            .oneshot(
                Request::post("/k/demo_secret_ro_token_0123456789/example-org/demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .body(Body::from(format!(
                        r#"{{"operation":"upload","objects":[{{"oid":"{oid}","size":42}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ro_up.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn public_read_repo_allows_anonymous_download_but_requires_auth_for_upload_and_locks() {
        let app = build_router(test_state());
        let oid = "0123456789abcdef".repeat(4);

        // Anonymous download succeeds with presigned URL scoped to the public repo
        let dl_resp = app
            .clone()
            .oneshot(
                Request::post("/example-org/public-demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .body(Body::from(format!(
                        r#"{{"operation":"download","transfers":["basic"],"objects":[{{"oid":"{oid}","size":42}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_resp.status(), StatusCode::OK);
        let dl_bytes = axum::body::to_bytes(dl_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let parsed: BatchResponse = serde_json::from_slice(&dl_bytes).unwrap();
        let href = &parsed.objects[0]
            .actions
            .as_ref()
            .unwrap()
            .download
            .as_ref()
            .unwrap()
            .href;
        assert!(href.contains("/lfs/example-org/public-demo/objects/01/23/"));
        assert!(href.contains("x-oss-signature-version=OSS4-HMAC-SHA256"));

        // Anonymous upload is rejected with 401 + WWW-Authenticate
        let up_resp = app
            .clone()
            .oneshot(
                Request::post("/example-org/public-demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .body(Body::from(format!(
                        r#"{{"operation":"upload","objects":[{{"oid":"{oid}","size":42}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_resp.status(), StatusCode::UNAUTHORIZED);
        assert!(up_resp.headers().contains_key(header::WWW_AUTHENTICATE));

        // Anonymous locks/verify is rejected with 401
        let locks_resp = app
            .clone()
            .oneshot(
                Request::post("/example-org/public-demo/locks/verify")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(locks_resp.status(), StatusCode::UNAUTHORIZED);

        // Private sibling repo in the same org still rejects anonymous downloads with 401
        let priv_resp = app
            .oneshot(
                Request::post("/example-org/demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .body(Body::from(format!(
                        r#"{{"operation":"download","objects":[{{"oid":"{oid}","size":42}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(priv_resp.status(), StatusCode::UNAUTHORIZED);
    }
}
