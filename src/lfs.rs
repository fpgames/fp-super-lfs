use crate::auth::{AuthService, CallerScope, Operation};
use crate::config::ServerConfig;
use crate::error::{AppError, LFS_MEDIA_TYPE};
use crate::oss::{OssClient, VerifyDigestResult};
use crate::staging::StagingQuotaTracker;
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
    pub staging_quota: StagingQuotaTracker,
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

#[derive(Debug, Deserialize)]
pub struct StagingStatusRequest {
    #[serde(default)]
    pub contributor_id: Option<u64>,
    #[serde(default)]
    pub objects: Vec<RequestObject>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StagingStatusResponse {
    pub objects: Vec<StagingObjectStatus>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StagingObjectStatus {
    pub oid: String,
    pub size: u64,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub staged_contributor_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_size: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub struct StagingPromoteRequest {
    pub contributor_id: u64,
    #[serde(default)]
    pub objects: Vec<RequestObject>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StagingPromoteResponse {
    pub promoted: usize,
    pub already_in_production: usize,
    pub failed: usize,
    pub results: Vec<StagingPromoteResult>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StagingPromoteResult {
    pub oid: String,
    pub size: u64,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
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
        // Public-repo fork staging management routes (maintainer / repo-scoped promote token only)
        .route(
            "/{owner}/{repo}/staging/status",
            post(handle_staging_status),
        )
        .route(
            "/{owner}/{repo}/info/lfs/staging/status",
            post(handle_staging_status),
        )
        .route(
            "/{owner}/{repo}/staging/promote",
            post(handle_staging_promote),
        )
        .route(
            "/{owner}/{repo}/info/lfs/staging/promote",
            post(handle_staging_promote),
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

    let scope = match path_token {
        Some(tok) => {
            state.auth.authorize_path_token(tok, owner, repo, op)?;
            if op == Operation::Upload {
                CallerScope::Maintainer
            } else {
                CallerScope::AuthenticatedReadOnly {
                    github_user_id: None,
                    github_login: None,
                }
            }
        }
        None => {
            state
                .auth
                .authorize_with_scope(headers, owner, repo, op)
                .await?
        }
    };

    let max_size = state.config.max_object_size_bytes;
    let is_fork_staging_repo = state.auth.is_fork_staging_repo(owner, repo);

    let objects = match op {
        Operation::Download => match &scope {
            CallerScope::Maintainer if is_fork_staging_repo => {
                process_download_batch_with_staging(state, owner, repo, req.objects, max_size, None)
                    .await
            }
            CallerScope::AuthenticatedReadOnly {
                github_user_id: Some(uid),
                ..
            }
            | CallerScope::ForkStaging {
                github_user_id: uid,
                ..
            } if is_fork_staging_repo => {
                process_download_batch_with_staging(
                    state,
                    owner,
                    repo,
                    req.objects,
                    max_size,
                    Some(*uid),
                )
                .await
            }
            _ => process_download_batch(state, owner, repo, req.objects, max_size).await,
        },
        Operation::Upload => {
            let auth_header = if path_token.is_some() {
                None
            } else {
                headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
            };
            match &scope {
                CallerScope::ForkStaging {
                    github_user_id,
                    github_login,
                } => {
                    process_fork_staging_upload_batch(
                        state,
                        owner,
                        repo,
                        req.objects,
                        auth_header,
                        *github_user_id,
                        github_login,
                    )
                    .await
                }
                _ => {
                    process_upload_batch(state, owner, repo, req.objects, auth_header, path_token)
                        .await
                }
            }
        }
    };

    let auth_mode = if path_token.is_some() {
        "path_token"
    } else {
        match &scope {
            CallerScope::AnonymousPublicRead => "public_read",
            CallerScope::ForkStaging { .. } => "fork_staging",
            CallerScope::Maintainer => "maintainer",
            CallerScope::AuthenticatedReadOnly { .. } => "header",
        }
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
                    Ok(Some(meta)) => {
                        warn!(
                            owner,
                            repo,
                            oid = %obj.oid,
                            stored_size = meta.size,
                            requested_size = size,
                            "refusing upload that would overwrite existing OSS object with mismatched size"
                        );
                        ResponseObject {
                            oid: obj.oid,
                            size,
                            authenticated: None,
                            actions: None,
                            error: Some(ObjectError {
                                code: 422,
                                message: format!(
                                    "Object already exists with size {} (requested {size}); refusing overwrite",
                                    meta.size
                                ),
                            }),
                        }
                    }
                    Ok(None) => match state.oss.presign_upload(&key).await {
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

async fn process_download_batch_with_staging(
    state: &AppState,
    owner: &str,
    repo: &str,
    req_objects: Vec<RequestObject>,
    max_size: u64,
    contributor_filter: Option<u64>,
) -> Vec<ResponseObject> {
    let concurrency = state.config.oss_head_concurrency;

    stream::iter(req_objects)
        .map(|obj| async move {
            if let Some(err_obj) = validate_request_object(&obj, max_size) {
                return err_obj;
            }
            let size = obj.size as u64;
            let prod_key = state.config.oss.object_key(owner, repo, &obj.oid);

            let resolved_key = match state.oss.head_object(&prod_key).await {
                Ok(Some(_)) => Some(prod_key),
                Ok(None) => match contributor_filter {
                    Some(uid) => {
                        let stg_key = state
                            .config
                            .oss
                            .staging_object_key(owner, repo, &obj.oid, uid);
                        match state.oss.head_object(&stg_key).await {
                            Ok(Some(meta)) if meta.size == size => Some(stg_key),
                            Ok(_) => None,
                            Err(e) => {
                                warn!(
                                    error = %e,
                                    oid = %obj.oid,
                                    contributor_id = uid,
                                    "OSS HEAD check failed on staging download fallback"
                                );
                                return ResponseObject {
                                    oid: obj.oid,
                                    size,
                                    authenticated: None,
                                    actions: None,
                                    error: Some(ObjectError {
                                        code: 500,
                                        message: "Storage availability check failed".to_string(),
                                    }),
                                };
                            }
                        }
                    }
                    None => {
                        let stg_prefix =
                            state.config.oss.staging_oid_prefix(owner, repo, &obj.oid);
                        match state.oss.list_objects_v2(&stg_prefix, None).await {
                            Ok(page) => page
                                .objects
                                .into_iter()
                                .find(|(_, stored_size)| *stored_size == size)
                                .map(|(key, _)| key),
                            Err(e) => {
                                warn!(
                                    error = %e,
                                    oid = %obj.oid,
                                    "OSS ListObjectsV2 failed on maintainer staging preview"
                                );
                                return ResponseObject {
                                    oid: obj.oid,
                                    size,
                                    authenticated: None,
                                    actions: None,
                                    error: Some(ObjectError {
                                        code: 500,
                                        message: "Storage availability check failed".to_string(),
                                    }),
                                };
                            }
                        }
                    }
                },
                Err(e) => {
                    warn!(error = %e, oid = %obj.oid, "OSS HEAD check failed during staging-aware download");
                    return ResponseObject {
                        oid: obj.oid,
                        size,
                        authenticated: None,
                        actions: None,
                        error: Some(ObjectError {
                            code: 500,
                            message: "Storage availability check failed".to_string(),
                        }),
                    };
                }
            };

            let Some(key) = resolved_key else {
                return ResponseObject {
                    oid: obj.oid,
                    size,
                    authenticated: None,
                    actions: None,
                    error: Some(ObjectError {
                        code: 404,
                        message: "Object does not exist".to_string(),
                    }),
                };
            };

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
                    warn!(error = %e, oid = %obj.oid, "OSS presign failed during staging-aware download");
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
        .await
}

async fn process_fork_staging_upload_batch(
    state: &AppState,
    owner: &str,
    repo: &str,
    req_objects: Vec<RequestObject>,
    auth_header: Option<String>,
    contributor_id: u64,
    contributor_login: &str,
) -> Vec<ResponseObject> {
    let concurrency = state.config.oss_head_concurrency;
    let max_size = state
        .config
        .max_object_size_bytes
        .min(state.config.auth.fork_staging.max_object_bytes);
    let repo_key_lower = format!(
        "{}/{}",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase()
    );
    let verify_url_base = if state.config.enable_verify {
        state
            .config
            .public_url
            .as_ref()
            .map(|base| format!("{base}/{owner}/{repo}/verify"))
    } else {
        None
    };

    stream::iter(req_objects)
        .map(|obj| {
            let verify_url = verify_url_base.clone();
            let auth_hdr = auth_header.clone();
            let repo_key = repo_key_lower.clone();
            async move {
                if !is_valid_oid(&obj.oid) {
                    return ResponseObject {
                        oid: obj.oid,
                        size: obj.size.max(0) as u64,
                        authenticated: None,
                        actions: None,
                        error: Some(ObjectError {
                            code: 422,
                            message: "Invalid SHA-256 oid".to_string(),
                        }),
                    };
                }
                if obj.size < 0 || (obj.size as u64) > max_size {
                    return ResponseObject {
                        oid: obj.oid,
                        size: obj.size.max(0) as u64,
                        authenticated: None,
                        actions: None,
                        error: Some(ObjectError {
                            code: 422,
                            message: format!(
                                "Fork staging object size must be between 0 and {max_size} bytes"
                            ),
                        }),
                    };
                }

                let size = obj.size as u64;
                let prod_key = state.config.oss.object_key(owner, repo, &obj.oid);
                match state.oss.head_object(&prod_key).await {
                    Ok(Some(meta)) if meta.size == size => {
                        debug!(
                            oid = %obj.oid,
                            size,
                            contributor_id,
                            "object already exists in production OSS, skipping fork staging upload"
                        );
                        return ResponseObject {
                            oid: obj.oid,
                            size,
                            authenticated: Some(true),
                            actions: None,
                            error: None,
                        };
                    }
                    Ok(Some(meta)) => {
                        warn!(
                            owner,
                            repo,
                            oid = %obj.oid,
                            contributor_id,
                            stored_size = meta.size,
                            requested_size = size,
                            "refusing fork staging upload for OID that already exists in production with different size"
                        );
                        return ResponseObject {
                            oid: obj.oid,
                            size,
                            authenticated: None,
                            actions: None,
                            error: Some(ObjectError {
                                code: 422,
                                message: format!(
                                    "Object already exists in production with size {} (requested {size}); refusing staging upload",
                                    meta.size
                                ),
                            }),
                        };
                    }
                    Ok(None) => {}
                    Err(e) => {
                        warn!(error = %e, oid = %obj.oid, "OSS production HEAD check failed during fork staging upload");
                        return ResponseObject {
                            oid: obj.oid,
                            size,
                            authenticated: None,
                            actions: None,
                            error: Some(ObjectError {
                                code: 500,
                                message: "Storage availability check failed".to_string(),
                            }),
                        };
                    }
                }

                let stg_key = state
                    .config
                    .oss
                    .staging_object_key(owner, repo, &obj.oid, contributor_id);
                match state.oss.head_object(&stg_key).await {
                    Ok(Some(meta)) if meta.size == size => {
                        debug!(
                            oid = %obj.oid,
                            size,
                            contributor_id,
                            "object already exists in contributor staging slot, skipping upload"
                        );
                        return ResponseObject {
                            oid: obj.oid,
                            size,
                            authenticated: Some(true),
                            actions: None,
                            error: None,
                        };
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!(error = %e, oid = %obj.oid, "OSS staging HEAD check failed during fork staging upload");
                        return ResponseObject {
                            oid: obj.oid,
                            size,
                            authenticated: None,
                            actions: None,
                            error: Some(ObjectError {
                                code: 500,
                                message: "Storage availability check failed".to_string(),
                            }),
                        };
                    }
                }

                if let Err(quota_err) =
                    state
                        .staging_quota
                        .try_reserve_one(&repo_key, contributor_id, size)
                {
                    warn!(
                        owner,
                        repo,
                        contributor_id,
                        contributor_login,
                        oid = %obj.oid,
                        size,
                        reason = %quota_err,
                        "fork staging quota exceeded"
                    );
                    return ResponseObject {
                        oid: obj.oid,
                        size,
                        authenticated: None,
                        actions: None,
                        error: Some(ObjectError {
                            code: 429,
                            message: quota_err.to_string(),
                        }),
                    };
                }

                match state.oss.presign_upload(&stg_key).await {
                    Ok(signed) => {
                        info!(
                            owner,
                            repo,
                            contributor_id,
                            contributor_login,
                            oid = %obj.oid,
                            size,
                            "issued fork staging presigned upload"
                        );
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
                        warn!(error = %e, oid = %obj.oid, "OSS presign failed during fork staging upload");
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
            }
        })
        .buffered(concurrency)
        .collect()
        .await
}

async fn handle_staging_status(
    State(state): State<AppState>,
    Path((owner, raw_repo)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    let repo = normalize_repo(&raw_repo);
    validate_owner_repo(&owner, repo)?;
    state
        .auth
        .authorize_staging_admin(&headers, &owner, repo)
        .await?;

    let req: StagingStatusRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::Unprocessable(format!("invalid JSON body: {e}")))?;

    if req.objects.len() > state.config.max_batch_objects {
        return Err(AppError::Unprocessable(format!(
            "request contains {} objects, exceeding limit {}",
            req.objects.len(),
            state.config.max_batch_objects
        )));
    }
    for obj in &req.objects {
        if !is_valid_oid(&obj.oid) || obj.size < 0 {
            return Err(AppError::Unprocessable(format!(
                "invalid oid '{}' or negative size {}",
                obj.oid, obj.size
            )));
        }
    }

    let concurrency = state.config.oss_head_concurrency;
    let contributor_id = req.contributor_id;
    let state_ref = &state;
    let owner_ref = owner.as_str();

    let results: Vec<Result<StagingObjectStatus, AppError>> = stream::iter(req.objects)
        .map(|obj| async move {
            let size = obj.size as u64;
            let prod_key = state_ref.config.oss.object_key(owner_ref, repo, &obj.oid);
            match state_ref.oss.head_object(&prod_key).await {
                Ok(Some(meta)) if meta.size == size => {
                    return Ok(StagingObjectStatus {
                        oid: obj.oid,
                        size,
                        state: "production".to_string(),
                        staged_contributor_id: None,
                        stored_size: Some(meta.size),
                    });
                }
                Ok(Some(meta)) => {
                    return Ok(StagingObjectStatus {
                        oid: obj.oid,
                        size,
                        state: "production_size_mismatch".to_string(),
                        staged_contributor_id: None,
                        stored_size: Some(meta.size),
                    });
                }
                Ok(None) => {}
                Err(e) => {
                    warn!(error = %e, oid = %obj.oid, "OSS production HEAD failed in staging/status");
                    return Err(AppError::Upstream(
                        "storage availability check failed".to_string(),
                    ));
                }
            }

            if let Some(uid) = contributor_id {
                let stg_key = state_ref
                    .config
                    .oss
                    .staging_object_key(owner_ref, repo, &obj.oid, uid);
                match state_ref.oss.head_object(&stg_key).await {
                    Ok(Some(meta)) if meta.size == size => Ok(StagingObjectStatus {
                        oid: obj.oid,
                        size,
                        state: "staged".to_string(),
                        staged_contributor_id: Some(uid),
                        stored_size: Some(meta.size),
                    }),
                    Ok(Some(meta)) => Ok(StagingObjectStatus {
                        oid: obj.oid,
                        size,
                        state: "size_mismatch".to_string(),
                        staged_contributor_id: Some(uid),
                        stored_size: Some(meta.size),
                    }),
                    Ok(None) => Ok(StagingObjectStatus {
                        oid: obj.oid,
                        size,
                        state: "missing".to_string(),
                        staged_contributor_id: None,
                        stored_size: None,
                    }),
                    Err(e) => {
                        warn!(error = %e, oid = %obj.oid, "OSS staging HEAD failed in staging/status");
                        Err(AppError::Upstream(
                            "storage availability check failed".to_string(),
                        ))
                    }
                }
            } else {
                let stg_prefix =
                    state_ref
                        .config
                        .oss
                        .staging_oid_prefix(owner_ref, repo, &obj.oid);
                match state_ref.oss.list_objects_v2(&stg_prefix, None).await {
                    Ok(page) => {
                        if let Some((key, stored_size)) =
                            page.objects.iter().find(|(_, sz)| *sz == size)
                        {
                            let uid = key
                                .strip_prefix(&stg_prefix)
                                .and_then(|tail| tail.parse::<u64>().ok());
                            Ok(StagingObjectStatus {
                                oid: obj.oid,
                                size,
                                state: "staged".to_string(),
                                staged_contributor_id: uid,
                                stored_size: Some(*stored_size),
                            })
                        } else if let Some((key, stored_size)) = page.objects.first() {
                            let uid = key
                                .strip_prefix(&stg_prefix)
                                .and_then(|tail| tail.parse::<u64>().ok());
                            Ok(StagingObjectStatus {
                                oid: obj.oid,
                                size,
                                state: "size_mismatch".to_string(),
                                staged_contributor_id: uid,
                                stored_size: Some(*stored_size),
                            })
                        } else {
                            Ok(StagingObjectStatus {
                                oid: obj.oid,
                                size,
                                state: "missing".to_string(),
                                staged_contributor_id: None,
                                stored_size: None,
                            })
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, oid = %obj.oid, "OSS staging LIST failed in staging/status");
                        Err(AppError::Upstream(
                            "storage availability check failed".to_string(),
                        ))
                    }
                }
            }
        })
        .buffered(concurrency)
        .collect()
        .await;

    let mut objects = Vec::with_capacity(results.len());
    for item in results {
        objects.push(item?);
    }

    let payload = serde_json::to_vec(&StagingStatusResponse { objects })
        .map_err(|e| AppError::Internal(format!("failed to serialize staging status: {e}")))?;
    let mut resp = (StatusCode::OK, payload).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn handle_staging_promote(
    State(state): State<AppState>,
    Path((owner, raw_repo)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    let repo = normalize_repo(&raw_repo);
    validate_owner_repo(&owner, repo)?;
    state
        .auth
        .authorize_staging_admin(&headers, &owner, repo)
        .await?;

    let req: StagingPromoteRequest = serde_json::from_slice(&body)
        .map_err(|e| AppError::Unprocessable(format!("invalid JSON body: {e}")))?;

    if req.contributor_id == 0 {
        return Err(AppError::Unprocessable(
            "contributor_id must be a positive GitHub user ID".to_string(),
        ));
    }
    if req.objects.len() > state.config.max_batch_objects {
        return Err(AppError::Unprocessable(format!(
            "request contains {} objects, exceeding limit {}",
            req.objects.len(),
            state.config.max_batch_objects
        )));
    }

    // Validate and deduplicate by OID so duplicate LFS pointers in one PR never race
    // during CopyObject + DeleteObject.
    let mut seen_sizes: HashMap<String, u64> = HashMap::new();
    let mut unique_objects: Vec<(String, u64)> = Vec::with_capacity(req.objects.len());
    for obj in req.objects {
        if !is_valid_oid(&obj.oid) || obj.size < 0 {
            return Err(AppError::Unprocessable(format!(
                "invalid oid '{}' or negative size {}",
                obj.oid, obj.size
            )));
        }
        let size = obj.size as u64;
        if let Some(&prev_size) = seen_sizes.get(&obj.oid) {
            if prev_size != size {
                return Err(AppError::Unprocessable(format!(
                    "conflicting sizes ({prev_size} vs {size}) for duplicate oid '{}'",
                    obj.oid
                )));
            }
            continue;
        }
        seen_sizes.insert(obj.oid.clone(), size);
        unique_objects.push((obj.oid, size));
    }

    let contributor_id = req.contributor_id;
    let max_size = state
        .config
        .max_object_size_bytes
        .min(state.config.auth.fork_staging.max_object_bytes);
    // Keep concurrent streaming SHA-256 verification bounded for small container memory limits.
    let promote_concurrency = state.config.oss_head_concurrency.clamp(1, 4);
    let state_ref = &state;
    let owner_ref = owner.as_str();

    let results: Vec<StagingPromoteResult> = stream::iter(unique_objects)
        .map(|(oid, size)| async move {
            let prod_key = state_ref.config.oss.object_key(owner_ref, repo, &oid);
            let stg_key =
                state_ref
                    .config
                    .oss
                    .staging_object_key(owner_ref, repo, &oid, contributor_id);

            match state_ref.oss.head_object(&prod_key).await {
                Ok(Some(meta)) if meta.size == size => {
                    if let Err(e) = state_ref.oss.delete_object(&stg_key).await {
                        debug!(
                            error = %e,
                            oid = %oid,
                            contributor_id,
                            "best-effort cleanup of redundant staging object failed"
                        );
                    }
                    return StagingPromoteResult {
                        oid,
                        size,
                        status: "already_in_production".to_string(),
                        error: None,
                    };
                }
                Ok(Some(meta)) => {
                    return StagingPromoteResult {
                        oid,
                        size,
                        status: "failed".to_string(),
                        error: Some(format!(
                            "production object exists with unexpected size {}",
                            meta.size
                        )),
                    };
                }
                Ok(None) => {}
                Err(e) => {
                    warn!(error = %e, oid = %oid, "production HEAD check failed during promote");
                    return StagingPromoteResult {
                        oid,
                        size,
                        status: "failed".to_string(),
                        error: Some("storage availability check failed".to_string()),
                    };
                }
            }

            if size > max_size {
                return StagingPromoteResult {
                    oid,
                    size,
                    status: "failed".to_string(),
                    error: Some(format!(
                        "object size {size} exceeds fork staging limit {max_size} bytes"
                    )),
                };
            }

            match state_ref
                .oss
                .verify_object_sha256(&stg_key, &oid, size)
                .await
            {
                Ok(VerifyDigestResult::Ok) => {}
                Ok(VerifyDigestResult::NotFound) => {
                    return StagingPromoteResult {
                        oid,
                        size,
                        status: "failed".to_string(),
                        error: Some("object not found in contributor staging area".to_string()),
                    };
                }
                Ok(VerifyDigestResult::SizeMismatch { actual }) => {
                    warn!(
                        owner = owner_ref,
                        repo,
                        contributor_id,
                        oid = %oid,
                        expected_size = size,
                        actual_size = actual,
                        "deleting staged object with mismatched size during promote"
                    );
                    let _ = state_ref.oss.delete_object(&stg_key).await;
                    return StagingPromoteResult {
                        oid,
                        size,
                        status: "failed".to_string(),
                        error: Some(format!(
                            "staged object size mismatch: expected {size}, actual {actual}"
                        )),
                    };
                }
                Ok(VerifyDigestResult::Sha256Mismatch { actual_oid }) => {
                    warn!(
                        owner = owner_ref,
                        repo,
                        contributor_id,
                        expected_oid = %oid,
                        actual_oid = %actual_oid,
                        "deleting poisoned staged object with SHA-256 mismatch during promote"
                    );
                    let _ = state_ref.oss.delete_object(&stg_key).await;
                    let msg = format!(
                        "staged object SHA-256 mismatch: expected {oid}, actual {actual_oid}"
                    );
                    return StagingPromoteResult {
                        oid,
                        size,
                        status: "failed".to_string(),
                        error: Some(msg),
                    };
                }
                Err(e) => {
                    warn!(error = %e, oid = %oid, "failed to verify staged object digest");
                    return StagingPromoteResult {
                        oid,
                        size,
                        status: "failed".to_string(),
                        error: Some("failed to stream-verify staged object".to_string()),
                    };
                }
            }

            if let Err(e) = state_ref.oss.copy_object(&stg_key, &prod_key).await {
                warn!(error = %e, oid = %oid, "OSS CopyObject failed during promote");
                return StagingPromoteResult {
                    oid,
                    size,
                    status: "failed".to_string(),
                    error: Some("failed to promote object into production storage".to_string()),
                };
            }

            if let Err(e) = state_ref.oss.delete_object(&stg_key).await {
                warn!(
                    error = %e,
                    oid = %oid,
                    contributor_id,
                    "promoted object successfully, but failed to delete staging copy"
                );
            }

            StagingPromoteResult {
                oid,
                size,
                status: "promoted".to_string(),
                error: None,
            }
        })
        .buffered(promote_concurrency)
        .collect()
        .await;

    let mut promoted = 0;
    let mut already_in_production = 0;
    let mut failed = 0;
    for r in &results {
        match r.status.as_str() {
            "promoted" => promoted += 1,
            "already_in_production" => already_in_production += 1,
            _ => failed += 1,
        }
    }

    info!(
        owner = %owner,
        repo = %repo,
        contributor_id,
        promoted,
        already_in_production,
        failed,
        "processed fork staging promote request"
    );

    let status_code = if failed == 0 {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    let payload = serde_json::to_vec(&StagingPromoteResponse {
        promoted,
        already_in_production,
        failed,
        results,
    })
    .map_err(|e| {
        AppError::Internal(format!("failed to serialize staging promote response: {e}"))
    })?;

    let mut resp = (status_code, payload).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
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

    let scope = match path_token {
        Some(tok) => {
            state
                .auth
                .authorize_path_token(tok, owner, repo, Operation::Upload)?;
            CallerScope::Maintainer
        }
        None => {
            state
                .auth
                .authorize_with_scope(headers, owner, repo, Operation::Upload)
                .await?
        }
    };

    let expected_size = req.size as u64;
    let key = match scope {
        CallerScope::ForkStaging { github_user_id, .. } => {
            state
                .config
                .oss
                .staging_object_key(owner, repo, &req.oid, github_user_id)
        }
        _ => state.config.oss.object_key(owner, repo, &req.oid),
    };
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
                fork_staging: crate::config::ForkStagingConfig::default(),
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
            staging_quota: StagingQuotaTracker::new(
                cfg.auth.fork_staging.max_daily_bytes,
                cfg.auth.fork_staging.max_daily_objects,
            ),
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

    #[tokio::test]
    async fn fork_staging_end_to_end_upload_preview_status_tamper_and_promote() {
        use crate::config::{ForkStagingConfig, RepoPromoteToken};
        use axum::extract::Query;
        use axum::http::Method;
        use sha2::{Digest, Sha256};
        use std::sync::Mutex;
        use tokio::net::TcpListener;

        // 1. In-memory mock OSS supporting HEAD, GET, PUT (direct & CopyObject), DELETE, ListObjectsV2
        let oss_store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let mock_oss_app = Router::new()
            .route(
                "/",
                get({
                    let store = Arc::clone(&oss_store);
                    move |Query(params): Query<HashMap<String, String>>| {
                        let store = Arc::clone(&store);
                        async move {
                            let prefix = params.get("prefix").cloned().unwrap_or_default();
                            let map = store.lock().unwrap();
                            let mut items: Vec<(String, usize)> = map
                                .iter()
                                .filter(|(k, _)| k.starts_with(&prefix))
                                .map(|(k, v)| (k.clone(), v.len()))
                                .collect();
                            items.sort_by(|a, b| a.0.cmp(&b.0));
                            let mut xml = String::from(
                                r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>"#,
                            );
                            for (k, sz) in items {
                                xml.push_str(&format!(
                                    "<Contents><Key>{k}</Key><Size>{sz}</Size></Contents>"
                                ));
                            }
                            xml.push_str("</ListBucketResult>");
                            (StatusCode::OK, xml)
                        }
                    }
                }),
            )
            .route(
                "/{*path}",
                axum::routing::any({
                    let store = Arc::clone(&oss_store);
                    move |method: Method,
                          Path(path): Path<String>,
                          headers: HeaderMap,
                          body: Bytes| {
                        let store = Arc::clone(&store);
                        async move {
                            match method {
                                Method::HEAD => {
                                    let map = store.lock().unwrap();
                                    match map.get(&path) {
                                        Some(v) => {
                                            let mut r = StatusCode::OK.into_response();
                                            r.headers_mut().insert(
                                                header::CONTENT_LENGTH,
                                                HeaderValue::from(v.len()),
                                            );
                                            r
                                        }
                                        None => StatusCode::NOT_FOUND.into_response(),
                                    }
                                }
                                Method::GET => {
                                    let map = store.lock().unwrap();
                                    match map.get(&path) {
                                        Some(v) => (StatusCode::OK, v.clone()).into_response(),
                                        None => StatusCode::NOT_FOUND.into_response(),
                                    }
                                }
                                Method::PUT => {
                                    let mut map = store.lock().unwrap();
                                    if let Some(copy_src) = headers
                                        .get("x-oss-copy-source")
                                        .and_then(|v| v.to_str().ok())
                                    {
                                        let src_key =
                                            copy_src.strip_prefix("/example-bucket/").unwrap();
                                        let Some(bytes) = map.get(src_key).cloned() else {
                                            return StatusCode::NOT_FOUND.into_response();
                                        };
                                        map.insert(path, bytes);
                                    } else {
                                        map.insert(path, body.to_vec());
                                    }
                                    StatusCode::OK.into_response()
                                }
                                Method::DELETE => {
                                    store.lock().unwrap().remove(&path);
                                    StatusCode::NO_CONTENT.into_response()
                                }
                                _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
                            }
                        }
                    }
                }),
            );

        let oss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let oss_addr = oss_listener.local_addr().unwrap();
        let oss_server = tokio::spawn(async move {
            let _ = axum::serve(oss_listener, mock_oss_app).await;
        });

        // 2. Mock GitHub API with maintainer, contributor-a (has fork), contributor-b (has fork), outsider (no fork)
        let mock_gh_app = Router::new()
            .route(
                "/repos/example-org/public-demo",
                get(|headers: HeaderMap| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    match auth {
                        "Bearer maint-tok" => (
                            StatusCode::OK,
                            r#"{"private":false,"permissions":{"pull":true,"push":true}}"#,
                        ),
                        "Bearer fork-a-tok" | "Bearer fork-b-tok" | "Bearer outsider-tok" => (
                            StatusCode::OK,
                            r#"{"private":false,"permissions":{"pull":true,"push":false}}"#,
                        ),
                        _ => (StatusCode::UNAUTHORIZED, r#"{"message":"Bad credentials"}"#),
                    }
                }),
            )
            .route(
                "/user",
                get(|headers: HeaderMap| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    match auth {
                        "Bearer fork-a-tok" => (StatusCode::OK, r#"{"id":1001,"login":"alice"}"#),
                        "Bearer fork-b-tok" => (StatusCode::OK, r#"{"id":2002,"login":"bob"}"#),
                        "Bearer outsider-tok" => {
                            (StatusCode::OK, r#"{"id":3003,"login":"outsider"}"#)
                        }
                        _ => (StatusCode::UNAUTHORIZED, r#"{"message":"Bad credentials"}"#),
                    }
                }),
            )
            .route(
                "/repos/alice/public-demo",
                get(|| async {
                    (
                        StatusCode::OK,
                        r#"{"fork":true,"parent":{"full_name":"example-org/public-demo"}}"#,
                    )
                }),
            )
            .route(
                "/repos/bob/public-demo",
                get(|| async {
                    (
                        StatusCode::OK,
                        r#"{"fork":true,"parent":{"full_name":"example-org/public-demo"}}"#,
                    )
                }),
            )
            .route(
                "/repos/outsider/public-demo",
                get(|| async { (StatusCode::NOT_FOUND, r#"{"message":"Not Found"}"#) }),
            )
            .route(
                "/repos/example-org/public-demo/forks",
                get(|| async { (StatusCode::OK, r#"[]"#) }),
            );

        let gh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gh_addr = gh_listener.local_addr().unwrap();
        let gh_server = tokio::spawn(async move {
            let _ = axum::serve(gh_listener, mock_gh_app).await;
        });

        let oss_cfg = OssConfig {
            bucket: "example-bucket".to_string(),
            region: "cn-shanghai".to_string(),
            endpoint: EndpointSpec::parse(&format!("http://oss-test.local:{}", oss_addr.port()))
                .unwrap(),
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
        let http = reqwest::Client::builder()
            .resolve("example-bucket.oss-test.local", oss_addr)
            .build()
            .unwrap();
        let oss = OssClient::new(oss_cfg.clone(), false)
            .unwrap()
            .with_http_client(http.clone());

        let fork_staging = ForkStagingConfig {
            repos: ["example-org/public-demo".to_string()]
                .into_iter()
                .collect(),
            max_object_bytes: 128,
            max_daily_bytes: 256,
            max_daily_objects: 3,
            require_fork: true,
            promote_tokens: vec![RepoPromoteToken {
                repo_key: "example-org/public-demo".to_string(),
                token: "promote_secret_token_0123456789abcdef".to_string(),
            }],
        };

        let cfg = ServerConfig {
            bind: "127.0.0.1:8080".parse().unwrap(),
            public_url: Some("https://lfs.example.com".to_string()),
            log_format: "pretty".to_string(),
            log_level: "info".to_string(),
            oss: oss_cfg,
            auth: AuthConfig {
                github_api_base_url: format!("http://{gh_addr}"),
                allowed_orgs: ["example-org".to_string()].into_iter().collect(),
                allowed_repos: Default::default(),
                public_read_repos: ["example-org/public-demo".to_string()]
                    .into_iter()
                    .collect(),
                cache_ttl_secs: 60,
                static_read_tokens: vec![],
                static_write_tokens: vec![],
                repo_path_tokens: vec![],
                fork_staging: fork_staging.clone(),
            },
            download_check_exists: false,
            enable_verify: false,
            oss_head_concurrency: 4,
            max_batch_objects: 100,
            max_object_size_bytes: 1024 * 1024,
            auto_rotate: None,
        };

        let state = AppState {
            auth: AuthService::new(cfg.auth.clone()).unwrap(),
            oss,
            staging_quota: StagingQuotaTracker::new(
                fork_staging.max_daily_bytes,
                fork_staging.max_daily_objects,
            ),
            config: Arc::new(cfg),
        };
        let app = build_router(state);

        let payload = b"authentic sprite png bytes".to_vec();
        let oid = hex::encode(Sha256::digest(&payload));
        let size = payload.len();

        // A. Outsider without a fork is forbidden from uploading
        let outsider_resp = app
            .clone()
            .oneshot(
                Request::post("/example-org/public-demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .header(header::AUTHORIZATION, "Bearer outsider-tok")
                    .body(Body::from(format!(
                        r#"{{"operation":"upload","objects":[{{"oid":"{oid}","size":{size}}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(outsider_resp.status(), StatusCode::FORBIDDEN);

        // B. Fork contributor Alice uploads -> receives staging presigned URL under /_staging/.../1001
        let upload_resp = app
            .clone()
            .oneshot(
                Request::post("/example-org/public-demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .header(header::AUTHORIZATION, "Bearer fork-a-tok")
                    .body(Body::from(format!(
                        r#"{{"operation":"upload","objects":[{{"oid":"{oid}","size":{size}}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upload_resp.status(), StatusCode::OK);
        let up_parsed: BatchResponse = serde_json::from_slice(
            &axum::body::to_bytes(upload_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let upload_href = &up_parsed.objects[0]
            .actions
            .as_ref()
            .unwrap()
            .upload
            .as_ref()
            .unwrap()
            .href;
        assert!(upload_href.contains(&format!(
            "/lfs/_staging/example-org/public-demo/{}/{}/{oid}/1001?",
            &oid[0..2],
            &oid[2..4]
        )));

        // Execute the presigned PUT to mock OSS
        let put_res = http
            .put(upload_href)
            .header("Content-Type", "application/octet-stream")
            .body(payload.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(put_res.status(), StatusCode::OK);

        // C. Anonymous download points ONLY to production (not staging) -> 404 from OSS
        let anon_dl = app
            .clone()
            .oneshot(
                Request::post("/example-org/public-demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .body(Body::from(format!(
                        r#"{{"operation":"download","objects":[{{"oid":"{oid}","size":{size}}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let anon_parsed: BatchResponse = serde_json::from_slice(
            &axum::body::to_bytes(anon_dl.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let anon_href = &anon_parsed.objects[0]
            .actions
            .as_ref()
            .unwrap()
            .download
            .as_ref()
            .unwrap()
            .href;
        assert!(anon_href.contains("/lfs/example-org/public-demo/objects/"));
        assert!(!anon_href.contains("_staging"));
        assert_eq!(
            http.get(anon_href).send().await.unwrap().status(),
            StatusCode::NOT_FOUND
        );

        // D. Other fork contributor Bob cannot see Alice's staged object -> 404 per-object
        let bob_dl = app
            .clone()
            .oneshot(
                Request::post("/example-org/public-demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .header(header::AUTHORIZATION, "Bearer fork-b-tok")
                    .body(Body::from(format!(
                        r#"{{"operation":"download","objects":[{{"oid":"{oid}","size":{size}}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let bob_parsed: BatchResponse = serde_json::from_slice(
            &axum::body::to_bytes(bob_dl.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(bob_parsed.objects[0].error.as_ref().unwrap().code, 404);

        // E. Maintainer download previews Alice's staged object
        let maint_dl = app
            .clone()
            .oneshot(
                Request::post("/example-org/public-demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .header(header::AUTHORIZATION, "Bearer maint-tok")
                    .body(Body::from(format!(
                        r#"{{"operation":"download","objects":[{{"oid":"{oid}","size":{size}}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let maint_parsed: BatchResponse = serde_json::from_slice(
            &axum::body::to_bytes(maint_dl.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let maint_href = &maint_parsed.objects[0]
            .actions
            .as_ref()
            .unwrap()
            .download
            .as_ref()
            .unwrap()
            .href;
        assert!(maint_href.contains("/_staging/"));
        assert_eq!(
            http.get(maint_href)
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap(),
            payload
        );

        // F. /staging/status rejects contributor token (403) and succeeds with repo promote token
        let status_denied = app
            .clone()
            .oneshot(
                Request::post("/example-org/public-demo/staging/status")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer fork-a-tok")
                    .body(Body::from(format!(
                        r#"{{"contributor_id":1001,"objects":[{{"oid":"{oid}","size":{size}}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(status_denied.status(), StatusCode::FORBIDDEN);

        let status_ok = app
            .clone()
            .oneshot(
                Request::post("/example-org/public-demo/staging/status")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(
                        header::AUTHORIZATION,
                        "Bearer promote_secret_token_0123456789abcdef",
                    )
                    .body(Body::from(format!(
                        r#"{{"contributor_id":1001,"objects":[{{"oid":"{oid}","size":{size}}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(status_ok.status(), StatusCode::OK);
        let status_body: StagingStatusResponse = serde_json::from_slice(
            &axum::body::to_bytes(status_ok.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(status_body.objects[0].state, "staged");
        assert_eq!(status_body.objects[0].staged_contributor_id, Some(1001));

        // G. Tampered object (wrong bytes for claimed OID) is rejected and deleted on promote
        let bad_oid = "f".repeat(64);
        let bad_key = format!("lfs/_staging/example-org/public-demo/ff/ff/{bad_oid}/1001");
        oss_store
            .lock()
            .unwrap()
            .insert(bad_key.clone(), b"tampered!".to_vec());
        let bad_promote = app
            .clone()
            .oneshot(
                Request::post("/example-org/public-demo/staging/promote")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(
                        header::AUTHORIZATION,
                        "Bearer promote_secret_token_0123456789abcdef",
                    )
                    .body(Body::from(format!(
                        r#"{{"contributor_id":1001,"objects":[{{"oid":"{bad_oid}","size":9}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_promote.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            !oss_store.lock().unwrap().contains_key(&bad_key),
            "poisoned staging object must be purged"
        );

        // H. Valid /staging/promote verifies SHA-256, copies to production, deletes staging
        let promote_ok = app
            .clone()
            .oneshot(
                Request::post("/example-org/public-demo/staging/promote")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(
                        header::AUTHORIZATION,
                        "Bearer promote_secret_token_0123456789abcdef",
                    )
                    .body(Body::from(format!(
                        r#"{{"contributor_id":1001,"objects":[{{"oid":"{oid}","size":{size}}},{{"oid":"{oid}","size":{size}}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(promote_ok.status(), StatusCode::OK);
        let prom_body: StagingPromoteResponse = serde_json::from_slice(
            &axum::body::to_bytes(promote_ok.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(prom_body.promoted, 1);
        assert_eq!(prom_body.failed, 0);

        // Anonymous download now succeeds from production!
        assert_eq!(
            http.get(anon_href)
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap(),
            payload
        );
        // Staging object was cleaned up
        let stg_key = format!(
            "lfs/_staging/example-org/public-demo/{}/{}/{oid}/1001",
            &oid[0..2],
            &oid[2..4]
        );
        assert!(!oss_store.lock().unwrap().contains_key(&stg_key));

        // Re-promoting is idempotent -> already_in_production
        let promote_again = app
            .clone()
            .oneshot(
                Request::post("/example-org/public-demo/staging/promote")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(
                        header::AUTHORIZATION,
                        "Bearer promote_secret_token_0123456789abcdef",
                    )
                    .body(Body::from(format!(
                        r#"{{"contributor_id":1001,"objects":[{{"oid":"{oid}","size":{size}}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(promote_again.status(), StatusCode::OK);
        let prom_again: StagingPromoteResponse = serde_json::from_slice(
            &axum::body::to_bytes(promote_again.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(prom_again.already_in_production, 1);

        // I. Oversized object (> max_object_bytes=128) returns per-object 422
        let big_oid = "a".repeat(64);
        let big_resp = app
            .clone()
            .oneshot(
                Request::post("/example-org/public-demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .header(header::AUTHORIZATION, "Bearer fork-a-tok")
                    .body(Body::from(format!(
                        r#"{{"operation":"upload","objects":[{{"oid":"{big_oid}","size":200}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let big_parsed: BatchResponse = serde_json::from_slice(
            &axum::body::to_bytes(big_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(big_parsed.objects[0].error.as_ref().unwrap().code, 422);

        // J. Daily object quota exceeded returns per-object 429 (max_daily_objects=3; Alice already used 1)
        let q1 = "1".repeat(64);
        let q2 = "2".repeat(64);
        let q3 = "3".repeat(64);
        let quota_resp = app
            .oneshot(
                Request::post("/example-org/public-demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .header(header::AUTHORIZATION, "Bearer fork-a-tok")
                    .body(Body::from(format!(
                        r#"{{"operation":"upload","objects":[{{"oid":"{q1}","size":10}},{{"oid":"{q2}","size":10}},{{"oid":"{q3}","size":10}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let quota_parsed: BatchResponse = serde_json::from_slice(
            &axum::body::to_bytes(quota_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(quota_parsed.objects[0].error.is_none());
        assert!(quota_parsed.objects[1].error.is_none());
        assert_eq!(quota_parsed.objects[2].error.as_ref().unwrap().code, 429);

        oss_server.abort();
        gh_server.abort();
    }

    #[tokio::test]
    async fn upload_batch_refuses_overwrite_when_existing_object_size_differs() {
        use axum::http::Method;
        use std::sync::Mutex;
        use tokio::net::TcpListener;

        let oid = "0123456789abcdef".repeat(4);
        let prod_key = format!(
            "lfs/example-org/demo/objects/{}/{}/{oid}",
            &oid[0..2],
            &oid[2..4]
        );
        let oss_store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        oss_store
            .lock()
            .unwrap()
            .insert(prod_key, b"original-16bytes".to_vec());

        let mock_oss_app = Router::new().route(
            "/{*path}",
            axum::routing::any({
                let store = Arc::clone(&oss_store);
                move |method: Method, Path(path): Path<String>| {
                    let store = Arc::clone(&store);
                    async move {
                        let key = path.trim_start_matches('/').to_string();
                        if method == Method::HEAD {
                            if let Some(data) = store.lock().unwrap().get(&key) {
                                return (
                                    StatusCode::OK,
                                    [(header::CONTENT_LENGTH, data.len().to_string())],
                                    Vec::<u8>::new(),
                                )
                                    .into_response();
                            }
                            return StatusCode::NOT_FOUND.into_response();
                        }
                        StatusCode::METHOD_NOT_ALLOWED.into_response()
                    }
                }
            }),
        );
        let oss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let oss_addr = oss_listener.local_addr().unwrap();
        let oss_server = tokio::spawn(async move {
            let _ = axum::serve(oss_listener, mock_oss_app).await;
        });

        let mut st = test_state();
        let oss_cfg = OssConfig {
            bucket: "example-bucket".to_string(),
            region: "cn-shanghai".to_string(),
            endpoint: EndpointSpec::parse(&format!("http://oss-test.local:{}", oss_addr.port()))
                .unwrap(),
            internal_endpoint: None,
            download_base_url: None,
            auth: OssAuthSource::Static(StaticOssCredentials {
                access_key_id: "AKIDTEST".to_string(),
                access_key_secret: "SECRETTEST".to_string(),
                security_token: None,
            }),
            key_prefix: "lfs".to_string(),
            presign_expires_secs: 600,
        };
        let http = reqwest::Client::builder()
            .resolve("example-bucket.oss-test.local", oss_addr)
            .build()
            .unwrap();
        let oss = OssClient::new(oss_cfg.clone(), false)
            .unwrap()
            .with_http_client(http);
        let mut cfg = (*st.config).clone();
        cfg.oss = oss_cfg;
        st.config = Arc::new(cfg);
        st.oss = oss;
        let app = build_router(st);

        // Matching size -> deduplicated (no upload action, no error)
        let same_size_resp = app
            .clone()
            .oneshot(
                Request::post("/k/demo_secret_rw_token_0123456789/example-org/demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .body(Body::from(format!(
                        r#"{{"operation":"upload","objects":[{{"oid":"{oid}","size":16}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(same_size_resp.status(), StatusCode::OK);
        let same_parsed: BatchResponse = serde_json::from_slice(
            &axum::body::to_bytes(same_size_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(same_parsed.objects[0].error.is_none());
        assert!(same_parsed.objects[0].actions.is_none());

        // Mismatched size for existing OID -> refused with 422, never presigns overwrite PUT
        let diff_size_resp = app
            .oneshot(
                Request::post("/k/demo_secret_rw_token_0123456789/example-org/demo/objects/batch")
                    .header(header::CONTENT_TYPE, LFS_MEDIA_TYPE)
                    .body(Body::from(format!(
                        r#"{{"operation":"upload","objects":[{{"oid":"{oid}","size":999}}]}}"#
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(diff_size_resp.status(), StatusCode::OK);
        let diff_parsed: BatchResponse = serde_json::from_slice(
            &axum::body::to_bytes(diff_size_resp.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(diff_parsed.objects[0].actions.is_none());
        let err = diff_parsed.objects[0].error.as_ref().unwrap();
        assert_eq!(err.code, 422);
        assert!(err.message.contains("refusing overwrite"));

        oss_server.abort();
    }
}
