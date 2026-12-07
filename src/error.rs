use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

pub const LFS_MEDIA_TYPE: &str = "application/vnd.git-lfs+json";

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("authentication required")]
    Unauthorized { message: String },

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("unprocessable request: {0}")]
    Unprocessable(String),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("too many requests: {0}")]
    TooManyRequests(String),

    #[error("upstream error: {0}")]
    Upstream(String),

    #[error("internal error: {0}")]
    Internal(String),
}

#[derive(Debug, Serialize)]
pub struct LfsErrorBody {
    pub message: String,
}

impl AppError {
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self::Unauthorized {
            message: msg.into(),
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, message, add_www_auth) = match self {
            AppError::Unauthorized { message } => (StatusCode::UNAUTHORIZED, message, true),
            AppError::Forbidden(message) => (StatusCode::FORBIDDEN, message, false),
            AppError::NotFound(message) => (StatusCode::NOT_FOUND, message, false),
            AppError::Unprocessable(message) => (StatusCode::UNPROCESSABLE_ENTITY, message, false),
            AppError::BadRequest(message) => (StatusCode::BAD_REQUEST, message, false),
            AppError::TooManyRequests(message) => (StatusCode::TOO_MANY_REQUESTS, message, false),
            AppError::Upstream(message) => (StatusCode::BAD_GATEWAY, message, false),
            AppError::Internal(message) => (StatusCode::INTERNAL_SERVER_ERROR, message, false),
        };

        let body = serde_json::to_string(&LfsErrorBody { message })
            .unwrap_or_else(|_| r#"{"message":"internal error"}"#.to_string());

        let mut resp = (status, body).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(LFS_MEDIA_TYPE),
        );
        if add_www_auth {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(
                    r#"Basic realm="Git LFS (GitHub username + Personal Access Token)""#,
                ),
            );
        }
        resp
    }
}
