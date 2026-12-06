use crate::config::AuthConfig;
use crate::error::AppError;
use anyhow::Context;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use http::HeaderMap;
use moka::future::Cache;
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tracing::{debug, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Download,
    Upload,
}

#[derive(Debug, Clone, Copy)]
pub struct RepoAccess {
    pub can_pull: bool,
    pub can_push: bool,
}

#[derive(Debug, Clone)]
struct DynamicRepoTokens {
    active_token: String,
    /// Previous token kept temporarily during branch sync (`None` deadline) or grace period (`Some(deadline)`).
    grace_token: Option<(String, Option<Instant>)>,
}

#[derive(Clone)]
pub struct AuthService {
    config: Arc<AuthConfig>,
    http: Client,
    /// Cache key: `<sha256(token)>:<owner>/<repo>` -> RepoAccess.
    /// Never stores raw tokens in memory keys.
    cache: Cache<String, RepoAccess>,
    /// Auto-rotated repo path tokens keyed by lowercase `owner/repo`.
    /// When a repo is present here, it supersedes static `REPO_PATH_TOKENS` from `.env`.
    dynamic_path_tokens: Arc<RwLock<HashMap<String, DynamicRepoTokens>>>,
}

#[derive(Debug, Deserialize)]
struct GitHubRepoResponse {
    permissions: Option<GitHubPermissions>,
}

#[derive(Debug, Deserialize)]
struct GitHubPermissions {
    #[serde(default)]
    pull: bool,
    #[serde(default)]
    push: bool,
    #[serde(default)]
    admin: bool,
    #[serde(default)]
    maintain: bool,
}

impl AuthService {
    pub fn new(config: AuthConfig) -> anyhow::Result<Self> {
        let http = Client::builder()
            .pool_max_idle_per_host(32)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("git-lfs-oss/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("failed to build GitHub auth HTTP client")?;

        let cache = Cache::builder()
            .max_capacity(10_000)
            .time_to_live(Duration::from_secs(config.cache_ttl_secs.max(1)))
            .build();

        Ok(Self {
            config: Arc::new(config),
            http,
            cache,
            dynamic_path_tokens: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Register or rotate the live auto-managed path token for lowercase `repo_key` (`owner/repo`).
    /// Once registered here, static bootstrap tokens from `REPO_PATH_TOKENS` are no longer accepted
    /// for this repository unless explicitly kept in `grace_token`.
    pub fn set_dynamic_path_token(
        &self,
        repo_key: &str,
        active_token: String,
        grace_token: Option<(String, Option<Instant>)>,
    ) {
        let key = repo_key.to_ascii_lowercase();
        let mut guard = self
            .dynamic_path_tokens
            .write()
            .expect("dynamic_path_tokens lock poisoned");
        guard.insert(
            key,
            DynamicRepoTokens {
                active_token,
                grace_token,
            },
        );
    }

    /// Enforce org/repo allowlists before doing any upstream auth calls.
    pub fn check_repo_allowed(&self, owner: &str, repo: &str) -> Result<(), AppError> {
        let owner_l = owner.to_ascii_lowercase();
        let full_l = format!("{owner_l}/{}", repo.to_ascii_lowercase());

        if !self.config.allowed_orgs.is_empty() && !self.config.allowed_orgs.contains(&owner_l) {
            return Err(AppError::Forbidden(format!(
                "organization '{owner}' is not permitted by this LFS server"
            )));
        }
        if !self.config.allowed_repos.is_empty() && !self.config.allowed_repos.contains(&full_l) {
            return Err(AppError::Forbidden(format!(
                "repository '{owner}/{repo}' is not permitted by this LFS server"
            )));
        }
        Ok(())
    }

    /// Returns true if `owner/repo` is explicitly allowlisted for anonymous downloads.
    pub fn is_public_read_repo(&self, owner: &str, repo: &str) -> bool {
        let full_l = format!(
            "{}/{}",
            owner.to_ascii_lowercase(),
            repo.to_ascii_lowercase()
        );
        self.config.public_read_repos.contains(&full_l)
    }

    /// Authorize an incoming request for `owner/repo` and `op`.
    pub async fn authorize(
        &self,
        headers: &HeaderMap,
        owner: &str,
        repo: &str,
        op: Operation,
    ) -> Result<(), AppError> {
        self.check_repo_allowed(owner, repo)?;

        if op == Operation::Download && self.is_public_read_repo(owner, repo) {
            debug!(
                owner,
                repo, "allowing anonymous download for public-read repository"
            );
            return Ok(());
        }

        let token = extract_token(headers).ok_or_else(|| {
            AppError::unauthorized(
                "missing credentials; provide your GitHub username and Personal Access Token",
            )
        })?;

        if self.matches_static_write(&token) {
            return Ok(());
        }
        if op == Operation::Download && self.matches_static_read(&token) {
            return Ok(());
        }

        let access = self.resolve_github_access(&token, owner, repo).await?;
        let allowed = match op {
            Operation::Download => access.can_pull,
            Operation::Upload => access.can_push,
        };

        if !allowed {
            let need = match op {
                Operation::Download => "read (pull)",
                Operation::Upload => "write (push)",
            };
            return Err(AppError::Forbidden(format!(
                "GitHub credentials lack {need} permission on {owner}/{repo}"
            )));
        }

        Ok(())
    }

    /// Authorize an incoming request authenticated by a repo-scoped URL path token (`/k/<token>/<owner>/<repo>/...`).
    ///
    /// Intended for private repositories where access to `.lfsconfig` already requires repository
    /// authentication on GitHub. Always enforces `ALLOWED_ORGS` / `ALLOWED_REPOS` and scopes each
    /// token strictly to its configured `owner/repo`.
    pub fn authorize_path_token(
        &self,
        path_token: &str,
        owner: &str,
        repo: &str,
        op: Operation,
    ) -> Result<(), AppError> {
        self.check_repo_allowed(owner, repo)?;

        let repo_key = format!(
            "{}/{}",
            owner.to_ascii_lowercase(),
            repo.to_ascii_lowercase()
        );

        // Auto-rotated repositories check their live dynamic token exclusively so rotated
        // bootstrap tokens from `.env` are truly revoked.
        let dynamic_entry = {
            let guard = self
                .dynamic_path_tokens
                .read()
                .expect("dynamic_path_tokens lock poisoned");
            guard.get(&repo_key).cloned()
        };

        if let Some(dyn_tok) = dynamic_entry {
            let mut matched = constant_time_str_eq(&dyn_tok.active_token, path_token);
            if let Some((grace_val, deadline)) = &dyn_tok.grace_token {
                let not_expired = deadline.map(|d| Instant::now() < d).unwrap_or(true);
                if not_expired && constant_time_str_eq(grace_val, path_token) {
                    matched = true;
                }
            }
            if matched {
                debug!(owner, repo, op = ?op, "verified dynamic repo-scoped path token");
                return Ok(());
            }
            return Err(AppError::Forbidden(
                "invalid or revoked repository path token; run `git pull` to update .lfsconfig"
                    .to_string(),
            ));
        }

        let mut matched_any = false;
        let mut matched_upload = false;
        for entry in &self.config.repo_path_tokens {
            if entry.repo_key == repo_key && constant_time_str_eq(&entry.token, path_token) {
                matched_any = true;
                if entry.allow_upload {
                    matched_upload = true;
                }
            }
        }

        if !matched_any {
            return Err(AppError::Forbidden(
                "invalid or revoked repository path token; run `git pull` to update .lfsconfig"
                    .to_string(),
            ));
        }

        if op == Operation::Upload && !matched_upload {
            return Err(AppError::Forbidden(format!(
                "repository path token is read-only for {owner}/{repo}"
            )));
        }

        debug!(owner, repo, op = ?op, "verified repo-scoped path token");
        Ok(())
    }

    fn matches_static_read(&self, candidate: &str) -> bool {
        self.config
            .static_read_tokens
            .iter()
            .any(|t| constant_time_str_eq(t, candidate))
    }

    fn matches_static_write(&self, candidate: &str) -> bool {
        self.config
            .static_write_tokens
            .iter()
            .any(|t| constant_time_str_eq(t, candidate))
    }

    async fn resolve_github_access(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
    ) -> Result<RepoAccess, AppError> {
        let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
        let cache_key = format!(
            "{token_hash}:{}/{}",
            owner.to_ascii_lowercase(),
            repo.to_ascii_lowercase()
        );

        let result: Result<RepoAccess, Arc<AppError>> = self
            .cache
            .try_get_with(cache_key, async {
                self.query_github_repo_access(token, owner, repo).await
            })
            .await;

        match result {
            Ok(access) => Ok(access),
            Err(arc_err) => match arc_err.as_ref() {
                AppError::Unauthorized { message } => Err(AppError::unauthorized(message.clone())),
                AppError::Forbidden(m) => Err(AppError::Forbidden(m.clone())),
                AppError::NotFound(m) => Err(AppError::NotFound(m.clone())),
                AppError::Upstream(m) => Err(AppError::Upstream(m.clone())),
                other => Err(AppError::Internal(other.to_string())),
            },
        }
    }

    async fn query_github_repo_access(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
    ) -> Result<RepoAccess, AppError> {
        let url = format!("{}/repos/{owner}/{repo}", self.config.github_api_base_url);
        let resp = self
            .http
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| {
                warn!(error = %e, owner, repo, "GitHub API request failed");
                AppError::Upstream("failed to contact GitHub API for permission check".to_string())
            })?;

        match resp.status() {
            StatusCode::OK => {
                let body: GitHubRepoResponse = resp.json().await.map_err(|e| {
                    warn!(error = %e, "failed to parse GitHub repo response");
                    AppError::Upstream("invalid response from GitHub API".to_string())
                })?;

                let (can_pull, can_push) = match body.permissions {
                    Some(p) => (
                        p.pull || p.push || p.maintain || p.admin,
                        p.push || p.maintain || p.admin,
                    ),
                    // GitHub returns 404 for private repos when unauthorized, so a 200 OK
                    // without `permissions` (e.g. GitHub Actions GITHUB_TOKEN / installation tokens)
                    // proves read (pull) access, while never granting write (push) access.
                    None => (true, false),
                };

                debug!(
                    owner,
                    repo, can_pull, can_push, "verified GitHub repo access"
                );
                Ok(RepoAccess { can_pull, can_push })
            }
            StatusCode::UNAUTHORIZED => {
                Err(AppError::unauthorized("invalid or expired GitHub token"))
            }
            StatusCode::FORBIDDEN => Err(AppError::Forbidden(
                "GitHub API denied access for this token (insufficient scope or rate limited)"
                    .to_string(),
            )),
            StatusCode::NOT_FOUND => Err(AppError::Forbidden(format!(
                "repository {owner}/{repo} not found or token lacks access"
            ))),
            status => {
                warn!(%status, owner, repo, "unexpected status from GitHub API");
                Err(AppError::Upstream(format!(
                    "GitHub API returned unexpected status {status}"
                )))
            }
        }
    }
}

/// Extract a GitHub token from `Authorization: Basic ...` or `Authorization: Bearer ...`.
///
/// For Basic auth:
/// - `username:token` -> uses `token`
/// - `token:` (password empty, e.g. PAT passed as username) -> uses `token`
pub fn extract_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .trim();
    if let Some(rest) = strip_prefix_ignore_ascii_case(raw, "Bearer ") {
        let tok = rest.trim();
        return (!tok.is_empty()).then(|| tok.to_string());
    }
    if let Some(rest) = strip_prefix_ignore_ascii_case(raw, "Basic ") {
        let decoded = BASE64.decode(rest.trim()).ok()?;
        let creds = String::from_utf8(decoded).ok()?;
        let (user, pass) = creds.split_once(':')?;
        let pass = pass.trim();
        let user = user.trim();
        if !pass.is_empty() {
            return Some(pass.to_string());
        }
        if !user.is_empty() {
            return Some(user.to_string());
        }
    }
    None
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn extract_token_supports_basic_and_bearer() {
        let mut h = HeaderMap::new();
        h.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer tok_example_123"),
        );
        assert_eq!(extract_token(&h).as_deref(), Some("tok_example_123"));

        let basic = BASE64.encode("alice:tok_example_456");
        h.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {basic}")).unwrap(),
        );
        assert_eq!(extract_token(&h).as_deref(), Some("tok_example_456"));

        let basic_user_only = BASE64.encode("tok_example_useronly:");
        h.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {basic_user_only}")).unwrap(),
        );
        assert_eq!(extract_token(&h).as_deref(), Some("tok_example_useronly"));
    }

    #[test]
    fn allowlist_blocks_unlisted_orgs() {
        let svc = AuthService::new(AuthConfig {
            github_api_base_url: "https://api.github.com".to_string(),
            allowed_orgs: ["my-org".to_string()].into_iter().collect(),
            allowed_repos: Default::default(),
            public_read_repos: Default::default(),
            cache_ttl_secs: 60,
            static_read_tokens: vec![],
            static_write_tokens: vec![],
            repo_path_tokens: vec![],
        })
        .unwrap();

        assert!(svc.check_repo_allowed("My-Org", "demo").is_ok());
        assert!(svc.check_repo_allowed("other-org", "demo").is_err());
    }

    #[tokio::test]
    async fn public_read_repo_allows_anonymous_download_only() {
        let svc = AuthService::new(AuthConfig {
            github_api_base_url: "https://api.github.com".to_string(),
            allowed_orgs: ["my-org".to_string()].into_iter().collect(),
            allowed_repos: Default::default(),
            public_read_repos: ["my-org/open-repo".to_string()].into_iter().collect(),
            cache_ttl_secs: 60,
            static_read_tokens: vec![],
            static_write_tokens: vec![],
            repo_path_tokens: vec![],
        })
        .unwrap();

        let empty_headers = HeaderMap::new();
        assert!(svc
            .authorize(&empty_headers, "My-Org", "Open-Repo", Operation::Download)
            .await
            .is_ok());
        // Uploads still require credentials even on public-read repos
        assert!(matches!(
            svc.authorize(&empty_headers, "my-org", "open-repo", Operation::Upload)
                .await,
            Err(AppError::Unauthorized { .. })
        ));
        // Non-public repos in the same org still require credentials for downloads
        assert!(matches!(
            svc.authorize(
                &empty_headers,
                "my-org",
                "private-repo",
                Operation::Download
            )
            .await,
            Err(AppError::Unauthorized { .. })
        ));
        // Org allowlist is still enforced
        assert!(matches!(
            svc.authorize(
                &empty_headers,
                "other-org",
                "open-repo",
                Operation::Download
            )
            .await,
            Err(AppError::Forbidden(_))
        ));
    }

    #[test]
    fn path_token_is_scoped_to_repo_and_mode() {
        use crate::config::RepoPathToken;
        let svc = AuthService::new(AuthConfig {
            github_api_base_url: "https://api.github.com".to_string(),
            allowed_orgs: ["my-org".to_string()].into_iter().collect(),
            allowed_repos: Default::default(),
            public_read_repos: Default::default(),
            cache_ttl_secs: 60,
            static_read_tokens: vec![],
            static_write_tokens: vec![],
            repo_path_tokens: vec![
                RepoPathToken {
                    repo_key: "my-org/private-a".to_string(),
                    token: "secret_rw_token_0123456789".to_string(),
                    allow_upload: true,
                },
                RepoPathToken {
                    repo_key: "my-org/private-a".to_string(),
                    token: "secret_ro_token_0123456789".to_string(),
                    allow_upload: false,
                },
            ],
        })
        .unwrap();

        assert!(svc
            .authorize_path_token(
                "secret_rw_token_0123456789",
                "My-Org",
                "Private-A",
                Operation::Download
            )
            .is_ok());
        assert!(svc
            .authorize_path_token(
                "secret_rw_token_0123456789",
                "my-org",
                "private-a",
                Operation::Upload
            )
            .is_ok());
        // Cross-repo access rejected
        assert!(svc
            .authorize_path_token(
                "secret_rw_token_0123456789",
                "my-org",
                "private-b",
                Operation::Download
            )
            .is_err());
        // Read-only token allows download, blocks upload
        assert!(svc
            .authorize_path_token(
                "secret_ro_token_0123456789",
                "my-org",
                "private-a",
                Operation::Download
            )
            .is_ok());
        assert!(svc
            .authorize_path_token(
                "secret_ro_token_0123456789",
                "my-org",
                "private-a",
                Operation::Upload
            )
            .is_err());
        // Wrong token rejected
        assert!(svc
            .authorize_path_token(
                "wrong_token_0123456789",
                "my-org",
                "private-a",
                Operation::Download
            )
            .is_err());

        // Dynamic rotation supersedes static bootstrap token
        svc.set_dynamic_path_token(
            "my-org/private-a",
            "rotated_new_token_9876543210".to_string(),
            Some((
                "secret_rw_token_0123456789".to_string(),
                Some(Instant::now() + Duration::from_secs(60)),
            )),
        );
        assert!(svc
            .authorize_path_token(
                "rotated_new_token_9876543210",
                "my-org",
                "private-a",
                Operation::Upload
            )
            .is_ok());
        // Grace token still accepted before deadline
        assert!(svc
            .authorize_path_token(
                "secret_rw_token_0123456789",
                "my-org",
                "private-a",
                Operation::Download
            )
            .is_ok());

        // Once grace is removed (or expired), old bootstrap token is strictly revoked
        svc.set_dynamic_path_token(
            "my-org/private-a",
            "rotated_new_token_9876543210".to_string(),
            None,
        );
        assert!(svc
            .authorize_path_token(
                "secret_rw_token_0123456789",
                "my-org",
                "private-a",
                Operation::Download
            )
            .is_err());
    }
}
