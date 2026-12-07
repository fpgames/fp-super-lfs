use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use url::Url;

pub const DEFAULT_ECS_METADATA_URL: &str = "http://100.100.100.200";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticOssCredentials {
    pub access_key_id: String,
    pub access_key_secret: String,
    pub security_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcsRamRoleConfig {
    pub role_name: Option<String>,
    pub metadata_base_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OssAuthSource {
    Static(StaticOssCredentials),
    EcsRamRole(EcsRamRoleConfig),
}

impl OssAuthSource {
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Static(_) => "static",
            Self::EcsRamRole(_) => "ecs_ram_role",
        }
    }
}

#[derive(Debug, Clone)]
pub struct OssConfig {
    pub bucket: String,
    pub region: String,
    pub endpoint: EndpointSpec,
    pub internal_endpoint: Option<EndpointSpec>,
    pub download_base_url: Option<BaseUrlSpec>,
    pub key_prefix: String,
    pub auth: OssAuthSource,
    pub presign_expires_secs: u64,
}

#[derive(Debug, Clone)]
pub struct EndpointSpec {
    pub scheme: String,
    pub host: String,
}

#[derive(Debug, Clone)]
pub struct BaseUrlSpec {
    pub scheme: String,
    pub host: String,
    pub base_path: String,
}

#[derive(Debug, Clone)]
pub struct RepoPathToken {
    /// Canonical lowercase `owner/repo` that this path token is scoped to.
    pub repo_key: String,
    pub token: String,
    pub allow_upload: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoPromoteToken {
    /// Canonical lowercase `owner/repo` that this staging status/promote token is scoped to.
    pub repo_key: String,
    pub token: String,
}

pub const DEFAULT_FORK_STAGING_MAX_OBJECT_BYTES: u64 = 50 * 1024 * 1024;
pub const DEFAULT_FORK_STAGING_MAX_DAILY_BYTES: u64 = 200 * 1024 * 1024;
pub const DEFAULT_FORK_STAGING_MAX_DAILY_OBJECTS: usize = 200;

#[derive(Debug, Clone)]
pub struct ForkStagingConfig {
    /// Canonical lowercase `owner/repo` set allowing authenticated fork contributors to upload
    /// LFS objects into an isolated per-user staging prefix pending maintainer promotion.
    pub repos: HashSet<String>,
    pub max_object_bytes: u64,
    pub max_daily_bytes: u64,
    pub max_daily_objects: usize,
    pub require_fork: bool,
    pub promote_tokens: Vec<RepoPromoteToken>,
}

impl Default for ForkStagingConfig {
    fn default() -> Self {
        Self {
            repos: HashSet::new(),
            max_object_bytes: DEFAULT_FORK_STAGING_MAX_OBJECT_BYTES,
            max_daily_bytes: DEFAULT_FORK_STAGING_MAX_DAILY_BYTES,
            max_daily_objects: DEFAULT_FORK_STAGING_MAX_DAILY_OBJECTS,
            require_fork: true,
            promote_tokens: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub github_api_base_url: String,
    pub allowed_orgs: HashSet<String>,
    pub allowed_repos: HashSet<String>,
    pub public_read_repos: HashSet<String>,
    pub cache_ttl_secs: u64,
    pub static_read_tokens: Vec<String>,
    pub static_write_tokens: Vec<String>,
    pub repo_path_tokens: Vec<RepoPathToken>,
    pub fork_staging: ForkStagingConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AutoRotatePrMode {
    /// Try direct commit first; automatically fall back to opening and merging a PR when
    /// a branch rejects direct pushes (e.g. rulesets or branch protection requiring PRs).
    #[default]
    Auto,
    /// Always sync `.lfsconfig` via a temporary branch + pull request + merge / auto-merge.
    Always,
    /// Legacy behavior: direct commit only, never open pull requests.
    Never,
}

impl AutoRotatePrMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "always" | "pr" => Ok(Self::Always),
            "never" | "direct" => Ok(Self::Never),
            other => bail!(
                "invalid AUTO_ROTATE_PR_MODE '{other}'; expected 'auto', 'always', or 'never'"
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Never => "never",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AutoRotatePrMergeMethod {
    #[default]
    Squash,
    Merge,
    Rebase,
}

impl AutoRotatePrMergeMethod {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "squash" => Ok(Self::Squash),
            "merge" => Ok(Self::Merge),
            "rebase" => Ok(Self::Rebase),
            other => bail!(
                "invalid AUTO_ROTATE_PR_MERGE_METHOD '{other}'; expected 'squash', 'merge', or 'rebase'"
            ),
        }
    }

    pub fn rest_name(&self) -> &'static str {
        match self {
            Self::Squash => "squash",
            Self::Merge => "merge",
            Self::Rebase => "rebase",
        }
    }

    pub fn graphql_name(&self) -> &'static str {
        match self {
            Self::Squash => "SQUASH",
            Self::Merge => "MERGE",
            Self::Rebase => "REBASE",
        }
    }
}

/// Optional branch allowlist for auto-rotation `.lfsconfig` syncing.
///
/// Supports global branch names (`main,release`) and repo-scoped entries
/// (`owner/repo:main,owner/repo:team/dev`). When a repo has explicit repo-scoped
/// entries, those take precedence over the global list; when neither applies, all
/// branches in the repository are synced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoRotateBranchFilter {
    pub global: Vec<String>,
    pub per_repo: BTreeMap<String, Vec<String>>,
}

impl AutoRotateBranchFilter {
    pub fn is_empty(&self) -> bool {
        self.global.is_empty() && self.per_repo.is_empty()
    }

    pub fn branches_for_repo(&self, owner: &str, repo: &str) -> Option<&[String]> {
        let key = format!(
            "{}/{}",
            owner.to_ascii_lowercase(),
            repo.to_ascii_lowercase()
        );
        if let Some(list) = self.per_repo.get(&key) {
            if !list.is_empty() {
                return Some(list.as_slice());
            }
        }
        if !self.global.is_empty() {
            return Some(self.global.as_slice());
        }
        None
    }
}

pub const DEFAULT_AUTO_ROTATE_PENDING_MAX_GRACE_SECS: u64 = 3_600;

#[derive(Debug, Clone)]
pub struct AutoRotateConfig {
    /// Repositories `(owner, repo)` monitored for collaborator removals and auto-rotated.
    pub repos: Vec<(String, String)>,
    pub github_token: String,
    pub state_path: PathBuf,
    pub interval_secs: u64,
    pub grace_secs: u64,
    /// Upper bound (in seconds) that a previous path token may remain valid while rotation PR(s)
    /// or branch sync retries are still pending. `0` revokes the old token immediately.
    pub pending_max_grace_secs: u64,
    pub branches: AutoRotateBranchFilter,
    pub pr_mode: AutoRotatePrMode,
    pub pr_merge_method: AutoRotatePrMergeMethod,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind: SocketAddr,
    pub public_url: Option<String>,
    pub log_format: String,
    pub log_level: String,
    pub oss: OssConfig,
    pub auth: AuthConfig,
    pub download_check_exists: bool,
    pub enable_verify: bool,
    pub oss_head_concurrency: usize,
    pub max_batch_objects: usize,
    pub max_object_size_bytes: u64,
    pub auto_rotate: Option<AutoRotateConfig>,
}

impl EndpointSpec {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().trim_end_matches('/');
        let normalized = if trimmed.contains("://") {
            trimmed.to_string()
        } else {
            format!("https://{trimmed}")
        };
        let url =
            Url::parse(&normalized).with_context(|| format!("invalid OSS endpoint URL: {raw}"))?;
        let scheme = url.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            bail!("OSS endpoint scheme must be http or https, got: {scheme}");
        }
        let host = url
            .host_str()
            .with_context(|| format!("OSS endpoint missing host: {raw}"))?
            .to_ascii_lowercase();
        let host_with_port = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host,
        };
        Ok(Self {
            scheme,
            host: host_with_port,
        })
    }

    pub fn virtual_host(&self, bucket: &str) -> String {
        format!("{bucket}.{}", self.host)
    }
}

impl BaseUrlSpec {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().trim_end_matches('/');
        let url =
            Url::parse(trimmed).with_context(|| format!("invalid OSS_DOWNLOAD_BASE_URL: {raw}"))?;
        let scheme = url.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            bail!("OSS_DOWNLOAD_BASE_URL scheme must be http or https, got: {scheme}");
        }
        let host = url
            .host_str()
            .with_context(|| format!("OSS_DOWNLOAD_BASE_URL missing host: {raw}"))?
            .to_ascii_lowercase();
        let host_with_port = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host,
        };
        let base_path = url.path().trim_matches('/').to_string();
        Ok(Self {
            scheme,
            host: host_with_port,
            base_path,
        })
    }
}

impl OssConfig {
    pub fn from_env() -> Result<Self> {
        let bucket = require_env("OSS_BUCKET")?;
        if !is_valid_bucket_name(&bucket) {
            bail!("invalid OSS_BUCKET name: {bucket}");
        }

        let raw_region = require_env("OSS_REGION")?;
        let region = raw_region
            .strip_prefix("oss-")
            .unwrap_or(&raw_region)
            .to_ascii_lowercase();
        if region.is_empty() {
            bail!("OSS_REGION must not be empty");
        }

        let endpoint_raw =
            env_opt("OSS_ENDPOINT").unwrap_or_else(|| format!("https://oss-{region}.aliyuncs.com"));
        let endpoint = EndpointSpec::parse(&endpoint_raw)?;

        let internal_endpoint = match env_opt("OSS_INTERNAL_ENDPOINT") {
            Some(raw) => Some(EndpointSpec::parse(&raw)?),
            None => None,
        };

        let download_base_url = match env_opt("OSS_DOWNLOAD_BASE_URL") {
            Some(raw) => Some(BaseUrlSpec::parse(&raw)?),
            None => None,
        };

        let key_prefix = env_opt("OSS_KEY_PREFIX")
            .unwrap_or_else(|| "lfs".to_string())
            .trim_matches('/')
            .to_string();

        let metadata_base_url = match env_opt("OSS_ECS_METADATA_URL") {
            Some(raw) => parse_metadata_base_url(&raw)?,
            None => DEFAULT_ECS_METADATA_URL.to_string(),
        };
        let auth = resolve_oss_auth_source(
            env_opt("OSS_AUTH_MODE").as_deref(),
            env_opt("OSS_ACCESS_KEY_ID"),
            env_opt("OSS_ACCESS_KEY_SECRET"),
            env_opt("OSS_SECURITY_TOKEN"),
            env_opt("OSS_ECS_RAM_ROLE"),
            metadata_base_url,
        )?;

        let presign_expires_secs: u64 = parse_env_or("OSS_PRESIGN_EXPIRES_SECS", 900)?;
        if presign_expires_secs == 0 || presign_expires_secs > 604_800 {
            bail!("OSS_PRESIGN_EXPIRES_SECS must be between 1 and 604800");
        }

        Ok(Self {
            bucket,
            region,
            endpoint,
            internal_endpoint,
            download_base_url,
            key_prefix,
            auth,
            presign_expires_secs,
        })
    }

    /// Build the canonical OSS object key for a repository object:
    /// `<prefix>/<owner>/<repo>/objects/<oid[0..2]>/<oid[2..4]>/<oid>`
    pub fn object_key(&self, owner: &str, repo: &str, oid: &str) -> String {
        let owner_l = owner.to_ascii_lowercase();
        let repo_l = repo.to_ascii_lowercase();
        let prefix = self.repo_objects_prefix(&owner_l, &repo_l);
        format!("{prefix}{}/{}/{oid}", &oid[0..2], &oid[2..4])
    }

    pub fn repo_objects_prefix(&self, owner: &str, repo: &str) -> String {
        let owner_l = owner.to_ascii_lowercase();
        let repo_l = repo.to_ascii_lowercase();
        if self.key_prefix.is_empty() {
            format!("{owner_l}/{repo_l}/objects/")
        } else {
            format!("{}/{owner_l}/{repo_l}/objects/", self.key_prefix)
        }
    }

    /// Root prefix covering all quarantined fork-staging objects across repositories.
    /// Useful for configuring a single OSS Lifecycle expiration rule (e.g. 14 days).
    pub fn staging_root_prefix(&self) -> String {
        if self.key_prefix.is_empty() {
            "_staging/".to_string()
        } else {
            format!("{}/_staging/", self.key_prefix)
        }
    }

    /// Prefix grouping all contributor-staged copies of a given OID for a repository:
    /// `<prefix>/_staging/<owner>/<repo>/<oid[0..2]>/<oid[2..4]>/<oid>/`
    pub fn staging_oid_prefix(&self, owner: &str, repo: &str, oid: &str) -> String {
        let owner_l = owner.to_ascii_lowercase();
        let repo_l = repo.to_ascii_lowercase();
        format!(
            "{}{owner_l}/{repo_l}/{}/{}/{oid}/",
            self.staging_root_prefix(),
            &oid[0..2],
            &oid[2..4]
        )
    }

    /// Per-contributor quarantined OSS key for a staged fork upload:
    /// `<prefix>/_staging/<owner>/<repo>/<oid[0..2]>/<oid[2..4]>/<oid>/<contributor_id>`
    pub fn staging_object_key(
        &self,
        owner: &str,
        repo: &str,
        oid: &str,
        contributor_id: u64,
    ) -> String {
        format!(
            "{}{contributor_id}",
            self.staging_oid_prefix(owner, repo, oid)
        )
    }
}

impl ServerConfig {
    pub fn from_env() -> Result<Self> {
        let bind_raw = env_opt("LFS_BIND").unwrap_or_else(|| "0.0.0.0:8080".to_string());
        let bind: SocketAddr = bind_raw
            .parse()
            .with_context(|| format!("invalid LFS_BIND socket address: {bind_raw}"))?;

        let public_url = env_opt("LFS_PUBLIC_URL").map(|s| s.trim_end_matches('/').to_string());
        let log_format = env_opt("LFS_LOG_FORMAT").unwrap_or_else(|| "json".to_string());
        let log_level = env_opt("LFS_LOG_LEVEL").unwrap_or_else(|| "info".to_string());

        let oss = OssConfig::from_env()?;

        let github_api_base_url = env_opt("GITHUB_API_BASE_URL")
            .unwrap_or_else(|| "https://api.github.com".to_string())
            .trim_end_matches('/')
            .to_string();

        let allowed_orgs = parse_csv_lower("ALLOWED_ORGS");
        let allowed_repos = parse_csv_lower("ALLOWED_REPOS");
        let public_read_repos = match env_opt("PUBLIC_READ_REPOS") {
            Some(raw) => parse_public_read_repos(&raw)?,
            None => HashSet::new(),
        };
        let cache_ttl_secs: u64 = parse_env_or("AUTH_CACHE_TTL_SECS", 600)?;
        let static_read_tokens = parse_csv_raw("STATIC_READ_TOKENS");
        let static_write_tokens = parse_csv_raw("STATIC_WRITE_TOKENS");
        let repo_path_tokens = match env_opt("REPO_PATH_TOKENS") {
            Some(raw) => parse_repo_path_tokens(&raw)?,
            None => Vec::new(),
        };

        let download_check_exists = parse_bool_or("LFS_DOWNLOAD_CHECK_EXISTS", false)?;
        let enable_verify = parse_bool_or("LFS_ENABLE_VERIFY", false)?;
        let oss_head_concurrency: usize = parse_env_or("LFS_OSS_HEAD_CONCURRENCY", 32)?;
        let max_batch_objects: usize = parse_env_or("LFS_MAX_BATCH_OBJECTS", 1000)?;
        let max_object_size_bytes: u64 = parse_env_or("LFS_MAX_OBJECT_SIZE_BYTES", 5_368_709_120)?;

        if oss_head_concurrency == 0 || oss_head_concurrency > 256 {
            bail!("LFS_OSS_HEAD_CONCURRENCY must be between 1 and 256");
        }
        if max_batch_objects == 0 || max_batch_objects > 10_000 {
            bail!("LFS_MAX_BATCH_OBJECTS must be between 1 and 10000");
        }

        let auto_rotate = match env_opt("AUTO_ROTATE_REPOS") {
            Some(raw_repos) => {
                let repos = parse_owner_repo_list(&raw_repos)?;
                if repos.is_empty() {
                    None
                } else {
                    if public_url.is_none() {
                        bail!("LFS_PUBLIC_URL is required when AUTO_ROTATE_REPOS is enabled (e.g. https://lfs.example.com)");
                    }
                    let github_token = env_opt("AUTO_ROTATE_GITHUB_TOKEN").context(
                        "AUTO_ROTATE_GITHUB_TOKEN is required when AUTO_ROTATE_REPOS is enabled",
                    )?;
                    let state_path = PathBuf::from(
                        env_opt("AUTO_ROTATE_STATE_PATH")
                            .unwrap_or_else(|| "/data/path_token_rotation.json".to_string()),
                    );
                    let interval_secs: u64 = parse_env_or("AUTO_ROTATE_INTERVAL_SECS", 300)?;
                    let grace_secs: u64 = parse_env_or("AUTO_ROTATE_GRACE_SECS", 120)?;
                    let pending_max_grace_secs: u64 = parse_env_or(
                        "AUTO_ROTATE_PENDING_MAX_GRACE_SECS",
                        DEFAULT_AUTO_ROTATE_PENDING_MAX_GRACE_SECS,
                    )?;
                    if !(60..=86_400).contains(&interval_secs) {
                        bail!("AUTO_ROTATE_INTERVAL_SECS must be between 60 and 86400");
                    }
                    if grace_secs > 3_600 {
                        bail!("AUTO_ROTATE_GRACE_SECS must be between 0 and 3600");
                    }
                    if pending_max_grace_secs > 86_400 {
                        bail!("AUTO_ROTATE_PENDING_MAX_GRACE_SECS must be between 0 and 86400");
                    }
                    let branches = match env_opt("AUTO_ROTATE_BRANCHES") {
                        Some(raw) => parse_auto_rotate_branches(&raw)?,
                        None => AutoRotateBranchFilter::default(),
                    };
                    let pr_mode = match env_opt("AUTO_ROTATE_PR_MODE") {
                        Some(raw) => AutoRotatePrMode::parse(&raw)?,
                        None => AutoRotatePrMode::Auto,
                    };
                    let pr_merge_method = match env_opt("AUTO_ROTATE_PR_MERGE_METHOD") {
                        Some(raw) => AutoRotatePrMergeMethod::parse(&raw)?,
                        None => AutoRotatePrMergeMethod::Squash,
                    };
                    Some(AutoRotateConfig {
                        repos,
                        github_token,
                        state_path,
                        interval_secs,
                        grace_secs,
                        pending_max_grace_secs,
                        branches,
                        pr_mode,
                        pr_merge_method,
                    })
                }
            }
            None => None,
        };

        let fork_staging_repos = match env_opt("PUBLIC_FORK_STAGING_REPOS") {
            Some(raw) => parse_fork_staging_repos(&raw)?,
            None => HashSet::new(),
        };
        let fork_staging_max_object_bytes: u64 = parse_env_or(
            "FORK_STAGING_MAX_OBJECT_BYTES",
            DEFAULT_FORK_STAGING_MAX_OBJECT_BYTES,
        )?;
        let fork_staging_max_daily_bytes: u64 = parse_env_or(
            "FORK_STAGING_MAX_DAILY_BYTES",
            DEFAULT_FORK_STAGING_MAX_DAILY_BYTES,
        )?;
        let fork_staging_max_daily_objects: usize = parse_env_or(
            "FORK_STAGING_MAX_DAILY_OBJECTS",
            DEFAULT_FORK_STAGING_MAX_DAILY_OBJECTS,
        )?;
        let fork_staging_require_fork = parse_bool_or("FORK_STAGING_REQUIRE_FORK", true)?;
        let fork_staging_promote_tokens = match env_opt("FORK_STAGING_PROMOTE_TOKENS") {
            Some(raw) => parse_fork_staging_promote_tokens(&raw)?,
            None => Vec::new(),
        };

        if fork_staging_max_object_bytes == 0
            || fork_staging_max_object_bytes > max_object_size_bytes
        {
            bail!(
                "FORK_STAGING_MAX_OBJECT_BYTES must be between 1 and LFS_MAX_OBJECT_SIZE_BYTES ({max_object_size_bytes})"
            );
        }
        if fork_staging_max_daily_bytes == 0 {
            bail!("FORK_STAGING_MAX_DAILY_BYTES must be >= 1");
        }
        if fork_staging_max_daily_objects == 0 {
            bail!("FORK_STAGING_MAX_DAILY_OBJECTS must be >= 1");
        }

        validate_public_read_conflicts(
            &public_read_repos,
            &repo_path_tokens,
            auto_rotate.as_ref().map(|c| c.repos.as_slice()),
        )?;
        validate_fork_staging_config(
            &fork_staging_repos,
            &public_read_repos,
            &repo_path_tokens,
            auto_rotate.as_ref().map(|c| c.repos.as_slice()),
        )?;

        Ok(Self {
            bind,
            public_url,
            log_format,
            log_level,
            oss,
            auth: AuthConfig {
                github_api_base_url,
                allowed_orgs,
                allowed_repos,
                public_read_repos,
                cache_ttl_secs,
                static_read_tokens,
                static_write_tokens,
                repo_path_tokens,
                fork_staging: ForkStagingConfig {
                    repos: fork_staging_repos,
                    max_object_bytes: fork_staging_max_object_bytes,
                    max_daily_bytes: fork_staging_max_daily_bytes,
                    max_daily_objects: fork_staging_max_daily_objects,
                    require_fork: fork_staging_require_fork,
                    promote_tokens: fork_staging_promote_tokens,
                },
            },
            download_check_exists,
            enable_verify,
            oss_head_concurrency,
            max_batch_objects,
            max_object_size_bytes,
            auto_rotate,
        })
    }
}

fn require_env(key: &str) -> Result<String> {
    env_opt(key).with_context(|| format!("required environment variable {key} is not set"))
}

pub fn env_opt(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn parse_env_or<T: std::str::FromStr>(key: &str, default: T) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    match env_opt(key) {
        Some(v) => v
            .parse::<T>()
            .map_err(|e| anyhow::anyhow!("invalid integer in {key}={v}: {e}")),
        None => Ok(default),
    }
}

fn parse_bool_or(key: &str, default: bool) -> Result<bool> {
    match env_opt(key) {
        Some(v) => match v.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => bail!("invalid boolean in {key}={v}"),
        },
        None => Ok(default),
    }
}

fn parse_csv_lower(key: &str) -> HashSet<String> {
    env_opt(key)
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_csv_raw(key: &str) -> Vec<String> {
    env_opt(key)
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Parse `REPO_PATH_TOKENS` entries of the form:
/// - `owner/repo:<secret>` (read + write)
/// - `owner/repo:rw:<secret>` (read + write)
/// - `owner/repo:ro:<secret>` (read-only)
///
/// Comma-separated; multiple entries for the same `owner/repo` are allowed (e.g. during rotation).
pub fn parse_repo_path_tokens(raw: &str) -> Result<Vec<RepoPathToken>> {
    let mut out = Vec::new();
    for (idx, item) in raw.split(',').enumerate() {
        let entry = item.trim();
        if entry.is_empty() {
            continue;
        }
        let parts: Vec<&str> = entry.split(':').collect();
        let (raw_repo, allow_upload, secret) = match parts.as_slice() {
            [repo, tok] => (*repo, true, *tok),
            [repo, mode, tok] => match mode.trim().to_ascii_lowercase().as_str() {
                "rw" => (*repo, true, *tok),
                "ro" => (*repo, false, *tok),
                other => bail!(
                    "invalid mode '{other}' in REPO_PATH_TOKENS entry #{}; expected 'rw' or 'ro'",
                    idx + 1
                ),
            },
            _ => bail!(
                "invalid REPO_PATH_TOKENS entry #{}; expected 'owner/repo:<secret>' or 'owner/repo:rw|ro:<secret>'",
                idx + 1
            ),
        };

        let Some((owner, repo_name)) = raw_repo.trim().split_once('/') else {
            bail!(
                "invalid repo in REPO_PATH_TOKENS entry #{}; expected 'owner/repo'",
                idx + 1
            );
        };
        let owner = owner.trim().to_ascii_lowercase();
        let repo_name = repo_name
            .trim()
            .trim_end_matches(".git")
            .to_ascii_lowercase();
        if owner.is_empty() || repo_name.is_empty() || repo_name.contains('/') {
            bail!("invalid owner/repo in REPO_PATH_TOKENS entry #{}", idx + 1);
        }

        let token = secret.trim();
        if token.len() < 16 {
            bail!(
                "REPO_PATH_TOKENS entry #{} for {owner}/{repo_name} has a token shorter than 16 characters",
                idx + 1
            );
        }
        if !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            bail!(
                "REPO_PATH_TOKENS entry #{} for {owner}/{repo_name} must use URL-safe characters [A-Za-z0-9_-]",
                idx + 1
            );
        }

        out.push(RepoPathToken {
            repo_key: format!("{owner}/{repo_name}"),
            token: token.to_string(),
            allow_upload,
        });
    }
    Ok(out)
}

pub fn parse_owner_repo_list(raw: &str) -> Result<Vec<(String, String)>> {
    parse_owner_repo_list_for(raw, "AUTO_ROTATE_REPOS")
}

/// Parse `AUTO_ROTATE_BRANCHES` entries of the form:
/// - `<branch>` (global branch allowlist; may include `/` such as `release/v1`)
/// - `owner/repo:<branch>` (repo-scoped branch allowlist)
pub fn parse_auto_rotate_branches(raw: &str) -> Result<AutoRotateBranchFilter> {
    let mut filter = AutoRotateBranchFilter::default();
    for (idx, item) in raw.split(',').enumerate() {
        let entry = item.trim();
        if entry.is_empty() {
            continue;
        }
        if let Some((raw_repo, raw_branch)) = entry.split_once(':') {
            let Some((owner, repo)) = raw_repo.trim().split_once('/') else {
                bail!(
                    "invalid AUTO_ROTATE_BRANCHES entry #{} ('{entry}'); expected '<branch>' or 'owner/repo:<branch>'",
                    idx + 1
                );
            };
            let owner = owner.trim().to_ascii_lowercase();
            let repo = repo.trim().trim_end_matches(".git").to_ascii_lowercase();
            let branch = raw_branch.trim().trim_start_matches("refs/heads/");
            if owner.is_empty() || repo.is_empty() || repo.contains('/') || branch.is_empty() {
                bail!(
                    "invalid AUTO_ROTATE_BRANCHES entry #{} ('{entry}'); expected 'owner/repo:<branch>'",
                    idx + 1
                );
            }
            if branch.contains(':') || branch.chars().any(char::is_whitespace) {
                bail!(
                    "invalid branch name '{branch}' in AUTO_ROTATE_BRANCHES entry #{}",
                    idx + 1
                );
            }
            let list = filter
                .per_repo
                .entry(format!("{owner}/{repo}"))
                .or_default();
            if !list.iter().any(|b| b == branch) {
                list.push(branch.to_string());
            }
        } else {
            let branch = entry.trim_start_matches("refs/heads/");
            if branch.is_empty() || branch.chars().any(char::is_whitespace) {
                bail!(
                    "invalid branch name '{entry}' in AUTO_ROTATE_BRANCHES entry #{}",
                    idx + 1
                );
            }
            if !filter.global.iter().any(|b| b == branch) {
                filter.global.push(branch.to_string());
            }
        }
    }
    Ok(filter)
}

pub fn parse_public_read_repos(raw: &str) -> Result<HashSet<String>> {
    let pairs = parse_owner_repo_list_for(raw, "PUBLIC_READ_REPOS")?;
    Ok(pairs
        .into_iter()
        .map(|(owner, repo)| {
            format!(
                "{}/{}",
                owner.to_ascii_lowercase(),
                repo.to_ascii_lowercase()
            )
        })
        .collect())
}

pub fn parse_fork_staging_repos(raw: &str) -> Result<HashSet<String>> {
    let pairs = parse_owner_repo_list_for(raw, "PUBLIC_FORK_STAGING_REPOS")?;
    Ok(pairs
        .into_iter()
        .map(|(owner, repo)| {
            format!(
                "{}/{}",
                owner.to_ascii_lowercase(),
                repo.to_ascii_lowercase()
            )
        })
        .collect())
}

/// Parse `FORK_STAGING_PROMOTE_TOKENS` entries of the form `owner/repo:<secret>` (comma-separated).
/// Multiple tokens per repo are supported for zero-downtime CI secret rotation.
pub fn parse_fork_staging_promote_tokens(raw: &str) -> Result<Vec<RepoPromoteToken>> {
    let mut out = Vec::new();
    for (idx, item) in raw.split(',').enumerate() {
        let entry = item.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((raw_repo, raw_secret)) = entry.split_once(':') else {
            bail!(
                "invalid FORK_STAGING_PROMOTE_TOKENS entry #{}; expected 'owner/repo:<secret>'",
                idx + 1
            );
        };
        if raw_secret.contains(':') {
            bail!(
                "invalid FORK_STAGING_PROMOTE_TOKENS entry #{}; expected 'owner/repo:<secret>'",
                idx + 1
            );
        }
        let Some((owner, repo_name)) = raw_repo.trim().split_once('/') else {
            bail!(
                "invalid repo in FORK_STAGING_PROMOTE_TOKENS entry #{}; expected 'owner/repo'",
                idx + 1
            );
        };
        let owner = owner.trim().to_ascii_lowercase();
        let repo_name = repo_name
            .trim()
            .trim_end_matches(".git")
            .to_ascii_lowercase();
        if owner.is_empty() || repo_name.is_empty() || repo_name.contains('/') {
            bail!(
                "invalid owner/repo in FORK_STAGING_PROMOTE_TOKENS entry #{}",
                idx + 1
            );
        }
        let token = raw_secret.trim();
        if token.len() < 16 {
            bail!(
                "FORK_STAGING_PROMOTE_TOKENS entry #{} for {owner}/{repo_name} has a token shorter than 16 characters",
                idx + 1
            );
        }
        if !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            bail!(
                "FORK_STAGING_PROMOTE_TOKENS entry #{} for {owner}/{repo_name} must use URL-safe characters [A-Za-z0-9_-]",
                idx + 1
            );
        }
        out.push(RepoPromoteToken {
            repo_key: format!("{owner}/{repo_name}"),
            token: token.to_string(),
        });
    }
    Ok(out)
}

fn parse_owner_repo_list_for(raw: &str, env_name: &str) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for (idx, item) in raw.split(',').enumerate() {
        let entry = item.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((owner, repo)) = entry.split_once('/') else {
            bail!(
                "invalid {env_name} entry #{} ('{entry}'); expected 'owner/repo'",
                idx + 1
            );
        };
        let owner = owner.trim();
        let repo = repo.trim().trim_end_matches(".git");
        if owner.is_empty() || repo.is_empty() || repo.contains('/') {
            bail!(
                "invalid {env_name} entry #{} ('{entry}'); expected 'owner/repo'",
                idx + 1
            );
        }
        out.push((owner.to_string(), repo.to_string()));
    }
    Ok(out)
}

fn parse_metadata_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let url =
        Url::parse(trimmed).with_context(|| format!("invalid OSS_ECS_METADATA_URL: {raw}"))?;
    let scheme = url.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        bail!("OSS_ECS_METADATA_URL scheme must be http or https, got: {scheme}");
    }
    if url.host_str().is_none() {
        bail!("OSS_ECS_METADATA_URL missing host: {raw}");
    }
    if !url.path().is_empty() && url.path() != "/" {
        bail!("OSS_ECS_METADATA_URL must not include a path: {raw}");
    }
    if url.query().is_some() || url.fragment().is_some() {
        bail!("OSS_ECS_METADATA_URL must not include a query or fragment: {raw}");
    }
    Ok(trimmed.to_string())
}

fn normalize_ecs_role_name(raw: Option<String>) -> Result<Option<String>> {
    match raw {
        Some(role) => {
            let trimmed = role.trim().trim_matches('/').to_string();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if trimmed.contains('/') || trimmed.chars().any(char::is_whitespace) {
                bail!("invalid OSS_ECS_RAM_ROLE: '{trimmed}'");
            }
            Ok(Some(trimmed))
        }
        None => Ok(None),
    }
}

pub fn resolve_oss_auth_source(
    auth_mode_raw: Option<&str>,
    ak_id: Option<String>,
    ak_secret: Option<String>,
    security_token: Option<String>,
    ecs_role_raw: Option<String>,
    metadata_base_url: String,
) -> Result<OssAuthSource> {
    let mode = auth_mode_raw
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "auto".to_string());
    let role_name = normalize_ecs_role_name(ecs_role_raw)?;

    match mode.as_str() {
        "static" => {
            let access_key_id =
                ak_id.context("OSS_ACCESS_KEY_ID is required when OSS_AUTH_MODE=static")?;
            let access_key_secret =
                ak_secret.context("OSS_ACCESS_KEY_SECRET is required when OSS_AUTH_MODE=static")?;
            Ok(OssAuthSource::Static(StaticOssCredentials {
                access_key_id,
                access_key_secret,
                security_token,
            }))
        }
        "ecs_ram_role" | "ecs-ram-role" => Ok(OssAuthSource::EcsRamRole(EcsRamRoleConfig {
            role_name,
            metadata_base_url,
        })),
        "auto" => {
            let has_ak_id = ak_id.is_some();
            let has_ak_secret = ak_secret.is_some();
            if has_ak_id != has_ak_secret {
                bail!("OSS_ACCESS_KEY_ID and OSS_ACCESS_KEY_SECRET must both be set together");
            }
            if security_token.is_some() && !has_ak_id {
                bail!("OSS_SECURITY_TOKEN requires OSS_ACCESS_KEY_ID and OSS_ACCESS_KEY_SECRET");
            }
            if has_ak_id && role_name.is_some() {
                bail!(
                    "both static OSS_ACCESS_KEY_* and OSS_ECS_RAM_ROLE are set; unset one or set OSS_AUTH_MODE explicitly"
                );
            }
            if let (Some(access_key_id), Some(access_key_secret)) = (ak_id, ak_secret) {
                Ok(OssAuthSource::Static(StaticOssCredentials {
                    access_key_id,
                    access_key_secret,
                    security_token,
                }))
            } else {
                Ok(OssAuthSource::EcsRamRole(EcsRamRoleConfig {
                    role_name,
                    metadata_base_url,
                }))
            }
        }
        other => {
            bail!("invalid OSS_AUTH_MODE '{other}'; expected 'auto', 'static', or 'ecs_ram_role'")
        }
    }
}

pub fn validate_public_read_conflicts(
    public_read_repos: &HashSet<String>,
    repo_path_tokens: &[RepoPathToken],
    auto_rotate_repos: Option<&[(String, String)]>,
) -> Result<()> {
    for entry in repo_path_tokens {
        if public_read_repos.contains(&entry.repo_key) {
            bail!(
                "repository '{}' cannot be listed in both PUBLIC_READ_REPOS and REPO_PATH_TOKENS (path tokens are for private repositories only)",
                entry.repo_key
            );
        }
    }
    if let Some(repos) = auto_rotate_repos {
        for (owner, repo) in repos {
            let key = format!(
                "{}/{}",
                owner.to_ascii_lowercase(),
                repo.to_ascii_lowercase()
            );
            if public_read_repos.contains(&key) {
                bail!(
                    "repository '{key}' cannot be listed in both PUBLIC_READ_REPOS and AUTO_ROTATE_REPOS (auto-rotation is for private repositories only)"
                );
            }
        }
    }
    Ok(())
}

pub fn validate_fork_staging_config(
    fork_staging_repos: &HashSet<String>,
    public_read_repos: &HashSet<String>,
    repo_path_tokens: &[RepoPathToken],
    auto_rotate_repos: Option<&[(String, String)]>,
) -> Result<()> {
    for repo_key in fork_staging_repos {
        if !public_read_repos.contains(repo_key) {
            bail!(
                "repository '{repo_key}' in PUBLIC_FORK_STAGING_REPOS must also be listed in PUBLIC_READ_REPOS (fork staging is for public repositories only)"
            );
        }
    }
    for entry in repo_path_tokens {
        if fork_staging_repos.contains(&entry.repo_key) {
            bail!(
                "repository '{}' cannot be listed in both PUBLIC_FORK_STAGING_REPOS and REPO_PATH_TOKENS",
                entry.repo_key
            );
        }
    }
    if let Some(repos) = auto_rotate_repos {
        for (owner, repo) in repos {
            let key = format!(
                "{}/{}",
                owner.to_ascii_lowercase(),
                repo.to_ascii_lowercase()
            );
            if fork_staging_repos.contains(&key) {
                bail!(
                    "repository '{key}' cannot be listed in both PUBLIC_FORK_STAGING_REPOS and AUTO_ROTATE_REPOS"
                );
            }
        }
    }
    Ok(())
}

fn is_valid_bucket_name(name: &str) -> bool {
    let len = name.len();
    if !(3..=63).contains(&len) {
        return false;
    }
    let bytes = name.as_bytes();
    if bytes[0] == b'-' || bytes[len - 1] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_parse_handles_scheme_and_bare_host() {
        let e1 = EndpointSpec::parse("https://oss-cn-shanghai.aliyuncs.com/").unwrap();
        assert_eq!(e1.scheme, "https");
        assert_eq!(e1.host, "oss-cn-shanghai.aliyuncs.com");
        assert_eq!(
            e1.virtual_host("demo-bucket"),
            "demo-bucket.oss-cn-shanghai.aliyuncs.com"
        );

        let e2 = EndpointSpec::parse("oss-cn-hangzhou-internal.aliyuncs.com").unwrap();
        assert_eq!(e2.scheme, "https");
        assert_eq!(e2.host, "oss-cn-hangzhou-internal.aliyuncs.com");
    }

    #[test]
    fn bucket_name_validation() {
        assert!(is_valid_bucket_name("my-lfs-bucket-01"));
        assert!(!is_valid_bucket_name("ab"));
        assert!(!is_valid_bucket_name("-bad"));
        assert!(!is_valid_bucket_name("BadUpper"));
    }

    #[test]
    fn parse_repo_path_tokens_validates_and_normalizes() {
        let parsed = parse_repo_path_tokens(
            "My-Org/Repo-A.git:0123456789abcdef_rw,my-org/repo-a:ro:fedcba9876543210-ro",
        )
        .unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].repo_key, "my-org/repo-a");
        assert!(parsed[0].allow_upload);
        assert_eq!(parsed[0].token, "0123456789abcdef_rw");
        assert_eq!(parsed[1].repo_key, "my-org/repo-a");
        assert!(!parsed[1].allow_upload);
        assert_eq!(parsed[1].token, "fedcba9876543210-ro");

        // Rejects short tokens, bad modes, and invalid URL characters
        assert!(parse_repo_path_tokens("org/repo:too_short").is_err());
        assert!(parse_repo_path_tokens("org/repo:admin:0123456789abcdef").is_err());
        assert!(parse_repo_path_tokens("org/repo:01234567/89abcdef").is_err());
        assert!(parse_repo_path_tokens("missing_slash:0123456789abcdef").is_err());
    }

    #[test]
    fn resolve_oss_auth_source_handles_static_sts_and_ecs_ram_role() {
        let base = DEFAULT_ECS_METADATA_URL.to_string();

        let static_auth = resolve_oss_auth_source(
            None,
            Some("AKID".to_string()),
            Some("SECRET".to_string()),
            Some("STS-TOK".to_string()),
            None,
            base.clone(),
        )
        .unwrap();
        assert_eq!(
            static_auth,
            OssAuthSource::Static(StaticOssCredentials {
                access_key_id: "AKID".to_string(),
                access_key_secret: "SECRET".to_string(),
                security_token: Some("STS-TOK".to_string()),
            })
        );

        let auto_ram = resolve_oss_auth_source(
            None,
            None,
            None,
            None,
            Some("my-lfs-role".to_string()),
            base.clone(),
        )
        .unwrap();
        assert_eq!(
            auto_ram,
            OssAuthSource::EcsRamRole(EcsRamRoleConfig {
                role_name: Some("my-lfs-role".to_string()),
                metadata_base_url: base.clone(),
            })
        );

        let auto_discover =
            resolve_oss_auth_source(None, None, None, None, None, base.clone()).unwrap();
        assert_eq!(
            auto_discover,
            OssAuthSource::EcsRamRole(EcsRamRoleConfig {
                role_name: None,
                metadata_base_url: base.clone(),
            })
        );

        let forced_ram = resolve_oss_auth_source(
            Some("ecs_ram_role"),
            Some("AKID".to_string()),
            Some("SECRET".to_string()),
            None,
            None,
            base.clone(),
        )
        .unwrap();
        assert_eq!(forced_ram.kind_label(), "ecs_ram_role");

        assert!(resolve_oss_auth_source(
            None,
            Some("AKID".to_string()),
            None,
            None,
            None,
            base.clone(),
        )
        .is_err());
        assert!(resolve_oss_auth_source(
            None,
            None,
            None,
            Some("STS-TOK".to_string()),
            None,
            base.clone(),
        )
        .is_err());
        assert!(resolve_oss_auth_source(
            None,
            Some("AKID".to_string()),
            Some("SECRET".to_string()),
            None,
            Some("my-role".to_string()),
            base.clone(),
        )
        .is_err());
        assert!(
            resolve_oss_auth_source(Some("static"), None, None, None, None, base.clone()).is_err()
        );
        assert!(resolve_oss_auth_source(Some("unknown"), None, None, None, None, base).is_err());
    }

    #[test]
    fn parse_metadata_base_url_validates_format() {
        assert_eq!(
            parse_metadata_base_url("http://100.100.100.200/").unwrap(),
            "http://100.100.100.200"
        );
        assert_eq!(
            parse_metadata_base_url("http://127.0.0.1:8088").unwrap(),
            "http://127.0.0.1:8088"
        );
        assert!(parse_metadata_base_url("ftp://100.100.100.200").is_err());
        assert!(parse_metadata_base_url("http://100.100.100.200/extra").is_err());
        assert!(parse_metadata_base_url("http://100.100.100.200?foo=bar").is_err());
        assert!(parse_metadata_base_url("http://100.100.100.200#frag").is_err());
    }

    #[test]
    fn parse_public_read_repos_normalizes_and_validates() {
        let parsed =
            parse_public_read_repos("My-Org/Public-One.git, example-org/Demo-Two ").unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(parsed.contains("my-org/public-one"));
        assert!(parsed.contains("example-org/demo-two"));

        assert!(parse_public_read_repos("invalid_without_slash").is_err());
        assert!(parse_public_read_repos("org/too/many").is_err());
    }

    #[test]
    fn validate_public_read_conflicts_rejects_overlap_with_private_modes() {
        let public = parse_public_read_repos("example-org/public-demo").unwrap();
        let path_tokens = vec![RepoPathToken {
            repo_key: "example-org/private-demo".to_string(),
            token: "0123456789abcdef".to_string(),
            allow_upload: true,
        }];
        let auto_rotate = vec![("example-org".to_string(), "private-demo".to_string())];
        assert!(validate_public_read_conflicts(&public, &path_tokens, Some(&auto_rotate)).is_ok());

        let conflicting_tokens = vec![RepoPathToken {
            repo_key: "example-org/public-demo".to_string(),
            token: "0123456789abcdef".to_string(),
            allow_upload: true,
        }];
        assert!(validate_public_read_conflicts(&public, &conflicting_tokens, None).is_err());

        let conflicting_rotate = vec![("Example-Org".to_string(), "Public-Demo".to_string())];
        assert!(validate_public_read_conflicts(&public, &[], Some(&conflicting_rotate)).is_err());
    }

    #[test]
    fn parse_auto_rotate_branches_supports_global_and_per_repo_entries() {
        let parsed = parse_auto_rotate_branches(
            "main, release/v1, My-Org/Demo.git:main, my-org/demo:team/feature, main",
        )
        .unwrap();
        assert_eq!(parsed.global, vec!["main", "release/v1"]);
        assert_eq!(
            parsed.branches_for_repo("My-Org", "Demo"),
            Some(&["main".to_string(), "team/feature".to_string()][..])
        );
        assert_eq!(
            parsed.branches_for_repo("other-org", "other-repo"),
            Some(&["main".to_string(), "release/v1".to_string()][..])
        );

        let empty = parse_auto_rotate_branches(" , ").unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty.branches_for_repo("my-org", "demo"), None);

        assert!(parse_auto_rotate_branches("invalid_repo:main").is_err());
        assert!(parse_auto_rotate_branches("my-org/demo:").is_err());
        assert!(parse_auto_rotate_branches("my-org/demo:bad branch").is_err());
        assert!(parse_auto_rotate_branches("my-org/demo:a:b").is_err());
    }

    #[test]
    fn parse_auto_rotate_pr_options_validates_values() {
        assert_eq!(
            AutoRotatePrMode::parse("auto").unwrap(),
            AutoRotatePrMode::Auto
        );
        assert_eq!(
            AutoRotatePrMode::parse("ALWAYS").unwrap(),
            AutoRotatePrMode::Always
        );
        assert_eq!(
            AutoRotatePrMode::parse("never").unwrap(),
            AutoRotatePrMode::Never
        );
        assert!(AutoRotatePrMode::parse("invalid").is_err());

        assert_eq!(
            AutoRotatePrMergeMethod::parse("squash").unwrap(),
            AutoRotatePrMergeMethod::Squash
        );
        assert_eq!(
            AutoRotatePrMergeMethod::parse("merge").unwrap(),
            AutoRotatePrMergeMethod::Merge
        );
        assert_eq!(
            AutoRotatePrMergeMethod::parse("rebase").unwrap(),
            AutoRotatePrMergeMethod::Rebase
        );
        assert!(AutoRotatePrMergeMethod::parse("fast-forward").is_err());
    }

    #[test]
    fn parse_and_validate_fork_staging_config() {
        let public = parse_public_read_repos("Example-Org/Public-Repo").unwrap();
        let staging = parse_fork_staging_repos("example-org/public-repo.git").unwrap();
        assert!(staging.contains("example-org/public-repo"));
        assert!(validate_fork_staging_config(&staging, &public, &[], None).is_ok());

        // Rejects repos not in PUBLIC_READ_REPOS
        let non_public = parse_fork_staging_repos("example-org/private-repo").unwrap();
        assert!(validate_fork_staging_config(&non_public, &public, &[], None).is_err());

        // Promote tokens validation
        let tokens =
            parse_fork_staging_promote_tokens("Example-Org/Public-Repo.git:0123456789abcdef_ci")
                .unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].repo_key, "example-org/public-repo");
        assert_eq!(tokens[0].token, "0123456789abcdef_ci");
        assert!(parse_fork_staging_promote_tokens("org/repo:short").is_err());
        assert!(parse_fork_staging_promote_tokens("org/repo:bad:token0123456789").is_err());
        assert!(parse_fork_staging_promote_tokens("org/repo:01234567/89abcdef").is_err());
    }
}
