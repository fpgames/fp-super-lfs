use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use url::Url;

#[derive(Debug, Clone)]
pub struct OssConfig {
    pub bucket: String,
    pub region: String,
    pub endpoint: EndpointSpec,
    pub internal_endpoint: Option<EndpointSpec>,
    pub download_base_url: Option<BaseUrlSpec>,
    pub key_prefix: String,
    pub access_key_id: String,
    pub access_key_secret: String,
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
pub struct AuthConfig {
    pub github_api_base_url: String,
    pub allowed_orgs: HashSet<String>,
    pub allowed_repos: HashSet<String>,
    pub cache_ttl_secs: u64,
    pub static_read_tokens: Vec<String>,
    pub static_write_tokens: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SshConfig {
    pub bind: SocketAddr,
    pub host_key_path: PathBuf,
    pub github_resolver_token: String,
    pub fallback_https: bool,
    pub token_ttl_secs: u64,
    pub key_sync_interval_secs: u64,
    pub extra_users: Vec<String>,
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
    pub token_secret: Option<String>,
    pub ssh: Option<SshConfig>,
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

        let access_key_id = require_env("OSS_ACCESS_KEY_ID")?;
        let access_key_secret = require_env("OSS_ACCESS_KEY_SECRET")?;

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
            access_key_id,
            access_key_secret,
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
        let cache_ttl_secs: u64 = parse_env_or("AUTH_CACHE_TTL_SECS", 600)?;
        let static_read_tokens = parse_csv_raw("STATIC_READ_TOKENS");
        let static_write_tokens = parse_csv_raw("STATIC_WRITE_TOKENS");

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

        let token_secret = env_opt("LFS_TOKEN_SECRET");

        let ssh = match env_opt("LFS_SSH_BIND") {
            Some(ssh_bind_raw) => {
                let ssh_bind: SocketAddr = ssh_bind_raw
                    .parse()
                    .with_context(|| format!("invalid LFS_SSH_BIND address: {ssh_bind_raw}"))?;
                if public_url.is_none() {
                    bail!("LFS_PUBLIC_URL is required when LFS_SSH_BIND is enabled (e.g. https://lfs.example.com)");
                }
                let github_resolver_token = require_env("GITHUB_SSH_RESOLVER_TOKEN")?;
                let host_key_path = PathBuf::from(
                    env_opt("LFS_SSH_HOST_KEY_PATH")
                        .unwrap_or_else(|| "/data/ssh_host_ed25519_key".to_string()),
                );
                let fallback_https = parse_bool_or("LFS_SSH_FALLBACK_HTTPS", true)?;
                let token_ttl_secs: u64 = parse_env_or("LFS_SSH_TOKEN_TTL_SECS", 900)?;
                let key_sync_interval_secs: u64 =
                    parse_env_or("LFS_SSH_KEY_SYNC_INTERVAL_SECS", 600)?;
                let extra_users = parse_csv_raw("LFS_SSH_EXTRA_USERS");

                if token_ttl_secs == 0 || token_ttl_secs > 86_400 {
                    bail!("LFS_SSH_TOKEN_TTL_SECS must be between 1 and 86400");
                }

                Some(SshConfig {
                    bind: ssh_bind,
                    host_key_path,
                    github_resolver_token,
                    fallback_https,
                    token_ttl_secs,
                    key_sync_interval_secs,
                    extra_users,
                })
            }
            None => None,
        };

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
                cache_ttl_secs,
                static_read_tokens,
                static_write_tokens,
            },
            download_check_exists,
            enable_verify,
            oss_head_concurrency,
            max_batch_objects,
            max_object_size_bytes,
            token_secret,
            ssh,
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
}
