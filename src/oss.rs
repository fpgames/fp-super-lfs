use crate::config::{EcsRamRoleConfig, EndpointSpec, OssAuthSource, OssConfig};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures::StreamExt;
use hmac::{Hmac, Mac};
use quick_xml::events::Event;
use quick_xml::Reader;
use reqwest::{redirect::Policy, Body, Client, Method, StatusCode};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::fs::File;
use tokio::sync::Mutex;
use tokio_util::io::ReaderStream;
use tracing::{debug, info, warn};

type HmacSha256 = Hmac<Sha256>;

const STS_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);
const STS_MIN_REMAINING_SECS: i64 = 60;

#[derive(Debug, Clone)]
pub struct OssCredentials {
    pub access_key_id: String,
    pub access_key_secret: String,
    pub security_token: Option<String>,
    pub expiration: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignedAction {
    pub href: String,
    pub expires_in: u64,
}

#[derive(Debug, Default)]
struct CredentialCache {
    active: Option<OssCredentials>,
    discovered_role: Option<String>,
    last_refresh_attempt: Option<Instant>,
}

impl CredentialCache {
    fn reusable_active(&self, margin: ChronoDuration) -> Option<OssCredentials> {
        let active = self.active.as_ref()?;
        let exp = active.expiration?;
        let now = Utc::now();
        if now + margin < exp {
            return Some(active.clone());
        }
        // Avoid hammering ECS IMDS on every object in a batch when metadata has not
        // yet rotated the STS token (or transiently failed) while the cached token
        // still has comfortable remaining lifetime.
        if now + ChronoDuration::seconds(STS_MIN_REMAINING_SECS) < exp
            && self
                .last_refresh_attempt
                .is_some_and(|t| t.elapsed() < STS_REFRESH_COOLDOWN)
        {
            return Some(active.clone());
        }
        None
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EcsRamCredentialsResponse {
    access_key_id: String,
    access_key_secret: String,
    security_token: String,
    expiration: String,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OssClient {
    config: OssConfig,
    http: Client,
    imds_http: Client,
    use_internal_for_ops: bool,
    cred_cache: Arc<RwLock<CredentialCache>>,
    refresh_lock: Arc<Mutex<()>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyDigestResult {
    Ok,
    NotFound,
    SizeMismatch { actual: u64 },
    Sha256Mismatch { actual_oid: String },
}

#[derive(Debug, Clone)]
pub struct ListPage {
    pub objects: Vec<(String, u64)>,
    pub next_continuation_token: Option<String>,
}

impl OssClient {
    pub fn new(config: OssConfig, use_internal_for_ops: bool) -> Result<Self> {
        let http = Client::builder()
            .pool_max_idle_per_host(64)
            .pool_idle_timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(600))
            .user_agent(concat!("git-lfs-oss/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("failed to build OSS HTTP client")?;
        let imds_http = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5))
            .user_agent(concat!("git-lfs-oss/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("failed to build ECS metadata HTTP client")?;
        Ok(Self {
            config,
            http,
            imds_http,
            use_internal_for_ops,
            cred_cache: Arc::new(RwLock::new(CredentialCache::default())),
            refresh_lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn config(&self) -> &OssConfig {
        &self.config
    }

    /// Eagerly verify/fetch credentials on startup so missing ECS RAM roles fail fast.
    pub async fn warm_credentials(&self) -> Result<()> {
        self.resolve_credentials().await.map(|_| ())
    }

    #[cfg(test)]
    pub(crate) fn with_http_client(mut self, http: Client) -> Self {
        self.http = http;
        self
    }

    fn ops_endpoint(&self) -> &EndpointSpec {
        if self.use_internal_for_ops {
            self.config
                .internal_endpoint
                .as_ref()
                .unwrap_or(&self.config.endpoint)
        } else {
            &self.config.endpoint
        }
    }

    fn sts_refresh_margin_secs(&self) -> i64 {
        self.config
            .presign_expires_secs
            .saturating_add(300)
            .min(3600) as i64
    }

    fn effective_expires_secs(&self, creds: &OssCredentials, requested: u64) -> Result<u64> {
        let Some(exp) = creds.expiration else {
            return Ok(requested);
        };
        let remaining = (exp - Utc::now()).num_seconds();
        if remaining <= 0 {
            bail!("STS credentials expired before presigning URL");
        }
        let max_ttl = (remaining as u64).max(1);
        Ok(requested.clamp(1, max_ttl))
    }

    pub async fn resolve_credentials(&self) -> Result<OssCredentials> {
        match &self.config.auth {
            OssAuthSource::Static(s) => Ok(OssCredentials {
                access_key_id: s.access_key_id.clone(),
                access_key_secret: s.access_key_secret.clone(),
                security_token: s.security_token.clone(),
                expiration: None,
            }),
            OssAuthSource::EcsRamRole(cfg) => {
                let margin = ChronoDuration::seconds(self.sts_refresh_margin_secs());
                {
                    let guard = self.cred_cache.read().expect("cred_cache lock poisoned");
                    if let Some(active) = guard.reusable_active(margin) {
                        return Ok(active);
                    }
                }

                let _refresh_guard = self.refresh_lock.lock().await;
                let cached_role = {
                    let guard = self.cred_cache.read().expect("cred_cache lock poisoned");
                    if let Some(active) = guard.reusable_active(margin) {
                        return Ok(active);
                    }
                    guard.discovered_role.clone()
                };

                let attempt_at = Instant::now();
                match self
                    .fetch_ecs_sts_credentials(cfg, cached_role.as_deref())
                    .await
                {
                    Ok((role_name, creds)) => {
                        let mut guard = self.cred_cache.write().expect("cred_cache lock poisoned");
                        guard.discovered_role = Some(role_name);
                        guard.active = Some(creds.clone());
                        guard.last_refresh_attempt = Some(attempt_at);
                        Ok(creds)
                    }
                    Err(err) => {
                        let fallback = {
                            let mut guard =
                                self.cred_cache.write().expect("cred_cache lock poisoned");
                            guard.last_refresh_attempt = Some(attempt_at);
                            guard.active.as_ref().and_then(|c| {
                                let exp = c.expiration?;
                                (Utc::now() + ChronoDuration::seconds(STS_MIN_REMAINING_SECS) < exp)
                                    .then(|| c.clone())
                            })
                        };
                        if let Some(still_valid) = fallback {
                            warn!(
                                error = %err,
                                "failed to refresh ECS RAM role STS credentials; using still-valid cached credentials"
                            );
                            Ok(still_valid)
                        } else {
                            Err(err)
                        }
                    }
                }
            }
        }
    }

    async fn discover_ecs_ram_role(&self, base: &str, imds_token: Option<&str>) -> Result<String> {
        let mut req = self
            .imds_http
            .get(format!("{base}/latest/meta-data/ram/security-credentials/"));
        if let Some(tok) = imds_token {
            req = req.header("X-aliyun-ecs-metadata-token", tok);
        }
        let resp = req
            .send()
            .await
            .context("failed to query ECS RAM role list from metadata service")?;
        if !resp.status().is_success() {
            bail!(
                "ECS metadata RAM role discovery failed with status {} (is a RAM role attached to this instance?)",
                resp.status()
            );
        }
        let body = resp
            .text()
            .await
            .context("failed to read ECS RAM role list from metadata service")?;
        let roles: Vec<&str> = body
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        match roles.as_slice() {
            [] => bail!("no RAM role is attached to this ECS instance"),
            [single] => {
                if single.contains('/') || single.chars().any(char::is_whitespace) {
                    bail!("unexpected RAM role name from ECS metadata: '{single}'");
                }
                Ok((*single).to_string())
            }
            _ => bail!(
                "multiple RAM roles returned by ECS metadata ({}); set OSS_ECS_RAM_ROLE explicitly",
                roles.join(", ")
            ),
        }
    }

    async fn fetch_ecs_sts_credentials(
        &self,
        cfg: &EcsRamRoleConfig,
        cached_role: Option<&str>,
    ) -> Result<(String, OssCredentials)> {
        let base = cfg.metadata_base_url.trim_end_matches('/');

        let imds_token = match self
            .imds_http
            .put(format!("{base}/latest/api/token"))
            .header("X-aliyun-ecs-metadata-token-ttl-seconds", "300")
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let tok = resp
                    .text()
                    .await
                    .context("failed to read ECS IMDSv2 token response")?;
                let trimmed = tok.trim();
                if trimmed.is_empty() {
                    bail!("ECS IMDSv2 token endpoint returned an empty token");
                }
                Some(trimmed.to_string())
            }
            Ok(resp)
                if matches!(
                    resp.status(),
                    StatusCode::NOT_FOUND
                        | StatusCode::METHOD_NOT_ALLOWED
                        | StatusCode::NOT_IMPLEMENTED
                ) =>
            {
                debug!(
                    status = %resp.status(),
                    "ECS IMDSv2 token endpoint unavailable; falling back to IMDSv1"
                );
                None
            }
            Ok(resp) => {
                let status = resp.status();
                bail!("ECS IMDSv2 token request failed with status {status}");
            }
            Err(e) => {
                return Err(e).context(
                    "failed to reach Alibaba Cloud ECS metadata service for IMDSv2 token \
                     (if not running on Alibaba Cloud ECS, set OSS_ACCESS_KEY_ID and OSS_ACCESS_KEY_SECRET; \
                     if running in Docker bridge mode with IMDSv2 enforced, ensure ECS HttpPutResponseHopLimit >= 2)",
                );
            }
        };

        let (mut role_name, used_cached_role) = if let Some(explicit) = &cfg.role_name {
            (explicit.clone(), false)
        } else if let Some(cached) = cached_role {
            (cached.to_string(), true)
        } else {
            (
                self.discover_ecs_ram_role(base, imds_token.as_deref())
                    .await?,
                false,
            )
        };

        let mut resp = self
            .request_ecs_role_credentials(base, &role_name, imds_token.as_deref())
            .await?;
        if resp.status() == StatusCode::NOT_FOUND && cfg.role_name.is_none() && used_cached_role {
            warn!(
                role = %role_name,
                "cached ECS RAM role returned 404 from metadata service; re-discovering attached RAM role"
            );
            role_name = self
                .discover_ecs_ram_role(base, imds_token.as_deref())
                .await?;
            resp = self
                .request_ecs_role_credentials(base, &role_name, imds_token.as_deref())
                .await?;
        }
        if !resp.status().is_success() {
            bail!(
                "ECS metadata returned status {} for RAM role '{role_name}'",
                resp.status()
            );
        }

        let payload: EcsRamCredentialsResponse = resp
            .json()
            .await
            .context("failed to parse ECS RAM role STS credentials JSON")?;
        if let Some(code) = &payload.code {
            if !code.eq_ignore_ascii_case("Success") {
                bail!("ECS RAM role STS metadata returned non-success Code: {code}");
            }
        }
        let access_key_id = payload.access_key_id.trim().to_string();
        let access_key_secret = payload.access_key_secret.trim().to_string();
        let security_token = payload.security_token.trim().to_string();
        if access_key_id.is_empty() || access_key_secret.is_empty() || security_token.is_empty() {
            bail!("ECS RAM role STS response contained empty credential fields");
        }

        let expiration = DateTime::parse_from_rfc3339(payload.expiration.trim())
            .with_context(|| {
                format!(
                    "invalid STS Expiration timestamp from ECS metadata: '{}'",
                    payload.expiration
                )
            })?
            .with_timezone(&Utc);
        if expiration <= Utc::now() {
            bail!("ECS metadata returned already-expired STS credentials ({expiration})");
        }

        info!(
            role = %role_name,
            expiration = %expiration,
            "refreshed Alibaba Cloud ECS RAM role STS credentials"
        );

        Ok((
            role_name,
            OssCredentials {
                access_key_id,
                access_key_secret,
                security_token: Some(security_token),
                expiration: Some(expiration),
            },
        ))
    }

    async fn request_ecs_role_credentials(
        &self,
        base: &str,
        role_name: &str,
        imds_token: Option<&str>,
    ) -> Result<reqwest::Response> {
        let encoded_role = uri_encode_component(role_name);
        let mut req = self.imds_http.get(format!(
            "{base}/latest/meta-data/ram/security-credentials/{encoded_role}"
        ));
        if let Some(tok) = imds_token {
            req = req.header("X-aliyun-ecs-metadata-token", tok);
        }
        req.send().await.with_context(|| {
            format!("failed to fetch STS credentials for ECS RAM role '{role_name}'")
        })
    }

    /// Generate an Alibaba Cloud OSS V4 (`OSS4-HMAC-SHA256`) presigned GET URL
    /// for Git LFS clients to download directly from OSS (or a custom CNAME/CDN domain).
    pub async fn presign_download(&self, object_key: &str) -> Result<PresignedAction> {
        let creds = self.resolve_credentials().await?;
        let expires_in = self.effective_expires_secs(&creds, self.config.presign_expires_secs)?;
        let now = Utc::now();
        let href = if let Some(custom) = &self.config.download_base_url {
            let clean_key = object_key.trim_start_matches('/');
            let full_path = if custom.base_path.is_empty() {
                clean_key.to_string()
            } else {
                format!("{}/{clean_key}", custom.base_path)
            };
            self.presign_v4_raw(
                &creds,
                "GET",
                &custom.scheme,
                &custom.host,
                clean_key,
                &full_path,
                &[],
                None,
                expires_in,
                now,
            )
        } else {
            let ep = &self.config.endpoint;
            let host = ep.virtual_host(&self.config.bucket);
            self.presign_v4_raw(
                &creds,
                "GET",
                &ep.scheme,
                &host,
                object_key,
                object_key,
                &[],
                None,
                expires_in,
                now,
            )
        };
        Ok(PresignedAction { href, expires_in })
    }

    /// Generate an Alibaba Cloud OSS V4 presigned PUT URL for direct client uploads.
    /// Alibaba Cloud OSS V4 automatically includes `content-type` in CanonicalHeaders
    /// whenever the client sends a `Content-Type` header, so we sign with
    /// `application/octet-stream` and instruct Git LFS clients via `actions.upload.header`.
    pub async fn presign_upload(&self, object_key: &str) -> Result<PresignedAction> {
        let creds = self.resolve_credentials().await?;
        let expires_in = self.effective_expires_secs(&creds, self.config.presign_expires_secs)?;
        let now = Utc::now();
        let ep = &self.config.endpoint;
        let host = ep.virtual_host(&self.config.bucket);
        let href = self.presign_v4_raw(
            &creds,
            "PUT",
            &ep.scheme,
            &host,
            object_key,
            object_key,
            &[],
            Some("application/octet-stream"),
            expires_in,
            now,
        );
        Ok(PresignedAction { href, expires_in })
    }

    /// Presign an operation against the server-side ops endpoint (internal when enabled).
    pub async fn presign_ops(
        &self,
        method: &str,
        object_key: &str,
        extra_query: &[(&str, &str)],
        content_type: Option<&str>,
        expires_secs: u64,
    ) -> Result<String> {
        let creds = self.resolve_credentials().await?;
        let effective_expires = self.effective_expires_secs(&creds, expires_secs)?;
        let now = Utc::now();
        let ep = self.ops_endpoint();
        let host = ep.virtual_host(&self.config.bucket);
        Ok(self.presign_v4_raw(
            &creds,
            method,
            &ep.scheme,
            &host,
            object_key,
            object_key,
            extra_query,
            content_type,
            effective_expires,
            now,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn presign_v4_raw(
        &self,
        creds: &OssCredentials,
        method: &str,
        scheme: &str,
        host: &str,
        canonical_key: &str,
        request_path: &str,
        extra_query: &[(&str, &str)],
        content_type: Option<&str>,
        expires_secs: u64,
        now: DateTime<Utc>,
    ) -> String {
        let date_stamp = now.format("%Y%m%d").to_string();
        let iso_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let scope = format!("{date_stamp}/{}/oss/aliyun_v4_request", self.config.region);
        let credential = format!("{}/{scope}", creds.access_key_id);
        let expires_str = expires_secs.to_string();
        let host_lower = host.to_ascii_lowercase();

        let clean_canonical_key = canonical_key.trim_start_matches('/');
        let encoded_canonical_key = uri_encode_path(clean_canonical_key);
        let canonical_uri = if encoded_canonical_key.is_empty() {
            format!("/{}/", self.config.bucket)
        } else {
            format!("/{}/{encoded_canonical_key}", self.config.bucket)
        };

        let mut query_pairs: Vec<(String, String)> = Vec::with_capacity(extra_query.len() + 6);
        for (k, v) in extra_query {
            query_pairs.push((uri_encode_component(k), uri_encode_component(v)));
        }
        query_pairs.push(("x-oss-additional-headers".to_string(), "host".to_string()));
        query_pairs.push((
            "x-oss-credential".to_string(),
            uri_encode_component(&credential),
        ));
        query_pairs.push(("x-oss-date".to_string(), iso_date.clone()));
        query_pairs.push(("x-oss-expires".to_string(), expires_str));
        if let Some(security_token) = &creds.security_token {
            query_pairs.push((
                "x-oss-security-token".to_string(),
                uri_encode_component(security_token),
            ));
        }
        query_pairs.push((
            "x-oss-signature-version".to_string(),
            "OSS4-HMAC-SHA256".to_string(),
        ));
        query_pairs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let canonical_query: String = query_pairs
            .iter()
            .map(|(k, v)| {
                if v.is_empty() {
                    k.clone()
                } else {
                    format!("{k}={v}")
                }
            })
            .collect::<Vec<_>>()
            .join("&");

        // Alibaba Cloud OSS V4 CanonicalHeaders sorted by lowercase header name:
        // `content-type` (when present) precedes `host`.
        let canonical_headers = match content_type {
            Some(ct) => format!("content-type:{}\nhost:{host_lower}\n", ct.trim()),
            None => format!("host:{host_lower}\n"),
        };

        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD"
        );
        let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
        let string_to_sign = format!("OSS4-HMAC-SHA256\n{iso_date}\n{scope}\n{canonical_hash}");

        let signing_key =
            derive_v4_signing_key(&creds.access_key_secret, &date_stamp, &self.config.region);
        let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

        let clean_req_path = request_path.trim_start_matches('/');
        let encoded_req_path = uri_encode_path(clean_req_path);
        format!(
            "{scheme}://{host}/{encoded_req_path}?{canonical_query}&x-oss-signature={signature}"
        )
    }

    /// Check whether an object exists in OSS and return its size (`Content-Length`).
    pub async fn head_object(&self, object_key: &str) -> Result<Option<ObjectMeta>> {
        let url = self.presign_ops("HEAD", object_key, &[], None, 300).await?;
        let resp = self
            .http
            .request(Method::HEAD, &url)
            .send()
            .await
            .context("OSS HEAD request failed")?;

        match resp.status() {
            StatusCode::OK => {
                let size = resp
                    .headers()
                    .get(reqwest::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                Ok(Some(ObjectMeta { size }))
            }
            StatusCode::NOT_FOUND => Ok(None),
            status => {
                bail!("OSS HEAD returned unexpected status {status}");
            }
        }
    }

    /// Upload in-memory bytes via V4 presigned PUT.
    pub async fn put_bytes(&self, object_key: &str, data: Vec<u8>) -> Result<()> {
        let len = data.len() as u64;
        let url = self
            .presign_ops(
                "PUT",
                object_key,
                &[],
                Some("application/octet-stream"),
                900,
            )
            .await?;
        let resp = self
            .http
            .request(Method::PUT, &url)
            .header(reqwest::header::CONTENT_LENGTH, len)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(data)
            .send()
            .await
            .context("OSS PUT bytes request failed")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("OSS PUT failed with status {status}: {text}");
        }
        Ok(())
    }

    /// Stream a local file directly to OSS via V4 presigned PUT with constant memory usage.
    pub async fn put_file_stream(
        &self,
        object_key: &str,
        path: &std::path::Path,
        size: u64,
    ) -> Result<()> {
        let file = File::open(path)
            .await
            .with_context(|| format!("failed to open file for upload: {}", path.display()))?;
        let stream = ReaderStream::with_capacity(file, 256 * 1024);
        let body = Body::wrap_stream(stream);

        let url = self
            .presign_ops(
                "PUT",
                object_key,
                &[],
                Some("application/octet-stream"),
                3600,
            )
            .await?;
        let resp = self
            .http
            .request(Method::PUT, &url)
            .header(reqwest::header::CONTENT_LENGTH, size)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(body)
            .send()
            .await
            .context("OSS streaming PUT request failed")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("OSS streaming PUT failed with status {status}: {text}");
        }
        Ok(())
    }

    /// Download bytes from OSS via V4 presigned GET (used for verification/testing).
    pub async fn get_bytes(&self, object_key: &str) -> Result<Vec<u8>> {
        let url = self.presign_ops("GET", object_key, &[], None, 300).await?;
        let resp = self
            .http
            .request(Method::GET, &url)
            .send()
            .await
            .context("OSS GET request failed")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("OSS GET failed with status {status}: {text}");
        }
        Ok(resp.bytes().await?.to_vec())
    }

    /// Stream an object from OSS (using the internal VPC ops endpoint when configured)
    /// and verify both its exact byte size and SHA-256 digest in constant memory.
    pub async fn verify_object_sha256(
        &self,
        object_key: &str,
        expected_oid: &str,
        expected_size: u64,
    ) -> Result<VerifyDigestResult> {
        let url = self.presign_ops("GET", object_key, &[], None, 300).await?;
        let resp = self
            .http
            .request(Method::GET, &url)
            .send()
            .await
            .context("OSS GET stream request failed")?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(VerifyDigestResult::NotFound);
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("OSS GET stream failed with status {status}: {text}");
        }

        if let Some(cl) = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
        {
            if cl != expected_size {
                return Ok(VerifyDigestResult::SizeMismatch { actual: cl });
            }
        }

        let mut hasher = Sha256::new();
        let mut total_bytes: u64 = 0;
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let bytes = chunk.context("error reading OSS object stream")?;
            total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            if total_bytes > expected_size {
                return Ok(VerifyDigestResult::SizeMismatch {
                    actual: total_bytes,
                });
            }
            hasher.update(&bytes);
        }

        if total_bytes != expected_size {
            return Ok(VerifyDigestResult::SizeMismatch {
                actual: total_bytes,
            });
        }

        let actual_oid = hex::encode(hasher.finalize());
        if !actual_oid.eq_ignore_ascii_case(expected_oid) {
            return Ok(VerifyDigestResult::Sha256Mismatch { actual_oid });
        }

        Ok(VerifyDigestResult::Ok)
    }

    /// Server-side OSS CopyObject within the same bucket using OSS4-HMAC-SHA256 header signing.
    pub async fn copy_object(&self, source_key: &str, dest_key: &str) -> Result<()> {
        let creds = self.resolve_credentials().await?;
        let now = Utc::now();
        let ep = self.ops_endpoint();
        let host = ep.virtual_host(&self.config.bucket);

        let clean_src = source_key.trim_start_matches('/');
        let encoded_src = uri_encode_path(clean_src);
        let copy_source_value = format!("/{}/{encoded_src}", self.config.bucket);

        let clean_dest = dest_key.trim_start_matches('/');
        let encoded_dest = uri_encode_path(clean_dest);

        let extra_x_oss = vec![("x-oss-copy-source", copy_source_value.as_str())];
        let (iso_date, auth_header) =
            self.sign_v4_header_raw(&creds, "PUT", &host, clean_dest, &extra_x_oss, now);

        let url = format!("{}://{host}/{encoded_dest}", ep.scheme);
        let mut req = self
            .http
            .request(Method::PUT, &url)
            .header(reqwest::header::CONTENT_LENGTH, 0_u64)
            .header("x-oss-content-sha256", "UNSIGNED-PAYLOAD")
            .header("x-oss-copy-source", &copy_source_value)
            .header("x-oss-date", &iso_date)
            .header(reqwest::header::AUTHORIZATION, &auth_header);
        if let Some(st) = &creds.security_token {
            req = req.header("x-oss-security-token", st);
        }

        let resp = req.send().await.context("OSS CopyObject request failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("OSS CopyObject failed with status {status}: {text}");
        }
        Ok(())
    }

    /// Delete an object in OSS via V4 presigned DELETE. Treats 404 as already deleted.
    pub async fn delete_object(&self, object_key: &str) -> Result<()> {
        let url = self
            .presign_ops("DELETE", object_key, &[], None, 300)
            .await?;
        let resp = self
            .http
            .request(Method::DELETE, &url)
            .send()
            .await
            .context("OSS DELETE request failed")?;

        if resp.status().is_success() || resp.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        bail!("OSS DELETE failed with status {status}: {text}");
    }

    /// Build an OSS V4 `Authorization: OSS4-HMAC-SHA256 ...` header for server-side requests
    /// that require signed `x-oss-*` headers (such as `x-oss-copy-source`).
    pub fn sign_v4_header_raw(
        &self,
        creds: &OssCredentials,
        method: &str,
        host: &str,
        canonical_key: &str,
        extra_x_oss_headers: &[(&str, &str)],
        now: DateTime<Utc>,
    ) -> (String, String) {
        let date_stamp = now.format("%Y%m%d").to_string();
        let iso_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let scope = format!("{date_stamp}/{}/oss/aliyun_v4_request", self.config.region);
        let host_lower = host.to_ascii_lowercase();

        let clean_canonical_key = canonical_key.trim_start_matches('/');
        let encoded_canonical_key = uri_encode_path(clean_canonical_key);
        let canonical_uri = if encoded_canonical_key.is_empty() {
            format!("/{}/", self.config.bucket)
        } else {
            format!("/{}/{encoded_canonical_key}", self.config.bucket)
        };

        let mut canon_headers: Vec<(String, String)> =
            Vec::with_capacity(extra_x_oss_headers.len() + 4);
        canon_headers.push(("host".to_string(), host_lower));
        canon_headers.push((
            "x-oss-content-sha256".to_string(),
            "UNSIGNED-PAYLOAD".to_string(),
        ));
        canon_headers.push(("x-oss-date".to_string(), iso_date.clone()));
        if let Some(st) = &creds.security_token {
            canon_headers.push(("x-oss-security-token".to_string(), st.trim().to_string()));
        }
        for (k, v) in extra_x_oss_headers {
            canon_headers.push((k.to_ascii_lowercase(), v.trim().to_string()));
        }
        canon_headers.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut canonical_headers = String::new();
        for (k, v) in &canon_headers {
            canonical_headers.push_str(k);
            canonical_headers.push(':');
            canonical_headers.push_str(v);
            canonical_headers.push('\n');
        }

        let canonical_request =
            format!("{method}\n{canonical_uri}\n\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD");
        let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
        let string_to_sign = format!("OSS4-HMAC-SHA256\n{iso_date}\n{scope}\n{canonical_hash}");

        let signing_key =
            derive_v4_signing_key(&creds.access_key_secret, &date_stamp, &self.config.region);
        let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

        let auth = format!(
            "OSS4-HMAC-SHA256 Credential={}/{scope},AdditionalHeaders=host,Signature={signature}",
            creds.access_key_id
        );
        (iso_date, auth)
    }

    /// List one page of objects under a prefix using OSS ListObjectsV2.
    pub async fn list_objects_v2(
        &self,
        prefix: &str,
        continuation_token: Option<&str>,
    ) -> Result<ListPage> {
        let mut query = vec![("list-type", "2"), ("max-keys", "1000"), ("prefix", prefix)];
        if let Some(tok) = continuation_token {
            query.push(("continuation-token", tok));
        }

        let url = self.presign_ops("GET", "", &query, None, 300).await?;
        let resp = self
            .http
            .request(Method::GET, &url)
            .send()
            .await
            .context("OSS ListObjectsV2 request failed")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("OSS ListObjectsV2 failed with status {status}: {text}");
        }

        let xml = resp
            .text()
            .await
            .context("failed to read ListObjectsV2 XML")?;
        parse_list_v2_xml(&xml)
    }

    /// List all existing objects under a prefix into a map of `object_key -> size`.
    pub async fn list_all_objects(&self, prefix: &str) -> Result<HashMap<String, u64>> {
        let mut all = HashMap::new();
        let mut token: Option<String> = None;
        loop {
            let page = self.list_objects_v2(prefix, token.as_deref()).await?;
            for (k, size) in page.objects {
                all.insert(k, size);
            }
            match page.next_continuation_token {
                Some(next) if !next.is_empty() => token = Some(next),
                _ => break,
            }
        }
        Ok(all)
    }
}

fn derive_v4_signing_key(secret: &str, date_stamp: &str, region: &str) -> Vec<u8> {
    let initial_key = format!("aliyun_v4{secret}");
    let k_date = hmac_sha256(initial_key.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"oss");
    hmac_sha256(&k_service, b"aliyun_v4_request")
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts key of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn uri_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for &b in input.as_bytes() {
        if is_unreserved(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0f));
        }
    }
    out
}

pub fn uri_encode_path(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for &b in input.as_bytes() {
        if is_unreserved(b) || b == b'/' {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0f));
        }
    }
    out
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~')
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => unreachable!(),
    }
}

fn parse_list_v2_xml(xml: &str) -> Result<ListPage> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut buf = Vec::new();
    let mut objects = Vec::new();
    let mut next_token: Option<String> = None;

    let mut in_contents = false;
    let mut current_tag: Option<String> = None;
    let mut cur_key = String::new();
    let mut cur_size = String::new();
    let mut cur_next = String::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if name == "Contents" {
                    in_contents = true;
                    cur_key.clear();
                    cur_size.clear();
                } else {
                    current_tag = Some(name);
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if name == "Contents" {
                    if !cur_key.is_empty() {
                        let size = cur_size.trim().parse::<u64>().unwrap_or(0);
                        objects.push((cur_key.clone(), size));
                    }
                    in_contents = false;
                } else if name == "NextContinuationToken" && !cur_next.is_empty() {
                    next_token = Some(cur_next.clone());
                    cur_next.clear();
                }
                current_tag = None;
            }
            Ok(Event::Text(e)) => {
                let txt = e.unescape().context("XML unescape error")?;
                match current_tag.as_deref() {
                    Some("Key") if in_contents => cur_key.push_str(&txt),
                    Some("Size") if in_contents => cur_size.push_str(&txt),
                    Some("NextContinuationToken") => cur_next.push_str(&txt),
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => bail!("failed to parse OSS ListObjectsV2 XML: {e}"),
            _ => {}
        }
        buf.clear();
    }

    Ok(ListPage {
        objects,
        next_continuation_token: next_token,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{EndpointSpec, StaticOssCredentials};
    use axum::extract::State as AxumState;
    use axum::http::HeaderMap as AxumHeaderMap;
    use axum::routing::{get, put};
    use axum::Router;
    use chrono::TimeZone;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    fn sample_static_creds(security_token: Option<&str>) -> OssCredentials {
        OssCredentials {
            access_key_id: "AKIDEXAMPLE".to_string(),
            access_key_secret: "SECRETKEYEXAMPLE".to_string(),
            security_token: security_token.map(ToString::to_string),
            expiration: None,
        }
    }

    fn sample_config() -> OssConfig {
        OssConfig {
            bucket: "example-bucket".to_string(),
            region: "cn-shanghai".to_string(),
            endpoint: EndpointSpec::parse("https://oss-cn-shanghai.aliyuncs.com").unwrap(),
            internal_endpoint: None,
            download_base_url: None,
            key_prefix: "lfs".to_string(),
            auth: OssAuthSource::Static(StaticOssCredentials {
                access_key_id: "AKIDEXAMPLE".to_string(),
                access_key_secret: "SECRETKEYEXAMPLE".to_string(),
                security_token: None,
            }),
            presign_expires_secs: 900,
        }
    }

    #[test]
    fn presign_v4_url_is_deterministic_and_well_formed() {
        let client = OssClient::new(sample_config(), false).unwrap();
        let creds = sample_static_creds(None);
        let fixed_time = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        let url = client.presign_v4_raw(
            &creds,
            "GET",
            "https",
            "example-bucket.oss-cn-shanghai.aliyuncs.com",
            "lfs/org/repo/objects/ab/cd/abcd",
            "lfs/org/repo/objects/ab/cd/abcd",
            &[],
            None,
            900,
            fixed_time,
        );

        assert!(url.starts_with(
            "https://example-bucket.oss-cn-shanghai.aliyuncs.com/lfs/org/repo/objects/ab/cd/abcd?"
        ));
        assert!(url.contains("x-oss-additional-headers=host"));
        assert!(url.contains(
            "x-oss-credential=AKIDEXAMPLE%2F20260102%2Fcn-shanghai%2Foss%2Faliyun_v4_request"
        ));
        assert!(url.contains("x-oss-date=20260102T030405Z"));
        assert!(url.contains("x-oss-expires=900"));
        assert!(!url.contains("x-oss-security-token"));
        assert!(url.contains("x-oss-signature-version=OSS4-HMAC-SHA256"));
        assert!(url.contains("&x-oss-signature="));
        let sig = url.rsplit("x-oss-signature=").next().unwrap();
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn presign_v4_url_includes_encoded_security_token_for_sts() {
        let client = OssClient::new(sample_config(), false).unwrap();
        let creds = sample_static_creds(Some("STS+tok/en=="));
        let fixed_time = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        let url = client.presign_v4_raw(
            &creds,
            "PUT",
            "https",
            "example-bucket.oss-accelerate.aliyuncs.com",
            "lfs/org/repo/objects/ab/cd/abcd",
            "lfs/org/repo/objects/ab/cd/abcd",
            &[],
            Some("application/octet-stream"),
            900,
            fixed_time,
        );

        assert!(url.contains("x-oss-security-token=STS%2Btok%2Fen%3D%3D"));
        let expires_idx = url.find("x-oss-expires=").unwrap();
        let token_idx = url.find("x-oss-security-token=").unwrap();
        let ver_idx = url.find("x-oss-signature-version=").unwrap();
        assert!(expires_idx < token_idx && token_idx < ver_idx);
    }

    #[derive(Clone)]
    struct MockImdsState {
        calls: Arc<AtomicUsize>,
        ttl_secs: i64,
    }

    #[tokio::test]
    async fn ecs_ram_role_imds_v2_discovers_role_caches_and_presigns_with_sts() {
        let calls = Arc::new(AtomicUsize::new(0));
        let state = MockImdsState {
            calls: Arc::clone(&calls),
            ttl_secs: 21_600,
        };

        let app = Router::new()
            .route(
                "/latest/api/token",
                put(|headers: AxumHeaderMap| async move {
                    assert_eq!(
                        headers
                            .get("X-aliyun-ecs-metadata-token-ttl-seconds")
                            .and_then(|v| v.to_str().ok()),
                        Some("300")
                    );
                    "imds-v2-token"
                }),
            )
            .route(
                "/latest/meta-data/ram/security-credentials/",
                get(|headers: AxumHeaderMap| async move {
                    assert_eq!(
                        headers
                            .get("X-aliyun-ecs-metadata-token")
                            .and_then(|v| v.to_str().ok()),
                        Some("imds-v2-token")
                    );
                    "example-lfs-role\n"
                }),
            )
            .route(
                "/latest/meta-data/ram/security-credentials/example-lfs-role",
                get(|AxumState(st): AxumState<MockImdsState>, headers: AxumHeaderMap| async move {
                    assert_eq!(
                        headers
                            .get("X-aliyun-ecs-metadata-token")
                            .and_then(|v| v.to_str().ok()),
                        Some("imds-v2-token")
                    );
                    let n = st.calls.fetch_add(1, Ordering::SeqCst) + 1;
                    let exp = (Utc::now() + ChronoDuration::seconds(st.ttl_secs))
                        .format("%Y-%m-%dT%H:%M:%SZ")
                        .to_string();
                    format!(
                        r#"{{"AccessKeyId":"STS.AKID{n}","AccessKeySecret":"STSSEC{n}","SecurityToken":"STSTOK{n}","Expiration":"{exp}","Code":"Success"}}"#
                    )
                }),
            )
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = sample_config();
        cfg.auth = OssAuthSource::EcsRamRole(EcsRamRoleConfig {
            role_name: None,
            metadata_base_url: format!("http://{addr}"),
        });

        let client = OssClient::new(cfg, false).unwrap();
        client.warm_credentials().await.unwrap();
        let dl1 = client
            .presign_download("lfs/org/repo/objects/01/23/0123")
            .await
            .unwrap();
        let up1 = client
            .presign_upload("lfs/org/repo/objects/01/23/0123")
            .await
            .unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(dl1.expires_in, 900);
        assert_eq!(up1.expires_in, 900);
        assert!(dl1.href.contains("x-oss-security-token=STSTOK1"));
        assert!(up1.href.contains("x-oss-security-token=STSTOK1"));
        assert!(dl1.href.contains("x-oss-credential=STS.AKID1%2F"));

        server.abort();
    }

    #[tokio::test]
    async fn ecs_ram_role_refreshes_near_expiry_with_imdsv1_fallback() {
        let calls = Arc::new(AtomicUsize::new(0));
        let state = MockImdsState {
            calls: Arc::clone(&calls),
            ttl_secs: 600,
        };

        let app = Router::new()
            .route(
                "/latest/meta-data/ram/security-credentials/example-lfs-role",
                get(|AxumState(st): AxumState<MockImdsState>| async move {
                    let n = st.calls.fetch_add(1, Ordering::SeqCst) + 1;
                    // First token is inside refresh margin (600s < 1200s); second is long-lived.
                    let ttl = if n == 1 { st.ttl_secs } else { 7200 };
                    let exp = (Utc::now() + ChronoDuration::seconds(ttl))
                        .format("%Y-%m-%dT%H:%M:%SZ")
                        .to_string();
                    format!(
                        r#"{{"AccessKeyId":"STS.AK{n}","AccessKeySecret":"SEC{n}","SecurityToken":"TOK{n}","Expiration":"{exp}","Code":"Success"}}"#
                    )
                }),
            )
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = sample_config();
        cfg.auth = OssAuthSource::EcsRamRole(EcsRamRoleConfig {
            role_name: Some("example-lfs-role".to_string()),
            metadata_base_url: format!("http://{addr}"),
        });

        let client = OssClient::new(cfg, false).unwrap();
        let first = client
            .presign_download("lfs/org/repo/objects/01/23/0123")
            .await
            .unwrap();
        assert!(first.href.contains("x-oss-security-token=TOK1"));
        assert!(first.expires_in <= 600);

        // Within the refresh cooldown window, still-valid credentials are reused without
        // hammering the metadata service on every object in a batch.
        let cached = client
            .presign_download("lfs/org/repo/objects/01/23/0123")
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(cached.href.contains("x-oss-security-token=TOK1"));

        // Once the cooldown elapses, near-expiry credentials proactively refresh.
        {
            let mut guard = client.cred_cache.write().unwrap();
            guard.last_refresh_attempt = None;
        }
        let second = client
            .presign_download("lfs/org/repo/objects/01/23/0123")
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(second.href.contains("x-oss-security-token=TOK2"));
        assert_eq!(second.expires_in, 900);

        server.abort();
    }

    #[tokio::test]
    async fn ecs_ram_role_rediscovers_role_when_cached_role_returns_404() {
        let app = Router::new()
            .route(
                "/latest/meta-data/ram/security-credentials/",
                get(|| async { "new-lfs-role\n" }),
            )
            .route(
                "/latest/meta-data/ram/security-credentials/new-lfs-role",
                get(|| async {
                    let exp = (Utc::now() + ChronoDuration::seconds(7200))
                        .format("%Y-%m-%dT%H:%M:%SZ")
                        .to_string();
                    format!(
                        r#"{{"AccessKeyId":"STS.NEWAK","AccessKeySecret":"NEWSEC","SecurityToken":"NEWTOK","Expiration":"{exp}","Code":"Success"}}"#
                    )
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = sample_config();
        cfg.auth = OssAuthSource::EcsRamRole(EcsRamRoleConfig {
            role_name: None,
            metadata_base_url: format!("http://{addr}"),
        });

        let client = OssClient::new(cfg, false).unwrap();
        {
            let mut guard = client.cred_cache.write().unwrap();
            guard.discovered_role = Some("old-removed-role".to_string());
        }

        let signed = client
            .presign_download("lfs/org/repo/objects/01/23/0123")
            .await
            .unwrap();
        assert!(signed.href.contains("x-oss-security-token=NEWTOK"));
        assert_eq!(
            client.cred_cache.read().unwrap().discovered_role.as_deref(),
            Some("new-lfs-role")
        );

        server.abort();
    }

    #[test]
    fn parse_list_v2_xml_extracts_keys_and_token() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
        <ListBucketResult>
          <Name>example-bucket</Name>
          <Prefix>lfs/org/repo/objects/</Prefix>
          <IsTruncated>true</IsTruncated>
          <NextContinuationToken>tok-123</NextContinuationToken>
          <Contents>
            <Key>lfs/org/repo/objects/ab/cd/abcd</Key>
            <Size>42</Size>
          </Contents>
          <Contents>
            <Key>lfs/org/repo/objects/12/34/1234</Key>
            <Size>1024</Size>
          </Contents>
        </ListBucketResult>"#;

        let page = parse_list_v2_xml(xml).unwrap();
        assert_eq!(page.objects.len(), 2);
        assert_eq!(
            page.objects[0],
            ("lfs/org/repo/objects/ab/cd/abcd".to_string(), 42)
        );
        assert_eq!(
            page.objects[1],
            ("lfs/org/repo/objects/12/34/1234".to_string(), 1024)
        );
        assert_eq!(page.next_continuation_token.as_deref(), Some("tok-123"));
    }

    #[test]
    fn sign_v4_header_raw_formats_authorization_deterministically() {
        let client = OssClient::new(sample_config(), false).unwrap();
        let creds = sample_static_creds(Some("STS.TOK"));
        let fixed_time = Utc.with_ymd_and_hms(2026, 2, 3, 4, 5, 6).unwrap();

        let (iso_date, auth) = client.sign_v4_header_raw(
            &creds,
            "PUT",
            "example-bucket.oss-cn-shanghai.aliyuncs.com",
            "lfs/org/repo/objects/ab/cd/abcd",
            &[(
                "x-oss-copy-source",
                "/example-bucket/lfs/_staging/org/repo/ab/cd/abcd/42",
            )],
            fixed_time,
        );

        assert_eq!(iso_date, "20260203T040506Z");
        assert!(auth.starts_with(
            "OSS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260203/cn-shanghai/oss/aliyun_v4_request,AdditionalHeaders=host,Signature="
        ));
        let sig = auth.rsplit("Signature=").next().unwrap();
        assert_eq!(sig.len(), 64);
        assert!(sig.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn verify_copy_and_delete_round_trip_against_mock_oss() {
        use std::sync::Mutex;

        let store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let payload = b"hello fork staging payload".to_vec();
        let oid = hex::encode(Sha256::digest(&payload));
        let src_key = format!(
            "lfs/_staging/org/repo/{}/{}/{oid}/42",
            &oid[0..2],
            &oid[2..4]
        );
        let dst_key = format!("lfs/org/repo/objects/{}/{}/{oid}", &oid[0..2], &oid[2..4]);
        store
            .lock()
            .unwrap()
            .insert(src_key.clone(), payload.clone());

        let app = Router::new().route(
            "/{*path}",
            get({
                let store = Arc::clone(&store);
                move |axum::extract::Path(path): axum::extract::Path<String>| {
                    let store = Arc::clone(&store);
                    async move {
                        match store.lock().unwrap().get(&path).cloned() {
                            Some(bytes) => (StatusCode::OK, bytes),
                            None => (StatusCode::NOT_FOUND, Vec::new()),
                        }
                    }
                }
            })
            .put({
                let store = Arc::clone(&store);
                move |axum::extract::Path(path): axum::extract::Path<String>,
                      headers: AxumHeaderMap| {
                    let store = Arc::clone(&store);
                    async move {
                        let auth = headers
                            .get(reqwest::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert!(auth.starts_with("OSS4-HMAC-SHA256 Credential="));
                        let copy_src = headers
                            .get("x-oss-copy-source")
                            .and_then(|v| v.to_str().ok())
                            .expect("missing x-oss-copy-source");
                        let src_path = copy_src
                            .strip_prefix("/example-bucket/")
                            .expect("copy source must start with /<bucket>/");
                        let mut map = store.lock().unwrap();
                        let Some(data) = map.get(src_path).cloned() else {
                            return StatusCode::NOT_FOUND;
                        };
                        map.insert(path, data);
                        StatusCode::OK
                    }
                }
            })
            .delete({
                let store = Arc::clone(&store);
                move |axum::extract::Path(path): axum::extract::Path<String>| {
                    let store = Arc::clone(&store);
                    async move {
                        store.lock().unwrap().remove(&path);
                        StatusCode::NO_CONTENT
                    }
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = sample_config();
        cfg.endpoint =
            EndpointSpec::parse(&format!("http://oss-test.local:{}", addr.port())).unwrap();
        let http = Client::builder()
            .resolve("example-bucket.oss-test.local", addr)
            .build()
            .unwrap();
        let client = OssClient::new(cfg, false).unwrap().with_http_client(http);

        // Valid digest
        assert_eq!(
            client
                .verify_object_sha256(&src_key, &oid, payload.len() as u64)
                .await
                .unwrap(),
            VerifyDigestResult::Ok
        );
        // Wrong size
        assert_eq!(
            client
                .verify_object_sha256(&src_key, &oid, (payload.len() + 1) as u64)
                .await
                .unwrap(),
            VerifyDigestResult::SizeMismatch {
                actual: payload.len() as u64
            }
        );
        // Wrong SHA-256
        assert_eq!(
            client
                .verify_object_sha256(&src_key, &"0".repeat(64), payload.len() as u64)
                .await
                .unwrap(),
            VerifyDigestResult::Sha256Mismatch {
                actual_oid: oid.clone()
            }
        );
        // Missing object
        assert_eq!(
            client
                .verify_object_sha256("lfs/_staging/missing", &oid, 1)
                .await
                .unwrap(),
            VerifyDigestResult::NotFound
        );

        // Copy staging -> production and delete staging
        client.copy_object(&src_key, &dst_key).await.unwrap();
        assert_eq!(store.lock().unwrap().get(&dst_key), Some(&payload));
        client.delete_object(&src_key).await.unwrap();
        assert!(!store.lock().unwrap().contains_key(&src_key));
        // Deleting again (404) is idempotent
        client.delete_object(&src_key).await.unwrap();

        server.abort();
    }
}
