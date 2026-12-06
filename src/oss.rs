use crate::config::{EndpointSpec, OssConfig};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use quick_xml::events::Event;
use quick_xml::Reader;
use reqwest::{Body, Client, Method, StatusCode};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::Duration;
use tokio::fs::File;
use tokio_util::io::ReaderStream;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct OssClient {
    config: OssConfig,
    http: Client,
    use_internal_for_ops: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub size: u64,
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
        Ok(Self {
            config,
            http,
            use_internal_for_ops,
        })
    }

    pub fn config(&self) -> &OssConfig {
        &self.config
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

    /// Generate an Alibaba Cloud OSS V4 (`OSS4-HMAC-SHA256`) presigned GET URL
    /// for Git LFS clients to download directly from OSS (or a custom CNAME/CDN domain).
    pub fn presign_download(&self, object_key: &str) -> String {
        let now = Utc::now();
        if let Some(custom) = &self.config.download_base_url {
            let clean_key = object_key.trim_start_matches('/');
            let full_path = if custom.base_path.is_empty() {
                clean_key.to_string()
            } else {
                format!("{}/{clean_key}", custom.base_path)
            };
            self.presign_v4_raw(
                "GET",
                &custom.scheme,
                &custom.host,
                clean_key,
                &full_path,
                &[],
                None,
                self.config.presign_expires_secs,
                now,
            )
        } else {
            let ep = &self.config.endpoint;
            let host = ep.virtual_host(&self.config.bucket);
            self.presign_v4_raw(
                "GET",
                &ep.scheme,
                &host,
                object_key,
                object_key,
                &[],
                None,
                self.config.presign_expires_secs,
                now,
            )
        }
    }

    /// Generate an Alibaba Cloud OSS V4 presigned PUT URL for direct client uploads.
    /// Alibaba Cloud OSS V4 automatically includes `content-type` in CanonicalHeaders
    /// whenever the client sends a `Content-Type` header, so we sign with
    /// `application/octet-stream` and instruct Git LFS clients via `actions.upload.header`.
    pub fn presign_upload(&self, object_key: &str) -> String {
        let now = Utc::now();
        let ep = &self.config.endpoint;
        let host = ep.virtual_host(&self.config.bucket);
        self.presign_v4_raw(
            "PUT",
            &ep.scheme,
            &host,
            object_key,
            object_key,
            &[],
            Some("application/octet-stream"),
            self.config.presign_expires_secs,
            now,
        )
    }

    /// Presign an operation against the server-side ops endpoint (internal when enabled).
    pub fn presign_ops(
        &self,
        method: &str,
        object_key: &str,
        extra_query: &[(&str, &str)],
        content_type: Option<&str>,
        expires_secs: u64,
    ) -> String {
        let now = Utc::now();
        let ep = self.ops_endpoint();
        let host = ep.virtual_host(&self.config.bucket);
        self.presign_v4_raw(
            method,
            &ep.scheme,
            &host,
            object_key,
            object_key,
            extra_query,
            content_type,
            expires_secs,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn presign_v4_raw(
        &self,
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
        let credential = format!("{}/{scope}", self.config.access_key_id);
        let expires_str = expires_secs.to_string();
        let host_lower = host.to_ascii_lowercase();

        let clean_canonical_key = canonical_key.trim_start_matches('/');
        let encoded_canonical_key = uri_encode_path(clean_canonical_key);
        let canonical_uri = if encoded_canonical_key.is_empty() {
            format!("/{}/", self.config.bucket)
        } else {
            format!("/{}/{encoded_canonical_key}", self.config.bucket)
        };

        let mut query_pairs: Vec<(String, String)> = Vec::with_capacity(extra_query.len() + 5);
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

        let signing_key = derive_v4_signing_key(
            &self.config.access_key_secret,
            &date_stamp,
            &self.config.region,
        );
        let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

        let clean_req_path = request_path.trim_start_matches('/');
        let encoded_req_path = uri_encode_path(clean_req_path);
        format!(
            "{scheme}://{host}/{encoded_req_path}?{canonical_query}&x-oss-signature={signature}"
        )
    }

    /// Check whether an object exists in OSS and return its size (`Content-Length`).
    pub async fn head_object(&self, object_key: &str) -> Result<Option<ObjectMeta>> {
        let url = self.presign_ops("HEAD", object_key, &[], None, 300);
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
        let url = self.presign_ops(
            "PUT",
            object_key,
            &[],
            Some("application/octet-stream"),
            900,
        );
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

        let url = self.presign_ops(
            "PUT",
            object_key,
            &[],
            Some("application/octet-stream"),
            3600,
        );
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
        let url = self.presign_ops("GET", object_key, &[], None, 300);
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

        let url = self.presign_ops("GET", "", &query, None, 300);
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
    use crate::config::EndpointSpec;
    use chrono::TimeZone;

    fn sample_config() -> OssConfig {
        OssConfig {
            bucket: "example-bucket".to_string(),
            region: "cn-shanghai".to_string(),
            endpoint: EndpointSpec::parse("https://oss-cn-shanghai.aliyuncs.com").unwrap(),
            internal_endpoint: None,
            download_base_url: None,
            key_prefix: "lfs".to_string(),
            access_key_id: "AKIDEXAMPLE".to_string(),
            access_key_secret: "SECRETKEYEXAMPLE".to_string(),
            presign_expires_secs: 900,
        }
    }

    #[test]
    fn presign_v4_url_is_deterministic_and_well_formed() {
        let client = OssClient::new(sample_config(), false).unwrap();
        let fixed_time = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        let url = client.presign_v4_raw(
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
        assert!(url.contains("x-oss-signature-version=OSS4-HMAC-SHA256"));
        assert!(url.contains("&x-oss-signature="));
        let sig = url.rsplit("x-oss-signature=").next().unwrap();
        assert_eq!(sig.len(), 64);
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
}
