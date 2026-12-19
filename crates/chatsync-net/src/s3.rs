use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chatsync_core::{CloudConfig, VaultKey};
use chrono::Utc;
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, HeaderValue, ETAG, IF_NONE_MATCH};
use reqwest::{Client, Method, StatusCode};
use sha2::{Digest, Sha256};
use std::time::Duration;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum S3Error {
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Missing cloud secret access key in OS Keyring")]
    MissingSecret,
    #[error("Invalid cloud configuration: {0}")]
    Config(String),
    #[error("S3 request rejected ({status}): {body}")]
    Status { status: u16, body: String },
    #[error("Invalid header value")]
    Header,
}

#[derive(Debug, Clone)]
pub enum GetObjectResult {
    NotModified,
    NotFound,
    Found { bytes: Vec<u8>, etag: Option<String> },
}

/// Minimal zero-dependency AWS SigV4 client supporting Cloudflare R2, Backblaze B2, and MinIO.
/// Uses `If-None-Match` ETag checks on single keys so steady-state polling uses 0 Class A ops.
#[derive(Clone)]
pub struct S3MailboxClient {
    http: Client,
    endpoint: String,
    region: String,
    bucket: String,
    access_key_id: String,
    secret_access_key: String,
    prefix: String,
}

impl S3MailboxClient {
    pub fn new(cfg: &CloudConfig, secret_access_key: String) -> Result<Self, S3Error> {
        let endpoint = cfg.endpoint.trim().trim_end_matches('/').to_string();
        if endpoint.is_empty() || cfg.bucket.trim().is_empty() || cfg.access_key_id.trim().is_empty()
        {
            return Err(S3Error::Config(
                "Endpoint, bucket, and access key ID are required.".into(),
            ));
        }
        if secret_access_key.trim().is_empty() {
            return Err(S3Error::MissingSecret);
        }
        let region = if cfg.region.trim().is_empty() {
            "auto".to_string()
        } else {
            cfg.region.trim().to_string()
        };
        let http = Client::builder()
            .timeout(Duration::from_secs(30))
            .pool_idle_timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self {
            http,
            endpoint,
            region,
            bucket: cfg.bucket.trim().to_string(),
            access_key_id: cfg.access_key_id.trim().to_string(),
            secret_access_key,
            prefix: cfg.prefix.trim().trim_matches('/').to_string(),
        })
    }

    fn full_key(&self, key: &str) -> String {
        let clean = key.trim_start_matches('/');
        if self.prefix.is_empty() {
            clean.to_string()
        } else {
            format!("{}/{}", self.prefix, clean)
        }
    }

    fn host_from_endpoint(&self) -> Result<String, S3Error> {
        let parsed = reqwest::Url::parse(&self.endpoint)
            .map_err(|e| S3Error::Config(format!("Bad endpoint URL: {e}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| S3Error::Config("Endpoint missing host".into()))?;
        Ok(match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        })
    }

    fn canonical_uri(&self, key: &str) -> String {
        let fk = self.full_key(key);
        let enc_bucket = pct_encode_segment(&self.bucket);
        let enc_key = fk
            .split('/')
            .map(pct_encode_segment)
            .collect::<Vec<_>>()
            .join("/");
        format!("/{enc_bucket}/{enc_key}")
    }

    fn sign_request(
        &self,
        method: &Method,
        canonical_uri: &str,
        canonical_query: &str,
        payload: &[u8],
        extra_headers: Option<&[(&str, &str)]>,
    ) -> Result<(String, HeaderMap), S3Error> {
        let host = self.host_from_endpoint()?;
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let payload_hash = sha256_hex(payload);

        let mut hdr_pairs: Vec<(String, String)> = vec![
            ("host".into(), host.clone()),
            ("x-amz-content-sha256".into(), payload_hash.clone()),
            ("x-amz-date".into(), amz_date.clone()),
        ];
        if let Some(extras) = extra_headers {
            for (k, v) in extras {
                hdr_pairs.push((k.to_lowercase(), v.trim().to_string()));
            }
        }
        hdr_pairs.sort_by(|a, b| a.0.cmp(&b.0));

        let canonical_headers: String = hdr_pairs
            .iter()
            .map(|(k, v)| format!("{k}:{v}\n"))
            .collect();
        let signed_headers: String = hdr_pairs
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(";");

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method.as_str(),
            canonical_uri,
            canonical_query,
            canonical_headers,
            signed_headers,
            payload_hash
        );
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );

        let k_date = hmac_sha256(
            format!("AWS4{}", self.secret_access_key).as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.access_key_id
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-date",
            HeaderValue::from_str(&amz_date).map_err(|_| S3Error::Header)?,
        );
        headers.insert(
            "x-amz-content-sha256",
            HeaderValue::from_str(&payload_hash).map_err(|_| S3Error::Header)?,
        );
        headers.insert(
            "authorization",
            HeaderValue::from_str(&auth).map_err(|_| S3Error::Header)?,
        );
        if let Some(extras) = extra_headers {
            for (k, v) in extras {
                let name = reqwest::header::HeaderName::from_bytes(k.as_bytes())
                    .map_err(|_| S3Error::Header)?;
                let val = HeaderValue::from_str(v).map_err(|_| S3Error::Header)?;
                headers.insert(name, val);
            }
        }

        let url = if canonical_query.is_empty() {
            format!("{}{}", self.endpoint, canonical_uri)
        } else {
            format!("{}{}?{}", self.endpoint, canonical_uri, canonical_query)
        };
        Ok((url, headers))
    }

    /// Class A operation (1 PUT).
    pub async fn put_object(&self, key: &str, bytes: &[u8]) -> Result<Option<String>, S3Error> {
        let uri = self.canonical_uri(key);
        let (url, headers) = self.sign_request(
            &Method::PUT,
            &uri,
            "",
            bytes,
            Some(&[("content-type", "application/octet-stream")]),
        )?;
        let resp = self
            .http
            .put(url)
            .headers(headers)
            .body(bytes.to_vec())
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(S3Error::Status {
                status: status.as_u16(),
                body,
            });
        }
        let etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        Ok(etag)
    }

    /// Class B operation (1 GET, optionally conditional via `If-None-Match` ETag).
    pub async fn get_object_if_changed(
        &self,
        key: &str,
        known_etag: Option<&str>,
    ) -> Result<GetObjectResult, S3Error> {
        let uri = self.canonical_uri(key);
        let mut extras = Vec::new();
        if let Some(etag) = known_etag {
            extras.push((IF_NONE_MATCH.as_str(), etag));
        }
        let (url, headers) = self.sign_request(
            &Method::GET,
            &uri,
            "",
            &[],
            if extras.is_empty() {
                None
            } else {
                Some(&extras)
            },
        )?;
        let resp = self.http.get(url).headers(headers).send().await?;
        match resp.status() {
            StatusCode::NOT_MODIFIED => Ok(GetObjectResult::NotModified),
            StatusCode::NOT_FOUND => Ok(GetObjectResult::NotFound),
            s if s.is_success() => {
                let etag = resp
                    .headers()
                    .get(ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                let bytes = resp.bytes().await?.to_vec();
                Ok(GetObjectResult::Found { bytes, etag })
            }
            s => {
                let body = resp.text().await.unwrap_or_default();
                Err(S3Error::Status {
                    status: s.as_u16(),
                    body,
                })
            }
        }
    }

    /// Lightweight connectivity check using a single Class B HEAD request (0 Class A ops).
    pub async fn test_connection(&self) -> Result<(), S3Error> {
        let uri = self.canonical_uri("heads/_probe");
        let (url, headers) = self.sign_request(&Method::HEAD, &uri, "", &[], None)?;
        let resp = self.http.head(url).headers(headers).send().await?;
        match resp.status() {
            StatusCode::OK | StatusCode::NOT_FOUND => Ok(()),
            s => {
                let body = resp.text().await.unwrap_or_default();
                Err(S3Error::Status {
                    status: s.as_u16(),
                    body,
                })
            }
        }
    }

    /// One-time bootstrap / discovery helper to find peer `heads/<device_id>.enc` keys.
    /// Called only on startup or manual "Refresh Peers" — NEVER in steady-state polling.
    pub async fn list_head_device_ids(&self) -> Result<Vec<String>, S3Error> {
        let list_prefix = self.full_key("heads/");
        let enc_bucket = pct_encode_segment(&self.bucket);
        let uri = format!("/{enc_bucket}");
        let query = format!("list-type=2&prefix={}", pct_encode_segment(&list_prefix));
        let (url, headers) = self.sign_request(&Method::GET, &uri, &query, &[], None)?;
        let resp = self.http.get(url).headers(headers).send().await?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(S3Error::Status {
                status: status.as_u16(),
                body,
            });
        }
        let mut ids = Vec::new();
        let mut rest = body.as_str();
        while let Some(start) = rest.find("<Key>") {
            let after = &rest[start + 5..];
            if let Some(end) = after.find("</Key>") {
                let key = &after[..end];
                if let Some(file) = key.rsplit('/').next() {
                    if let Some(id) = file.strip_suffix(".enc") {
                        if !id.starts_with('_') {
                            ids.push(id.to_string());
                        }
                    }
                }
                rest = &after[end + 6..];
            } else {
                break;
            }
        }
        Ok(ids)
    }

    /// Suppress unused warning for VaultKey import helper if needed externally.
    pub fn vault_prefix_tag(key: &VaultKey) -> String {
        B64.encode(&key.derive_subkey("chatsync s3 prefix v1")[..8])
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC key valid");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn pct_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
