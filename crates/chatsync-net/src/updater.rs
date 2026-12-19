use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/philipmoe/threadloom/releases/latest";
pub const EXPECTED_DOWNLOAD_PREFIX: &str =
    "https://github.com/philipmoe/threadloom/releases/download/";
const MAX_INSTALLER_BYTES: usize = 100 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAssetInfo {
    pub name: String,
    pub download_url: String,
    pub size: u64,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub version: String,
    pub tag_name: String,
    pub html_url: String,
    pub notes: String,
    pub installer: ReleaseAssetInfo,
    pub sha256_asset: Option<ReleaseAssetInfo>,
}

#[derive(Debug, Clone)]
pub enum UpdateCheckOutcome {
    NotModified,
    UpToDate { etag: Option<String> },
    Available { release: ReleaseInfo, etag: Option<String> },
}

#[derive(Debug, Deserialize)]
struct RawRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<RawAsset>,
}

#[derive(Debug, Deserialize)]
struct RawAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    digest: Option<String>,
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let s = raw.trim().strip_prefix('v').or_else(|| raw.trim().strip_prefix('V')).unwrap_or(raw.trim());
    // Strip build metadata (+...) if present; reject prerelease tags (-...) on latest release checks.
    let core = s.split('+').next()?.trim();
    if core.contains('-') || core.is_empty() {
        return None;
    }
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_digest_field(digest: Option<&str>) -> Option<String> {
    let raw = digest?.trim();
    let hex = raw
        .strip_prefix("sha256:")
        .or_else(|| raw.strip_prefix("SHA256:"))?;
    let lower = hex.trim().to_ascii_lowercase();
    is_valid_sha256_hex(&lower).then_some(lower)
}

pub fn parse_sha256_file(text: &str, expected_filename: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, |c: char| c.is_ascii_whitespace());
        let first = parts.next()?.trim().to_ascii_lowercase();
        if !is_valid_sha256_hex(&first) {
            continue;
        }
        match parts.next() {
            None => return Some(first),
            Some(rest) => {
                let name = rest.trim().trim_start_matches('*').trim();
                if name.is_empty() || name.eq_ignore_ascii_case(expected_filename) {
                    return Some(first);
                }
            }
        }
    }
    None
}

pub fn verify_sha256_bytes(bytes: &[u8], expected_hex: &str) -> bool {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&expected) {
        return false;
    }
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let actual = hex::encode(hasher.finalize());
    actual == expected
}

fn select_installer_asset(assets: &[RawAsset]) -> Option<(ReleaseAssetInfo, Option<ReleaseAssetInfo>)> {
    let installer_raw = assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        lower.starts_with("threadloom-setup-")
            && lower.ends_with("-x64.exe")
            && a.browser_download_url.starts_with(EXPECTED_DOWNLOAD_PREFIX)
    })?;
    let installer = ReleaseAssetInfo {
        name: installer_raw.name.clone(),
        download_url: installer_raw.browser_download_url.clone(),
        size: installer_raw.size,
        sha256: parse_digest_field(installer_raw.digest.as_deref()),
    };
    let expected_sha_name = format!("{}.sha256", installer_raw.name).to_ascii_lowercase();
    let sha_asset = assets
        .iter()
        .find(|a| {
            a.name.to_ascii_lowercase() == expected_sha_name
                && a.browser_download_url.starts_with(EXPECTED_DOWNLOAD_PREFIX)
        })
        .map(|a| ReleaseAssetInfo {
            name: a.name.clone(),
            download_url: a.browser_download_url.clone(),
            size: a.size,
            sha256: None,
        });
    Some((installer, sha_asset))
}

fn parse_release_payload(raw: RawRelease) -> Option<ReleaseInfo> {
    if raw.draft || raw.prerelease {
        return None;
    }
    let (major, minor, patch) = parse_semver(&raw.tag_name)?;
    let (installer, sha256_asset) = select_installer_asset(&raw.assets)?;
    Some(ReleaseInfo {
        version: format!("{major}.{minor}.{patch}"),
        tag_name: raw.tag_name,
        html_url: raw.html_url,
        notes: raw.body,
        installer,
        sha256_asset,
    })
}

/// Detect whether the current executable lives inside a writable Inno Setup install directory
/// (meaning silent per-user auto-updates can run immediately with zero UAC prompts).
pub fn is_writable_installer_dir(exe_path: &Path) -> bool {
    let Some(dir) = exe_path.parent() else {
        return false;
    };
    if !dir.join("unins000.exe").exists() {
        return false;
    }
    let probe = dir.join(format!(".update-write-probe-{}", uuid::Uuid::new_v4()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

pub struct UpdateClient {
    http: reqwest::Client,
    current_version: String,
    latest_url: String,
}

impl UpdateClient {
    pub fn new(current_version: &str) -> Self {
        let http = reqwest::Client::builder()
            .user_agent(format!("threadloom/{current_version}"))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(90))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            current_version: current_version.to_string(),
            latest_url: GITHUB_LATEST_RELEASE_URL.to_string(),
        }
    }

    pub async fn check_latest(&self, etag: Option<&str>) -> Result<UpdateCheckOutcome, String> {
        let mut req = self
            .http
            .get(&self.latest_url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(tag) = etag {
            if !tag.trim().is_empty() {
                req = req.header("If-None-Match", tag.trim());
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("GitHub update check failed: {e}"))?;

        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(UpdateCheckOutcome::NotModified);
        }
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(UpdateCheckOutcome::UpToDate { etag: None });
        }
        if resp.status() == reqwest::StatusCode::FORBIDDEN
            || resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
        {
            return Err("GitHub API rate limit reached — will retry automatically.".into());
        }
        if !resp.status().is_success() {
            return Err(format!("GitHub update check returned HTTP {}", resp.status()));
        }

        let new_etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        let raw: RawRelease = resp
            .json()
            .await
            .map_err(|e| format!("Invalid GitHub release JSON: {e}"))?;
        let Some(release) = parse_release_payload(raw) else {
            return Ok(UpdateCheckOutcome::UpToDate { etag: new_etag });
        };

        if is_newer_version(&self.current_version, &release.version) {
            Ok(UpdateCheckOutcome::Available {
                release,
                etag: new_etag,
            })
        } else {
            Ok(UpdateCheckOutcome::UpToDate { etag: new_etag })
        }
    }

    pub async fn download_verified_installer(
        &self,
        release: &ReleaseInfo,
        dest_dir: &Path,
    ) -> Result<PathBuf, String> {
        if !release
            .installer
            .download_url
            .starts_with(EXPECTED_DOWNLOAD_PREFIX)
        {
            return Err("Refusing update: unexpected installer download origin.".into());
        }
        let expected_sha = match &release.installer.sha256 {
            Some(s) if is_valid_sha256_hex(s) => s.clone(),
            _ => {
                let sidecar = release.sha256_asset.as_ref().ok_or_else(|| {
                    "Refusing update: release is missing SHA-256 digest verification.".to_string()
                })?;
                if !sidecar.download_url.starts_with(EXPECTED_DOWNLOAD_PREFIX) {
                    return Err("Refusing update: unexpected checksum download origin.".into());
                }
                let text = self
                    .http
                    .get(&sidecar.download_url)
                    .send()
                    .await
                    .map_err(|e| format!("Failed to fetch SHA-256 sidecar: {e}"))?
                    .error_for_status()
                    .map_err(|e| format!("SHA-256 sidecar HTTP error: {e}"))?
                    .text()
                    .await
                    .map_err(|e| format!("Failed to read SHA-256 sidecar: {e}"))?;
                parse_sha256_file(&text, &release.installer.name).ok_or_else(|| {
                    "Refusing update: invalid SHA-256 checksum file format.".to_string()
                })?
            }
        };

        std::fs::create_dir_all(dest_dir)
            .map_err(|e| format!("Cannot create update cache directory: {e}"))?;
        let final_path = dest_dir.join(&release.installer.name);
        let part_path = dest_dir.join(format!("{}.part", release.installer.name));

        let resp = self
            .http
            .get(&release.installer.download_url)
            .send()
            .await
            .map_err(|e| format!("Installer download failed: {e}"))?
            .error_for_status()
            .map_err(|e| format!("Installer download HTTP error: {e}"))?;

        if let Some(cl) = resp.content_length() {
            if cl as usize > MAX_INSTALLER_BYTES {
                return Err("Refusing update: installer exceeds 100 MB safety limit.".into());
            }
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Failed reading installer bytes: {e}"))?;
        if bytes.len() > MAX_INSTALLER_BYTES {
            return Err("Refusing update: installer exceeds 100 MB safety limit.".into());
        }
        if !verify_sha256_bytes(&bytes, &expected_sha) {
            let _ = std::fs::remove_file(&part_path);
            return Err("Refusing update: SHA-256 checksum mismatch!".into());
        }

        std::fs::write(&part_path, &bytes)
            .map_err(|e| format!("Failed to write update installer: {e}"))?;
        if final_path.exists() {
            let _ = std::fs::remove_file(&final_path);
        }
        std::fs::rename(&part_path, &final_path).map_err(|e| {
            let _ = std::fs::remove_file(&part_path);
            format!("Failed to finalize update installer: {e}")
        })?;
        Ok(final_path)
    }
}

/// Spawn the verified Inno Setup installer so it silently replaces binaries and relaunches.
pub fn spawn_installer_update(
    installer_path: &Path,
    install_dir: &Path,
    silent: bool,
    reopen_ui: bool,
    log_path: &Path,
) -> Result<(), String> {
    let mut cmd = std::process::Command::new(installer_path);
    if silent {
        cmd.arg("/VERYSILENT")
            .arg("/SUPPRESSMSGBOXES")
            .arg("/NORESTART")
            .arg("/CLOSEAPPLICATIONS")
            .arg(format!("/LOG={}", log_path.display()))
            .arg(format!("/DIR={}", install_dir.display()))
            .arg("/RELAUNCH=1");
        if reopen_ui {
            cmd.arg("/REOPENUI=1");
        }
    } else {
        cmd.arg(format!("/DIR={}", install_dir.display()))
            .arg("/RELAUNCH=1");
        if reopen_ui {
            cmd.arg("/REOPENUI=1");
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // Separate process group so daemon exit/termination never kills the running installer.
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
    }
    cmd.spawn()
        .map_err(|e| format!("Failed to launch installer {}: {e}", installer_path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_comparison() {
        assert_eq!(parse_semver("v0.2.0"), Some((0, 2, 0)));
        assert_eq!(parse_semver("1.4.12+build.1"), Some((1, 4, 12)));
        assert_eq!(parse_semver("v0.2.0-rc.1"), None);
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(is_newer_version("0.2.0", "0.2.1"));
        assert!(is_newer_version("0.9.9", "1.0.0"));
        assert!(!is_newer_version("0.2.0", "v0.2.0"));
        assert!(!is_newer_version("0.3.0", "v0.2.9"));
        assert!(!is_newer_version("0.2.0", "v0.3.0-beta.1"));
    }

    #[test]
    fn sha256_parsing_and_verification() {
        let data = b"threadloom-update-test";
        let mut hasher = Sha256::new();
        hasher.update(data);
        let hex_hash = hex::encode(hasher.finalize());

        assert!(verify_sha256_bytes(data, &hex_hash));
        assert!(verify_sha256_bytes(data, &hex_hash.to_ascii_uppercase()));
        assert!(!verify_sha256_bytes(b"tampered", &hex_hash));

        let sidecar = format!("{hex_hash}  threadloom-Setup-0.2.1-x64.exe\n");
        assert_eq!(
            parse_sha256_file(&sidecar, "threadloom-Setup-0.2.1-x64.exe"),
            Some(hex_hash.clone())
        );
        assert_eq!(
            parse_sha256_file(&sidecar, "other.exe"),
            None
        );
        assert_eq!(
            parse_digest_field(Some(&format!("sha256:{hex_hash}"))),
            Some(hex_hash)
        );
    }

    #[test]
    fn release_selection_enforces_github_origin() {
        let good = RawRelease {
            tag_name: "v0.2.1".into(),
            html_url: "https://github.com/philipmoe/threadloom/releases/tag/v0.2.1".into(),
            body: "Notes".into(),
            draft: false,
            prerelease: false,
            assets: vec![
                RawAsset {
                    name: "threadloom-Setup-0.2.1-x64.exe".into(),
                    browser_download_url: "https://github.com/philipmoe/threadloom/releases/download/v0.2.1/threadloom-Setup-0.2.1-x64.exe".into(),
                    size: 1234,
                    digest: Some(format!("sha256:{}", "a".repeat(64))),
                },
                RawAsset {
                    name: "threadloom-Setup-0.2.1-x64.exe.sha256".into(),
                    browser_download_url: "https://github.com/philipmoe/threadloom/releases/download/v0.2.1/threadloom-Setup-0.2.1-x64.exe.sha256".into(),
                    size: 98,
                    digest: None,
                },
            ],
        };
        let parsed = parse_release_payload(good).expect("valid release");
        assert_eq!(parsed.version, "0.2.1");
        assert!(parsed.installer.sha256.is_some());
        assert!(parsed.sha256_asset.is_some());

        let evil = RawRelease {
            tag_name: "v0.9.9".into(),
            html_url: "https://evil.example/".into(),
            body: String::new(),
            draft: false,
            prerelease: false,
            assets: vec![RawAsset {
                name: "threadloom-Setup-0.9.9-x64.exe".into(),
                browser_download_url: "https://evil.example/threadloom-Setup-0.9.9-x64.exe".into(),
                size: 1234,
                digest: Some(format!("sha256:{}", "b".repeat(64))),
            }],
        };
        assert!(parse_release_payload(evil).is_none());
    }
}
