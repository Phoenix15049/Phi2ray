//! Update check against the project's GitHub releases, and on Windows a verified in-place update
//! of the portable exe.
//!
//! Privacy: while connected, everything goes through Phi2ray's private proxy, so GitHub sees the
//! server's address and never the user's. The one check after Phi2ray opens, and what the user
//! starts by hand, go out directly when nothing is connected; never while traffic is blocked.
//! Nothing about the user is sent: only a generic User-Agent.
//!
//! Integrity of an update (Windows):
//! - only the release's own asset, `Phi2ray-<version>-windows-x64.exe`, from this repository,
//!   over HTTPS to GitHub's hosts only;
//! - its SHA-256 must match the digest GitHub publishes for that asset;
//! - its file metadata must name Phi2ray and the new version;
//! - if the running exe is signed, the new one must be validly signed by the same publisher;
//! - it is written to the administrators-only `Program Files\Phi2ray\updates` folder, copied over
//!   the running exe only after all checks, and started only after the copy re-verifies through a
//!   handle that keeps it from changing.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::probe::LocalProxy;

pub const RELEASES_PAGE: &str = "https://github.com/Phoenix15049/Phi2ray/releases/latest";
const API: &str = "https://api.github.com/repos/Phoenix15049/Phi2ray/releases/latest";
const RELEASE_PREFIX: &str = "https://github.com/Phoenix15049/Phi2ray/releases/tag/";
#[cfg_attr(not(all(windows, feature = "embed-cores")), allow(dead_code))]
const DOWNLOAD_PREFIX: &str = "https://github.com/Phoenix15049/Phi2ray/releases/download/";
/// GitHub serves release downloads from these hosts (after a redirect from github.com).
const HOSTS: [&str; 4] = ["github.com", "api.github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"];
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_API_BODY: usize = 512 * 1024;
const MAX_NOTES: usize = 4000;
#[cfg_attr(not(all(windows, feature = "embed-cores")), allow(dead_code))]
const MAX_EXE: u64 = 400 * 1024 * 1024;

/// What the window shows about the newest release.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub current: String,
    pub latest: String,
    pub newer: bool,
    /// The release page, always on github.com/Phoenix15049/Phi2ray.
    pub page: String,
    pub notes: String,
    pub published_at: Option<String>,
    /// This build can download and install it itself (the portable Windows exe).
    pub installable: bool,
    /// Unix ms.
    pub checked_at: u64,
}

/// The Windows asset of a newer release, with GitHub's digest for it.
#[derive(Clone, Debug)]
#[cfg_attr(not(all(windows, feature = "embed-cores")), allow(dead_code))]
pub struct Asset {
    pub url: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug)]
#[cfg_attr(not(all(windows, feature = "embed-cores")), allow(dead_code))]
pub struct Found {
    pub info: UpdateInfo,
    pub asset: Option<Asset>,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<ReleaseAsset>,
}

#[derive(Deserialize)]
struct ReleaseAsset {
    name: String,
    browser_download_url: String,
    size: u64,
    #[serde(default)]
    digest: Option<String>,
}

/// `1.2.3` or `v1.2.3`, nothing else.
pub fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let mut parts = text.trim().strip_prefix('v').unwrap_or(text.trim()).split('.');
    let mut next = || parts.next().filter(|p| !p.is_empty() && p.len() <= 6 && p.bytes().all(|b| b.is_ascii_digit()))?.parse().ok();
    let version = (next()?, next()?, next()?);
    parts.next().is_none().then_some(version)
}

fn client(proxy: Option<&LocalProxy>, timeout: Option<Duration>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        // Generic on purpose: nothing that tells this user apart.
        .user_agent("Phi2ray-update-check")
        .https_only(true)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let allowed = attempt.url().scheme() == "https"
                && attempt.url().host_str().is_some_and(|host| HOSTS.contains(&host));
            if !allowed {
                attempt.error("the download left GitHub")
            } else if attempt.previous().len() >= 5 {
                attempt.error("too many redirects")
            } else {
                attempt.follow()
            }
        }));
    if let Some(timeout) = timeout {
        builder = builder.timeout(timeout);
    } else {
        builder = builder.connect_timeout(CHECK_TIMEOUT).read_timeout(Duration::from_secs(60));
    }
    builder = match proxy {
        Some(proxy) => builder.proxy(proxy.for_reqwest()?),
        None => builder.no_proxy(),
    };
    builder.build().map_err(|_| "Could not prepare the update check.".into())
}

/// Asks GitHub for the newest release.
pub async fn check(proxy: Option<&LocalProxy>, current: &str) -> Result<Found, String> {
    let client = client(proxy, Some(CHECK_TIMEOUT))?;
    let response = client
        .get(API)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|e| if e.is_timeout() { "GitHub didn't answer in time.".to_string() } else { "Could not reach GitHub.".to_string() })?;
    if response.status() == reqwest::StatusCode::FORBIDDEN || response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Err("GitHub is limiting requests right now. Try again later.".into());
    }
    if !response.status().is_success() {
        return Err(format!("GitHub answered {}.", response.status().as_u16()));
    }
    let body = crate::probe::bounded_body(response, MAX_API_BODY).await.ok_or("GitHub's answer was too large or incomplete.")?;
    let release: Release = serde_json::from_slice(&body).map_err(|_| "GitHub's answer could not be read.")?;
    evaluate(release, current, crate::connection::now_ms())
}

fn evaluate(release: Release, current: &str, now: u64) -> Result<Found, String> {
    if release.draft || release.prerelease {
        return Err("The newest release isn't final yet.".into());
    }
    let latest = parse_version(&release.tag_name).ok_or("The newest release has an unexpected version.")?;
    let mine = parse_version(current).ok_or("This build has an unexpected version.")?;
    let latest_text = format!("{}.{}.{}", latest.0, latest.1, latest.2);
    let page = format!("{RELEASE_PREFIX}v{latest_text}");
    if release.html_url != page {
        return Err("The release page isn't where it should be.".into());
    }
    let newer = latest > mine;
    let asset_name = format!("Phi2ray-{latest_text}-windows-x64.exe");
    let asset = release.assets.iter().find(|a| a.name == asset_name).and_then(|a| {
        let url = format!("{DOWNLOAD_PREFIX}v{latest_text}/{asset_name}");
        let sha256 = a.digest.as_deref()?.strip_prefix("sha256:")?.to_ascii_lowercase();
        (a.browser_download_url == url && sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit()) && a.size > 0)
            .then(|| Asset { url, size: a.size, sha256 })
    });
    let notes: String = release.body.unwrap_or_default().chars().filter(|c| !c.is_control() || *c == '\n').take(MAX_NOTES).collect();
    let installable = newer && asset.is_some() && cfg!(all(windows, feature = "embed-cores"));
    Ok(Found {
        info: UpdateInfo {
            current: current.to_string(),
            latest: latest_text,
            newer,
            page,
            notes,
            published_at: release.published_at,
            installable,
            checked_at: now,
        },
        asset: if newer { asset } else { None },
    })
}

/// Downloads, verifies and starts the new exe (see the module comment), then the caller exits.
#[cfg(all(windows, feature = "embed-cores"))]
pub mod install {
    use std::fs::{self, File, OpenOptions};
    use std::io::{Read, Seek, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};

    use sha2::{Digest, Sha256};

    use super::{client, Asset, MAX_EXE};
    use crate::probe::LocalProxy;

    const FILE_SHARE_READ: u32 = 0x1;

    /// Administrators-only folder next to the unpacked cores.
    pub fn folder() -> Result<PathBuf, String> {
        let base = crate::cores::target_dir().ok_or("Updates need the single-file build.")??;
        let dir = base.parent().ok_or("Cannot find Phi2ray's protected folder.")?.join("updates");
        crate::platform::create_admin_directory(&dir)?;
        Ok(dir)
    }

    /// Removes downloads left from earlier updates (best effort).
    pub fn clean() {
        let Ok(dir) = folder() else { return };
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|t| t.is_file()) && crate::platform::check_admin_entry(&entry.path()).is_ok() {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// Downloads the asset into the protected folder and checks size and digest while writing.
    /// `progress` gets the percentage so far.
    pub async fn download(asset: &Asset, version: &str, proxy: Option<&LocalProxy>, progress: impl Fn(u64)) -> Result<PathBuf, String> {
        if asset.size > MAX_EXE {
            return Err("The update is unexpectedly large.".into());
        }
        let dir = folder()?;
        let target = dir.join(format!("Phi2ray-{version}-windows-x64.exe"));
        let partial = dir.join(format!("Phi2ray-{version}-windows-x64.exe.partial"));
        for path in [&target, &partial] {
            match fs::symlink_metadata(path) {
                Ok(_) => {
                    crate::platform::check_admin_entry(path)?;
                    fs::remove_file(path).map_err(|e| format!("Cannot replace an earlier download: {e}"))?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Cannot inspect the update folder: {e}")),
            }
        }
        let client = client(proxy, None)?;
        let mut response = client.get(&asset.url).send().await.map_err(|_| "Could not download the update.")?;
        if !response.status().is_success() {
            return Err(format!("The download failed ({}).", response.status().as_u16()));
        }
        let mut file = OpenOptions::new().write(true).create_new(true).share_mode(0).open(&partial)
            .map_err(|e| format!("Cannot save the update: {e}"))?;
        let mut hasher = Sha256::new();
        let mut written = 0u64;
        let result = async {
            while let Some(chunk) = response.chunk().await.map_err(|_| "The download was interrupted.")? {
                written += chunk.len() as u64;
                if written > asset.size {
                    return Err("The download is larger than GitHub announced.".to_string());
                }
                hasher.update(&chunk);
                file.write_all(&chunk).map_err(|e| format!("Cannot save the update: {e}"))?;
                progress(written * 100 / asset.size);
            }
            Ok(())
        }.await;
        drop(file);
        let verified = result.and_then(|()| {
            if written != asset.size {
                return Err("The download is incomplete.".into());
            }
            if hex::encode(hasher.finalize()) != asset.sha256 {
                return Err("The download doesn't match GitHub's checksum. Nothing was changed.".into());
            }
            Ok(())
        });
        if let Err(error) = verified {
            let _ = fs::remove_file(&partial);
            return Err(error);
        }
        fs::rename(&partial, &target).map_err(|e| format!("Cannot keep the update: {e}"))?;
        Ok(target)
    }

    fn lock(path: &Path) -> Result<File, String> {
        OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(path)
            .map_err(|e| format!("Cannot open {}: {e}", path.display()))
    }

    fn sha256(file: &mut File) -> Result<String, String> {
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 1 << 16];
        loop {
            match file.read(&mut buffer).map_err(|e| e.to_string())? {
                0 => break,
                n => hasher.update(&buffer[..n]),
            }
        }
        Ok(hex::encode(hasher.finalize()))
    }

    #[derive(serde::Deserialize)]
    struct Signature {
        status: String,
        subject: String,
        product: String,
        version: String,
    }

    /// Windows' own reading of a file's signature and version resource.
    fn signature(path: &Path) -> Result<Signature, String> {
        const SCRIPT: &str = r#"
$p=([Console]::In.ReadToEnd()|ConvertFrom-Json).path
$s=Get-AuthenticodeSignature -LiteralPath $p
$v=(Get-Item -LiteralPath $p).VersionInfo
[pscustomobject]@{status=[string]$s.Status;subject=[string]$s.SignerCertificate.Subject;product=[string]$v.ProductName;version=[string]$v.ProductVersion}|ConvertTo-Json -Compress
"#;
        let out = crate::absolute::powershell(SCRIPT, &serde_json::json!({ "path": path }).to_string())?;
        serde_json::from_str(&out).map_err(|_| "Could not read the update's signature.".into())
    }

    /// Checks the downloaded file against the running one; see the module comment.
    pub fn verify(download: &Path, version: &str) -> Result<(), String> {
        let new = signature(download)?;
        if new.product != "Phi2ray" || new.version != version {
            return Err("The update's file details don't match the release.".into());
        }
        let current = signature(&crate::platform::own_exe()?)?;
        match (current.status.as_str(), new.status.as_str()) {
            ("Valid", "Valid") if new.subject == current.subject => Ok(()),
            ("Valid", _) => Err("The update isn't signed by the same publisher. Nothing was changed.".into()),
            (_, "Valid" | "NotSigned") => Ok(()),
            _ => Err("The update's signature isn't valid. Nothing was changed.".into()),
        }
    }

    /// Puts the verified file in place of the running exe and starts it; the caller has stopped
    /// the connection already and exits right after. The exe keeps its path and name, so
    /// shortcuts and taskbar pins keep working. On a failure everything is put back as it was.
    pub fn replace_and_start(download: &Path, expected_sha256: &str) -> Result<(), String> {
        let exe = crate::platform::own_exe()?;
        crate::platform::check_write_target(&exe)?;
        let mut source = lock(download)?;
        if sha256(&mut source)? != expected_sha256 {
            return Err("The update changed after it was checked. Nothing was changed.".into());
        }
        // The running exe can't be overwritten, only renamed, so it moves aside first.
        let aside = exe.with_extension("exe.old");
        match fs::symlink_metadata(&aside) {
            Ok(meta) if meta.is_file() => fs::remove_file(&aside).map_err(|e| format!("Cannot remove {}: {e}", aside.display()))?,
            Ok(_) => return Err(format!("{} is in the way.", aside.display())),
            Err(_) => {}
        }
        crate::platform::unlock_own_exe();
        if let Err(e) = fs::rename(&exe, &aside) {
            let _ = crate::platform::lock_own_exe();
            return Err(format!("Cannot move the running Phi2ray aside: {e}"));
        }
        let restore = |message: String| {
            let _ = fs::remove_file(&exe);
            let _ = fs::rename(&aside, &exe);
            let _ = crate::platform::lock_own_exe();
            message
        };
        let copied = (|| {
            let mut file = OpenOptions::new().write(true).create_new(true).share_mode(0).open(&exe)?;
            // From the handle that was just verified, so the copied bytes are the checked ones.
            source.rewind()?;
            std::io::copy(&mut source, &mut file)?;
            file.sync_all()
        })();
        if let Err(e) = copied {
            return Err(restore(format!("Cannot write the update: {e}")));
        }
        // From here until the new process runs, the file can't change, and it is checked once
        // more through the same handle that keeps it so.
        let mut placed = match lock(&exe) {
            Ok(file) => file,
            Err(e) => return Err(restore(e)),
        };
        match sha256(&mut placed) {
            Ok(hash) if hash == expected_sha256 => {}
            _ => return Err(restore("The copied update didn't verify. Nothing was changed.".into())),
        }
        let mut command = std::process::Command::new(&exe);
        crate::platform::clean_child_environment(&mut command);
        command
            .arg("--after-update")
            .arg(std::process::id().to_string())
            .arg(&aside)
            .creation_flags(crate::xray::CREATE_NO_WINDOW);
        let started = command.spawn();
        drop(placed);
        match started {
            Ok(_) => Ok(()),
            Err(e) => Err(restore(format!("Cannot start the update: {e}"))),
        }
    }
}

/// Run by a freshly updated exe before anything else: waits for the old one to exit (it holds
/// the single-instance lock and the tunnel), then removes the copy it left.
#[cfg(windows)]
pub fn after_update() {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
    let args: Vec<String> = std::env::args().collect();
    let Some(at) = args.iter().position(|a| a == "--after-update") else { return };
    if let Some(pid) = args.get(at + 1).and_then(|p| p.parse::<u32>().ok()) {
        let process = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if !process.is_null() {
            unsafe {
                WaitForSingleObject(process, 30_000);
                CloseHandle(process);
            }
        }
    }
    // Only the old copy next to this exe, by the name the update gave it.
    if let (Some(old), Ok(exe)) = (args.get(at + 2).map(std::path::PathBuf::from), std::env::current_exe()) {
        if old == exe.with_extension("exe.old") && std::fs::symlink_metadata(&old).is_ok_and(|m| m.is_file()) {
            for _ in 0..10 {
                if std::fs::remove_file(&old).is_ok() { break; }
                std::thread::sleep(Duration::from_millis(300));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str, digest: Option<&str>) -> Release {
        let version = tag.trim_start_matches('v');
        Release {
            tag_name: tag.into(),
            html_url: format!("{RELEASE_PREFIX}{tag}"),
            body: Some("Notes\u{1b}[31m".into()),
            published_at: Some("2026-12-01T00:00:00Z".into()),
            draft: false,
            prerelease: false,
            assets: vec![ReleaseAsset {
                name: format!("Phi2ray-{version}-windows-x64.exe"),
                browser_download_url: format!("{DOWNLOAD_PREFIX}{tag}/Phi2ray-{version}-windows-x64.exe"),
                size: 10,
                digest: digest.map(String::from),
            }],
        }
    }

    const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn versions_compare_by_number() {
        assert_eq!(parse_version("v0.2.10"), Some((0, 2, 10)));
        assert!(parse_version("0.2.10") > parse_version("0.2.9"));
        for bad in ["", "v1.2", "1.2.3.4", "1.2.x", "1.2.3-beta", " v", "v+1.2.3"] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_newer_release_is_found_with_its_digest() {
        let found = evaluate(release("v0.3.0", Some(DIGEST)), "0.2.4", 5).unwrap();
        assert!(found.info.newer);
        assert_eq!(found.info.latest, "0.3.0");
        assert_eq!(found.info.page, "https://github.com/Phoenix15049/Phi2ray/releases/tag/v0.3.0");
        assert_eq!(found.info.notes, "Notes[31m", "control characters are dropped");
        assert_eq!(found.asset.unwrap().sha256, DIGEST.trim_start_matches("sha256:"));
    }

    #[test]
    fn the_same_or_older_release_is_not_an_update() {
        for tag in ["v0.2.4", "v0.2.3"] {
            let found = evaluate(release(tag, Some(DIGEST)), "0.2.4", 5).unwrap();
            assert!(!found.info.newer && !found.info.installable && found.asset.is_none());
        }
    }

    #[test]
    fn untrusted_release_data_is_refused() {
        // No digest: still reported, but never installable.
        let found = evaluate(release("v0.3.0", None), "0.2.4", 5).unwrap();
        assert!(found.info.newer && found.asset.is_none() && !found.info.installable);
        // An asset hosted anywhere else is ignored.
        let mut moved = release("v0.3.0", Some(DIGEST));
        moved.assets[0].browser_download_url = "https://example.com/Phi2ray-0.3.0-windows-x64.exe".into();
        assert!(evaluate(moved, "0.2.4", 5).unwrap().asset.is_none());
        // A release page outside the repository is refused outright.
        let mut page = release("v0.3.0", Some(DIGEST));
        page.html_url = "https://github.com/someone/else/releases/tag/v0.3.0".into();
        assert!(evaluate(page, "0.2.4", 5).is_err());
        let mut draft = release("v0.3.0", Some(DIGEST));
        draft.prerelease = true;
        assert!(evaluate(draft, "0.2.4", 5).is_err());
        assert!(evaluate(release("latest", Some(DIGEST)), "0.2.4", 5).is_err());
    }
}
