//! Real delay test: starts a throwaway xray for one profile and times an HTTP
//! request through it. Unlike a TCP ping, this proves the server actually works.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};
use tokio::time::sleep;
use url::Url;
use rand::{distributions::Alphanumeric, Rng};

use crate::config;
use crate::parser::Profile;
use crate::xray::PortState;

pub struct TestTarget {
    url: Url,
    /// Test the servers the way they would be connected to.
    fragment: bool,
}

impl TestTarget {
    pub fn parse(address: &str, fragment: bool) -> Result<Self, String> {
        let url = Url::parse(address.trim()).map_err(|_| "Invalid test URL.")?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none()
            || !url.username().is_empty() || url.password().is_some() {
            return Err("Use an HTTPS or HTTP test URL without credentials.".into());
        }
        Ok(Self { url, fragment })
    }

    pub fn url(&self) -> &str {
        self.url.as_str()
    }
}

/// Returns the round-trip time in milliseconds, or None if the server doesn't work.
pub async fn test(exe: &Path, asset_dir: &Path, profile: &Profile, target: &TestTarget) -> Option<u32> {
    let url = target.url();
    with_core(exe, asset_dir, profile, target, |proxy| async move { crate::probe::measure(url, &proxy).await }).await
}

/// Runs `work` with a local proxy into a core started just for this profile, and stops the core
/// afterwards, also when the caller gives up in the middle. None if the server or the core
/// doesn't work.
pub async fn with_core<T, F>(
    exe: &Path, asset_dir: &Path, profile: &Profile, target: &TestTarget, work: impl FnOnce(crate::probe::LocalProxy) -> F,
) -> Option<T>
where
    F: std::future::Future<Output = Option<T>>,
{
    let port = std::net::TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok()?.port();
    let credential = || rand::thread_rng().sample_iter(Alphanumeric).take(24).map(char::from).collect::<String>();
    let proxy = crate::probe::LocalProxy { port, user: credential(), pass: credential() };
    let bridge = profile.uses_bridge();
    let cfg = if bridge {
        crate::bridge::config(profile, profile.address.parse().ok()?, &proxy, false).ok()?
    } else {
        let mut cfg = config::build_test(profile, port);
        if target.fragment { config::fragment(&mut cfg["outbounds"][0]); }
        cfg["inbounds"][0]["settings"]["accounts"] = serde_json::json!([{ "user": proxy.user, "pass": proxy.pass }]);
        cfg
    }.to_string();

    // With the helper up, a tunnel or the kill switch may be too, and only the cores' account
    // reaches the server directly.
    #[cfg(not(windows))]
    if crate::helper::running() {
        return with_helper(cfg, proxy, target, bridge, work).await;
    }

    let bridge_exe = asset_dir.join(crate::xray::SING_BOX_EXE);
    let exe = if bridge { bridge_exe.as_path() } else { exe };
    crate::xray::verify(exe).ok()?;
    let mut cmd = Command::new(exe);
    crate::platform::clean_child_environment(cmd.as_std_mut());
    if bridge {
        cmd.args(["run", "-c", "stdin", "--disable-color"]);
    } else {
        cmd.args(["run", "-format", "json", "-c", "stdin:"]).env("XRAY_LOCATION_ASSET", asset_dir);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(crate::xray::CREATE_NO_WINDOW);
    // Tied to this thread, which lives as long as the app's async runtime.
    #[cfg(not(windows))]
    unsafe {
        cmd.pre_exec(crate::platform::die_with_parent);
    }

    let mut child = cmd.spawn().ok()?;
    #[cfg(windows)]
    if child.raw_handle().is_none_or(|handle| crate::platform::bind_to_app(handle).is_err()) {
        let _ = child.kill().await;
        return None;
    }
    let mut stdin = child.stdin.take()?;
    let sent = stdin.write_all(cfg.as_bytes()).await.is_ok();
    drop(stdin);

    let ready = sent && wait_ready(&mut child, port).await && wait_relay(&proxy, target, bridge).await;
    let result = if ready { work(proxy).await } else { None };
    let _ = child.kill().await;
    result
}

#[cfg(not(windows))]
async fn with_helper<T, F>(
    config: String, proxy: crate::probe::LocalProxy, target: &TestTarget, bridge: bool, work: impl FnOnce(crate::probe::LocalProxy) -> F,
) -> Option<T>
where
    F: std::future::Future<Output = Option<T>>,
{
    /// The helper keeps a test core running until told otherwise, so it is told even when the
    /// test is dropped halfway.
    struct Running(u64);
    impl Drop for Running {
        fn drop(&mut self) {
            let test = self.0;
            std::thread::spawn(move || crate::helper::stop_test(test));
        }
    }
    let port = proxy.port;
    let _running = tokio::task::spawn_blocking(move || {
        if bridge { crate::helper::start_bridge_test(config, port) } else { crate::helper::start_test(config, port) }.map(Running)
    }).await.ok()??;
    if wait_relay(&proxy, target, bridge).await { work(proxy).await } else { None }
}

async fn wait_ready(child: &mut Child, port: u16) -> bool {
    let Some(pid) = child.id() else { return false };
    for _ in 0..60 {
        if !matches!(child.try_wait(), Ok(None)) {
            return false; // xray rejected the config
        }
        match crate::xray::port_state(pid, &[port]) {
            PortState::Ready => return true,
            PortState::Taken(_) | PortState::Unverified => return false,
            PortState::Waiting => {}
        }
        sleep(Duration::from_millis(50)).await;
    }
    false
}

/// The bridge's loopback listener can bind before it can relay a request.
async fn wait_relay(proxy: &crate::probe::LocalProxy, target: &TestTarget, bridge: bool) -> bool {
    !bridge || crate::probe::wait_for_server(target.url(), proxy, Duration::from_secs(20)).await.is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_target() {
        assert!(TestTarget::parse("https://example.test/generate_204", false).is_ok());
        assert!(TestTarget::parse("http://example.test:8080/", false).is_ok());
        assert!(TestTarget::parse("http://user:password@example.test/", false).is_err());
        assert!(TestTarget::parse("file:///etc/passwd", false).is_err());
    }
}
