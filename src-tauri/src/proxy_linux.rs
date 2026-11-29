//! The system proxy on Linux. There is no single setting: GNOME and the desktops built on it keep
//! theirs in GSettings, and KDE in `kioslaverc`. Browsers read the one that matches the desktop,
//! so both are set where they exist. The app runs as the user, as these settings expect.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Stdio;

use serde::{Deserialize, Serialize};

use crate::platform::host_command;

const GNOME: &str = "org.gnome.system.proxy";
/// Keys saved and restored, as (schema, key). Values are kept in GSettings' own text form.
const GNOME_KEYS: [(&str, &str); 8] = [
    (GNOME, "mode"),
    (GNOME, "ignore-hosts"),
    ("org.gnome.system.proxy.http", "host"),
    ("org.gnome.system.proxy.http", "port"),
    ("org.gnome.system.proxy.https", "host"),
    ("org.gnome.system.proxy.https", "port"),
    ("org.gnome.system.proxy.socks", "host"),
    ("org.gnome.system.proxy.socks", "port"),
];
/// Only this computer skips the proxy, as on Windows.
const IGNORE_HOSTS: &str = "['localhost', '127.0.0.0/8', '::1']";

const KDE_GROUP: &str = "Proxy Settings";
const KDE_KEYS: [&str; 5] = ["ProxyType", "httpProxy", "httpsProxy", "socksProxy", "NoProxyFor"];

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    /// Values of `GNOME_KEYS`, in order. Empty when this desktop doesn't have them.
    gnome: Vec<String>,
    /// Values of `KDE_KEYS`, in order.
    kde: Vec<String>,
    /// The proxy port Phi2ray set, to tell whether the settings are still ours.
    ours: u16,
}

fn gsettings(args: &[&str]) -> Option<String> {
    let out = host_command("gsettings").args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn has_gnome() -> bool {
    gsettings(&["writable", GNOME, "mode"]).as_deref() == Some("true")
}

/// `kwriteconfig6` on Plasma 6, `kwriteconfig5` before it.
fn kde_tool(kind: &str) -> Option<String> {
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    if !desktop.to_ascii_uppercase().contains("KDE") {
        return None;
    }
    ["6", "5"].into_iter().map(|v| format!("k{kind}config{v}")).find(|tool| {
        host_command(tool).arg("--help").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
    })
}

fn kde_read(tool: &str, key: &str) -> String {
    host_command(tool)
        .args(["--file", "kioslaverc", "--group", KDE_GROUP, "--key", key])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .unwrap_or_default()
}

fn kde_write(tool: &str, key: &str, value: &str) -> Result<(), String> {
    let status = host_command(tool)
        .args(["--file", "kioslaverc", "--group", KDE_GROUP, "--key", key, value])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{tool} failed ({status})"))
    }
}

/// Tells running KDE programs to read the settings again.
fn kde_notify() {
    let _ = host_command("dbus-send")
        .args(["--type=signal", "/KIO/Scheduler", "org.kde.KIO.Scheduler.reparseSlaveConfiguration", "string:"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn read_marker(marker: &Path) -> Result<Option<Saved>, String> {
    super::read_marker(marker, |saved: &Saved| {
        saved.ours != 0
            && (saved.gnome.is_empty() || saved.gnome.len() == GNOME_KEYS.len())
            && (saved.kde.is_empty() || saved.kde.len() == KDE_KEYS.len())
            && !(saved.gnome.is_empty() && saved.kde.is_empty())
    })
}

fn write_marker(marker: &Path, saved: &Saved) -> Result<(), String> {
    crate::platform::check_write_target(marker)?;
    let bytes = serde_json::to_vec(saved).map_err(|e| e.to_string())?;
    // Set permissions at creation and replace atomically so partial backups are never used.
    let tmp = marker.with_extension(format!("{:016x}.tmp", rand::random::<u64>()));
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
        .open(&tmp).map_err(|e| e.to_string())?;
    let result = file.write_all(&bytes);
    drop(file);
    let result = result.and_then(|()| fs::rename(&tmp, marker));
    if result.is_err() { let _ = fs::remove_file(tmp); }
    result.map_err(|e| e.to_string())
}

pub fn enable(port: u16, marker: &Path) -> Result<(), String> {
    let saved = read_marker(marker)?;
    let gnome = has_gnome();
    let kde = kde_tool("read").zip(kde_tool("write"));
    if !gnome && kde.is_none() {
        return Err("This desktop has no system proxy setting Phi2ray can change. Use VPN or Proxy only mode.".into());
    }
    // A backup left by a crash still holds the user's own settings: keep it.
    let mut saved = saved.unwrap_or_else(|| Saved {
        gnome: if gnome {
            GNOME_KEYS.iter().map(|(schema, key)| gsettings(&["get", schema, key]).unwrap_or_default()).collect()
        } else {
            Vec::new()
        },
        kde: kde.as_ref().map_or_else(Vec::new, |(read, _)| KDE_KEYS.iter().map(|key| kde_read(read, key)).collect()),
        ours: 0,
    });
    saved.ours = port;
    write_marker(marker, &saved)?;

    if gnome {
        let port = port.to_string();
        // Manual: automatic detection and setup scripts are off, since a fake one on the network
        // could send traffic around the proxy. There is no password on the HTTP port, and SOCKS
        // needs one these settings can't hold, so only HTTP is set.
        for (schema, key, value) in [
            ("org.gnome.system.proxy.http", "host", "127.0.0.1"),
            ("org.gnome.system.proxy.http", "port", port.as_str()),
            ("org.gnome.system.proxy.https", "host", "127.0.0.1"),
            ("org.gnome.system.proxy.https", "port", port.as_str()),
            ("org.gnome.system.proxy.socks", "host", ""),
            (GNOME, "ignore-hosts", IGNORE_HOSTS),
            (GNOME, "mode", "manual"),
        ] {
            gsettings(&["set", schema, key, value]).ok_or("cannot set the system proxy")?;
        }
    }
    if let Some((_, write)) = &kde {
        let address = format!("http://127.0.0.1:{port}");
        for (key, value) in [
            ("httpProxy", address.as_str()),
            ("httpsProxy", address.as_str()),
            ("socksProxy", ""),
            ("NoProxyFor", "localhost,127.0.0.0/8,::1"),
            ("ProxyType", "1"),
        ] {
            kde_write(write, key, value).map_err(|e| format!("cannot set the system proxy: {e}"))?;
        }
        kde_notify();
    }
    Ok(())
}

/// Returns false when another program owns the proxy now. The caller keeps the backup on error.
fn restore_gnome(saved: &Saved, mut setting: impl FnMut(&[&str]) -> Option<String>) -> Result<bool, String> {
    let current = setting(&["get", GNOME_KEYS[3].0, GNOME_KEYS[3].1]).ok_or("cannot read the system proxy")?;
    if current != saved.ours.to_string() {
        // A previous attempt may have restored the port and then failed to restore the mode.
        for ((schema, key), value) in GNOME_KEYS.iter().zip(&saved.gnome).skip(1) {
            if setting(&["get", schema, key]).ok_or("cannot read the system proxy")? != *value {
                return Ok(false);
            }
        }
    }
    // Keep our port until the other values are restored; the mode always comes last.
    for index in [1, 2, 4, 5, 6, 7, 3, 0] {
        let (schema, key) = GNOME_KEYS[index];
        setting(&["set", schema, key, &saved.gnome[index]]).ok_or("cannot restore the system proxy")?;
    }
    Ok(true)
}

pub fn restore(marker: &Path) -> Result<(), String> {
    let Some(saved) = read_marker(marker)? else { return Ok(()) };

    let mut changed = false;
    if saved.gnome.len() == GNOME_KEYS.len() {
        changed = !restore_gnome(&saved, gsettings)?;
    }
    if saved.kde.len() == KDE_KEYS.len() {
        if let Some((read, write)) = kde_tool("read").zip(kde_tool("write")) {
            if kde_read(&read, "httpProxy") == format!("http://127.0.0.1:{}", saved.ours) {
                for (key, value) in KDE_KEYS.iter().zip(&saved.kde).rev() {
                    kde_write(&write, key, value).map_err(|e| format!("cannot restore the system proxy: {e}"))?;
                }
                kde_notify();
            } else {
                changed = true;
            }
        }
    }
    fs::remove_file(marker).map_err(|e| e.to_string())?;
    if changed {
        // Someone set another proxy since Phi2ray set its own: their choice stays.
        return Err("The proxy settings were changed by another program, so they were left as they are.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Gnome {
        values: Vec<String>,
        fail: Option<usize>,
        writes: Vec<usize>,
    }

    impl Gnome {
        fn call(&mut self, args: &[&str]) -> Option<String> {
            let index = GNOME_KEYS.iter().position(|&(schema, key)| args[1] == schema && args[2] == key).unwrap();
            if args[0] == "get" {
                return Some(self.values[index].clone());
            }
            self.writes.push(index);
            if self.fail == Some(index) {
                self.fail = None;
                return None;
            }
            self.values[index] = args[3].to_string();
            Some(String::new())
        }
    }

    fn sample() -> (Saved, Gnome) {
        let saved = Saved { gnome: (0..8).map(|i| format!("saved-{i}")).collect(), ours: 49152, ..Saved::default() };
        let mut current = Gnome { values: vec!["ours".into(); 8], fail: None, writes: Vec::new() };
        current.values[3] = saved.ours.to_string();
        (saved, current)
    }

    #[test]
    fn a_failed_key_keeps_ownership_and_can_be_retried() {
        let (saved, mut current) = sample();
        current.fail = Some(4);
        assert!(restore_gnome(&saved, |args| current.call(args)).is_err());
        assert_eq!(current.values[3], saved.ours.to_string());
        assert_eq!(current.values[0], "ours");
        assert!(restore_gnome(&saved, |args| current.call(args)).unwrap());
        assert_eq!(current.values, saved.gnome);
        assert_eq!(current.writes.last(), Some(&0));
    }

    #[test]
    fn a_failed_mode_is_retried_after_the_port_was_restored() {
        let (saved, mut current) = sample();
        current.fail = Some(0);
        assert!(restore_gnome(&saved, |args| current.call(args)).is_err());
        assert_eq!(current.values[3], saved.gnome[3]);
        assert!(restore_gnome(&saved, |args| current.call(args)).unwrap());
        assert_eq!(current.values, saved.gnome);
    }

    #[test]
    fn another_proxy_and_unreadable_settings_are_left_alone() {
        let (saved, mut current) = sample();
        current.values[3] = "3128".into();
        assert!(!restore_gnome(&saved, |args| current.call(args)).unwrap());
        assert!(current.writes.is_empty());
        assert!(restore_gnome(&saved, |_| None).is_err());
    }

    #[test]
    fn marker_is_private_even_when_replacing_a_legacy_backup() {
        use std::os::unix::fs::PermissionsExt;

        let marker = std::env::temp_dir().join(format!("phi2ray-proxy-perms-{}.json", rand::random::<u64>()));
        fs::write(&marker, []).unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o644)).unwrap();
        let (saved, _) = sample();
        write_marker(&marker, &saved).unwrap();
        assert_eq!(fs::metadata(&marker).unwrap().permissions().mode() & 0o077, 0);
        assert!(read_marker(&marker).unwrap().is_some());
        fs::remove_file(marker).unwrap();
    }
}
