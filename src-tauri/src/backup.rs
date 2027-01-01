//! A backup of the servers, groups and settings, locked with a password the user chooses. The
//! store itself can't be moved to another computer: its key belongs to this account.
//!
//! The file is JSON around one encrypted block: Argon2id turns the password into a key, and
//! XChaCha20-Poly1305 encrypts and authenticates, so a wrong password or a changed byte is always
//! noticed. Nothing in it is readable without the password, not even how many servers it holds.
//!
//! Things that belong to the computer stay out: the usage log, looked-up server addresses, and
//! the settings that install something on it (console control, start at sign-in, Absolute).

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::Ordering;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::connection::now_ms;
use crate::parser::Profile;
use crate::store::{Group, Settings, Store};
use crate::AppState;

const FORMAT: &str = "phi2ray-backup";
const VERSION: u32 = 1;
pub const MIN_PASSWORD: usize = 8;
/// Far above any real library.
const MAX_FILE: usize = 64 * 1024 * 1024;

/// Argon2id cost: 64 MB and three passes, a few tenths of a second.
const COST: Cost = Cost { memory: 64 * 1024, passes: 3, lanes: 1 };

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Cost {
    /// In KiB.
    memory: u32,
    passes: u32,
    lanes: u32,
}

#[derive(Serialize, Deserialize)]
struct File {
    format: String,
    version: u32,
    argon2id: Cost,
    salt: String,
    nonce: String,
    data: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Contents {
    pub created_at: u64,
    pub app_version: String,
    pub groups: Vec<Group>,
    pub profiles: Vec<Profile>,
    pub settings: Settings,
    #[serde(default)]
    pub hidden_profiles: HashMap<String, HashSet<String>>,
}

/// What the window shows before anything is replaced.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    created_at: u64,
    app_version: String,
    groups: usize,
    servers: usize,
}

impl Contents {
    fn of(store: &Store, app_version: String) -> Self {
        let mut profiles = store.profiles.clone();
        for p in &mut profiles {
            p.library.verified_absolute_entry = None;
        }
        Self {
            created_at: now_ms(),
            app_version,
            groups: store.groups.clone(),
            profiles,
            settings: store.settings.clone(),
            hidden_profiles: store.hidden_profiles.clone(),
        }
    }

    pub fn summary(&self) -> Summary {
        Summary {
            created_at: self.created_at,
            app_version: self.app_version.clone(),
            groups: self.groups.len(),
            servers: self.profiles.len(),
        }
    }
}

fn key(password: &str, salt: &[u8], cost: Cost) -> Result<[u8; 32], String> {
    let params = Params::new(cost.memory, cost.passes, cost.lanes, Some(32)).map_err(|_| "This backup file is damaged.")?;
    let mut key = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|_| "The password couldn't be used.")?;
    Ok(key)
}

/// The readable part of the file, bound to the encrypted one so neither can be exchanged.
fn header(version: u32, cost: Cost, salt: &str) -> String {
    format!("{FORMAT}/{version}/{}/{}/{}/{salt}", cost.memory, cost.passes, cost.lanes)
}

pub fn seal(contents: &Contents, password: &str) -> Result<String, String> {
    if password.chars().count() < MIN_PASSWORD {
        return Err(format!("Use a password of at least {MIN_PASSWORD} characters."));
    }
    let salt: [u8; 16] = rand::thread_rng().gen();
    let nonce: [u8; 24] = rand::thread_rng().gen();
    let salt_text = STANDARD.encode(salt);
    let plain = serde_json::to_vec(contents).map_err(|_| "The backup couldn't be written.")?;
    let data = XChaCha20Poly1305::new((&key(password, &salt, COST)?).into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plain, aad: header(VERSION, COST, &salt_text).as_bytes() })
        .map_err(|_| "The backup couldn't be encrypted.")?;
    serde_json::to_string_pretty(&File {
        format: FORMAT.into(),
        version: VERSION,
        argon2id: COST,
        salt: salt_text,
        nonce: STANDARD.encode(nonce),
        data: STANDARD.encode(data),
    })
    .map_err(|_| "The backup couldn't be written.".into())
}

pub fn open(text: &str, password: &str) -> Result<Contents, String> {
    const DAMAGED: &str = "This backup file is damaged.";
    if text.len() > MAX_FILE {
        return Err("This file is too large to be a Phi2ray backup.".into());
    }
    let file: File = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .ok()
        .filter(|f: &File| f.format == FORMAT)
        .ok_or("This isn't a Phi2ray backup file.")?;
    if file.version != VERSION {
        return Err("This backup was made by a newer version of Phi2ray. Update Phi2ray first.".into());
    }
    let cost = file.argon2id;
    // The file sets the cost, so a crafted one could otherwise ask for all the memory there is.
    if cost.memory > 256 * 1024 || cost.passes > 10 || cost.lanes > 4 {
        return Err(DAMAGED.into());
    }
    let salt = STANDARD.decode(&file.salt).map_err(|_| DAMAGED)?;
    let nonce: [u8; 24] = STANDARD.decode(&file.nonce).ok().and_then(|n| n.try_into().ok()).ok_or(DAMAGED)?;
    let data = STANDARD.decode(&file.data).map_err(|_| DAMAGED)?;
    let plain = XChaCha20Poly1305::new((&key(password, &salt, cost)?).into())
        .decrypt(XNonce::from_slice(&nonce), Payload { msg: &data, aad: header(file.version, cost, &file.salt).as_bytes() })
        .map_err(|_| "The password is wrong, or the file is damaged.")?;
    serde_json::from_slice(&plain).map_err(|_| "This backup was made by a newer version of Phi2ray. Update Phi2ray first.".into())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Saved {
    path: String,
    groups: usize,
    servers: usize,
}

/// Writes a new backup into `dir`. `stamp` is the local date and time for the file's name.
pub fn create(state: &AppState, app_version: String, dir: &Path, stamp: &str, password: &str) -> Result<Saved, String> {
    if stamp.is_empty() || stamp.len() > 20 || !stamp.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return Err("Invalid backup name.".into());
    }
    let contents = {
        let store = state.store.lock().unwrap();
        if store.locked {
            return Err("Your saved servers are locked. Unlock your keyring and restart Phi2ray.".into());
        }
        Contents::of(&store, app_version)
    };
    let text = seal(&contents, password)?;
    let path = write_new(dir, stamp, &text)?;
    crate::connection::log(state, "[app] Backup created");
    Ok(Saved { path: path.to_string_lossy().into_owned(), groups: contents.groups.len(), servers: contents.profiles.len() })
}

/// Never replaces a file: with a name that is taken, the next free number is added.
fn write_new(dir: &Path, stamp: &str, text: &str) -> Result<std::path::PathBuf, String> {
    for n in 1..100 {
        let suffix = if n == 1 { String::new() } else { format!("-{n}") };
        let path = dir.join(format!("phi2ray-backup-{stamp}{suffix}.phi2ray"));
        // Phi2ray writes as administrator here, so the folder must not lead somewhere else.
        #[cfg(windows)]
        crate::platform::check_write_target(&path)?;
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                let written = file.write_all(text.as_bytes()).and_then(|_| file.sync_all());
                return match written {
                    Ok(()) => Ok(path),
                    Err(e) => {
                        drop(file);
                        let _ = std::fs::remove_file(&path);
                        Err(format!("Cannot write {}: {e}", path.display()))
                    }
                };
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(format!("Cannot write {}: {e}", path.display())),
        }
    }
    Err("Too many backups with the same name. Move some of them away.".into())
}

/// Replaces the library and settings with the backup's. Only while nothing is connected, blocked
/// or being tested. Returns the settings now in use.
pub fn restore(state: &AppState, contents: Contents) -> Result<Settings, String> {
    // No connection can start or change while the library is replaced.
    let _guard = state.switching.lock().unwrap();
    if state.link.lock().unwrap().is_some() || state.blocked.load(Ordering::SeqCst) {
        return Err("Disconnect before restoring a backup.".into());
    }
    if state.store.lock().unwrap().settings.absolute_mode
        || crate::absolute::marker(state).exists()
        || state.absolute.lock().unwrap().phase == "error"
    {
        return Err("Turn off Absolute before restoring a backup.".into());
    }
    if state.delay_testing.load(Ordering::SeqCst) {
        return Err("Wait for the server tests to finish.".into());
    }
    let settings = crate::edit_library(state, |store| {
        *store = replaced(store, contents);
        Ok(store.settings.clone())
    })?;
    crate::connection::log(state, "[app] Backup restored");
    Ok(settings)
}

/// `current` with the backup's groups, servers and settings in place of its own.
fn replaced(current: &Store, contents: Contents) -> Store {
    let mut store = current.clone();
    let mut seen = HashSet::new();
    store.groups = contents.groups.into_iter().filter(|g| seen.insert(g.id.clone())).collect();
    seen.clear();
    store.profiles = contents.profiles;
    for p in &mut store.profiles {
        if p.id.is_empty() || !seen.insert(p.id.clone()) {
            p.id = crate::new_id();
            seen.insert(p.id.clone());
        }
    }
    store.hidden_profiles = contents.hidden_profiles;
    let mut settings = Settings {
        // What is installed on this computer doesn't change with a backup.
        console: current.settings.console,
        autostart: current.settings.autostart,
        absolute_mode: current.settings.absolute_mode,
        introduced: current.settings.introduced,
        ..contents.settings
    };
    settings.migrate();
    let selected = settings.selected.take();
    if settings.validate().is_err() || settings.split.normalize().is_err() {
        settings = current.settings.clone();
    }
    store.settings = Settings { selected, ..settings };
    store.repair_groups();
    store.fix_selection();
    store
}

#[cfg(test)]
mod tests {
    use super::*;

    fn library() -> Store {
        let mut store = Store::fresh();
        store.groups.push(Group { id: "g1".into(), name: "گروه".into(), subscription: None, sort_by_delay: true });
        let parsed = crate::parser::parse_many("trojan://fake-password@a.example:443#One\nvless://11111111-2222-3333-4444-555555555555@b.example:443?security=tls&type=ws#Two");
        store.profiles = parsed.profiles;
        store.profiles[1].group_id = "g1".into();
        store.settings.selected = Some(store.profiles[1].id.clone());
        store.settings.theme = "dark".into();
        store.settings.console = true;
        store.settings.autostart = true;
        store
    }

    #[test]
    fn a_backup_round_trips_and_hides_everything() {
        let source = library();
        let text = seal(&Contents::of(&source, "1".into()), "correct horse").unwrap();
        for secret in ["fake-password", "a.example", "11111111-2222", "گروه"] {
            assert!(!text.contains(secret));
        }
        let mut target = Store::fresh();
        target.settings.introduced = true;
        let restored = replaced(&target, open(&text, "correct horse").unwrap());
        assert_eq!(restored.profiles.len(), 2);
        assert_eq!(restored.profiles[0].secret, "fake-password");
        assert_eq!(restored.profiles[1].group_id, "g1");
        assert!(restored.groups[1].sort_by_delay);
        assert_eq!(restored.settings.selected, source.settings.selected);
        assert_eq!(restored.settings.theme, "dark");
        // Installed on the other computer, not on this one.
        assert!(!restored.settings.console && !restored.settings.autostart);
        assert!(restored.settings.introduced);
    }

    #[test]
    fn wrong_passwords_and_changed_files_are_noticed() {
        let text = seal(&Contents::of(&library(), "1".into()), "correct horse").unwrap();
        assert!(open(&text, "correct horsf").err().unwrap().contains("password"));
        assert!(open("{}", "x").err().unwrap().contains("isn't a Phi2ray backup"));
        let edited = |edit: &dyn Fn(&mut serde_json::Value)| {
            let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
            edit(&mut value);
            open(&value.to_string(), "correct horse").err().unwrap()
        };
        edited(&|v| v["argon2id"]["passes"] = 2.into());
        assert!(edited(&|v| v["argon2id"]["memory"] = u32::MAX.into()).contains("damaged"));
        assert!(edited(&|v| v["version"] = 2.into()).contains("newer"));
        assert!(edited(&|v| v["nonce"] = "AAAA".into()).contains("damaged"));
        edited(&|v| {
            let mut data = STANDARD.decode(v["data"].as_str().unwrap()).unwrap();
            data[10] ^= 1;
            v["data"] = STANDARD.encode(data).into();
        });
        assert!(seal(&Contents::of(&library(), "1".into()), "short").is_err());
    }

    #[test]
    fn a_restored_library_is_always_usable() {
        let mut contents = Contents::of(&library(), "1".into());
        contents.profiles[1].id = contents.profiles[0].id.clone();
        contents.profiles[1].group_id = "gone".into();
        contents.groups.clear();
        contents.settings.tun_mtu = 1;
        contents.settings.selected = Some("missing".into());
        let mut current = Store::fresh();
        current.settings.theme = "light".into();
        let restored = replaced(&current, contents);
        assert_ne!(restored.profiles[0].id, restored.profiles[1].id);
        assert!(restored.profiles.iter().all(|p| restored.group(&p.group_id).is_some()));
        assert_eq!(restored.settings.selected.as_ref(), Some(&restored.profiles[0].id));
        assert_eq!((restored.settings.tun_mtu, restored.settings.theme.as_str()), (9000, "light"));
    }

    #[test]
    fn an_existing_file_is_never_replaced() {
        let dir = std::env::temp_dir().join(format!("phi2ray-backup-test-{}", crate::new_id()));
        std::fs::create_dir(&dir).unwrap();
        let first = write_new(&dir, "2026-01-02", "a").unwrap();
        let second = write_new(&dir, "2026-01-02", "b").unwrap();
        assert_ne!(first, second);
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "a");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
