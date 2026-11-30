//! Encrypts the store on Linux, with a key kept in the desktop's keyring (GNOME Keyring, KWallet)
//! through the Secret Service. As with DPAPI on Windows, the file alone is useless on another
//! computer, while programs running as this user can still ask for the key.
//!
//! Some systems have no keyring at all. There the key goes into a file only this user can read,
//! which protects less: it stays with the data if the whole folder is copied.
//!
//! The file says which kind of key it needs. A keyring that exists but can't be reached right now
//! must not look like a damaged store, so that case has its own error (`KEY_UNAVAILABLE`).

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand::RngCore;
use secret_service::blocking::SecretService;
use secret_service::EncryptionType;

use super::KEY_UNAVAILABLE;

const MAGIC: &[u8; 4] = b"P2V1";
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
/// Long enough to type a keyring password, should the system ask for it.
const KEYRING_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
enum Kind {
    Keyring = 1,
    File = 2,
}

type Secret = [u8; KEY_LEN];

/// The folder for the key file, set once at startup.
static FOLDER: OnceLock<PathBuf> = OnceLock::new();
/// Keys already fetched, so saving never talks to the keyring again.
static KEYS: Mutex<Vec<(u8, Secret)>> = Mutex::new(Vec::new());

pub fn set_folder(folder: PathBuf) {
    let _ = FOLDER.set(folder);
}

fn key_file() -> Result<PathBuf, String> {
    FOLDER.get().map(|f| f.join("store.key")).ok_or_else(|| "no folder for the key".to_string())
}

fn cached(kind: Kind) -> Option<Secret> {
    KEYS.lock().unwrap().iter().find(|(k, _)| *k == kind as u8).map(|(_, key)| *key)
}

fn remember(kind: Kind, key: Secret) -> Secret {
    KEYS.lock().unwrap().push((kind as u8, key));
    key
}

fn attributes() -> HashMap<&'static str, &'static str> {
    HashMap::from([("application", "phi2ray"), ("purpose", "store")])
}

/// Looks the key up in the keyring, or adds a new one when `create` is set.
fn keyring_query(create: bool) -> Result<Option<Secret>, String> {
    let text = |e: secret_service::Error| e.to_string();
    let service = SecretService::connect(EncryptionType::Dh).map_err(text)?;
    let collection = service.get_default_collection().map_err(text)?;
    if collection.is_locked().map_err(text)? {
        collection.unlock().map_err(text)?;
    }
    if let Some(item) = collection.search_items(attributes()).map_err(text)?.first() {
        let secret = item.get_secret().map_err(text)?;
        return Secret::try_from(secret.as_slice()).map(Some).map_err(|_| "the key in the keyring isn't valid".to_string());
    }
    if !create {
        return Ok(None);
    }
    let mut key = [0u8; KEY_LEN];
    rand::thread_rng().fill_bytes(&mut key);
    collection.create_item("Phi2ray store key", attributes(), &key, false, "application/octet-stream").map_err(text)?;
    Ok(Some(key))
}

/// The keyring can hang when its daemon is stuck, and this runs while the app starts.
fn keyring(create: bool) -> Result<Option<Secret>, String> {
    let (answer, wait) = mpsc::channel();
    thread::spawn(move || {
        let _ = answer.send(keyring_query(create));
    });
    wait.recv_timeout(KEYRING_TIMEOUT).map_err(|_| "the keyring didn't answer".to_string())?
}

/// Makes the app's own data folder private (0700) when it is ours but more open than that.
/// Distributions with a `002` umask, Ubuntu among them, create it group-writable, and the key file
/// must not sit where anyone else could replace it. A folder owned by someone else, or a link, is
/// left alone and refused by the check that follows.
fn secure_folder(dir: &std::path::Path, uid: u32) -> Result<(), String> {
    let meta = fs::symlink_metadata(dir).map_err(|e| format!("Cannot inspect {}: {e}", dir.display()))?;
    if meta.is_dir() && meta.uid() == uid && meta.mode() & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("Cannot make {} private: {e}", dir.display()))?;
    }
    Ok(())
}

fn file_key(create: bool) -> Result<Option<Secret>, String> {
    let path = key_file()?;
    // Without a key file there is nothing to check unless one is about to be made: the keyring
    // holds the key on most desktops, and the folder's permissions don't matter to it.
    if !create && fs::symlink_metadata(&path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(None);
    }
    let uid = unsafe { libc::geteuid() };
    let folder = path.parent().ok_or("Missing key directory")?;
    secure_folder(folder, uid)?;
    let directory = fs::symlink_metadata(folder).map_err(|e| e.to_string())?;
    if !directory.is_dir() || directory.uid() != uid || directory.mode() & 0o022 != 0 {
        return Err("The key directory must belong to you and cannot be writable by other users.".into());
    }
    let file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path);
    match file {
        Ok(file) => {
            let meta = file.metadata().map_err(|e| e.to_string())?;
            if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o077 != 0 || meta.len() != KEY_LEN as u64 {
                return Err("The key file must be a private regular file owned by your account.".into());
            }
            let mut bytes = Vec::with_capacity(KEY_LEN + 1);
            file.take((KEY_LEN + 1) as u64).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
            Secret::try_from(bytes.as_slice()).map(Some).map_err(|_| "the key file isn't valid".to_string())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !create => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            crate::platform::check_write_target(&path)?;
            let mut key = [0u8; KEY_LEN];
            rand::thread_rng().fill_bytes(&mut key);
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o600)
                .open(&path)
                .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
            file.write_all(&key).map_err(|e| e.to_string())?;
            Ok(Some(key))
        }
        Err(e) => Err(format!("Cannot safely open the store key: {e}")),
    }
}

pub(crate) fn uses_file_key() -> bool {
    cached(Kind::File).is_some()
}

/// The key for writing: the one already in use, else the keyring, else a key file.
fn current_key() -> Result<(Kind, Secret), String> {
    for kind in [Kind::Keyring, Kind::File] {
        if let Some(key) = cached(kind) {
            return Ok((kind, key));
        }
    }
    // A key file means this system has no keyring; keep using it.
    if let Some(key) = file_key(false)? {
        return Ok((Kind::File, remember(Kind::File, key)));
    }
    match keyring(true) {
        Ok(Some(key)) => Ok((Kind::Keyring, remember(Kind::Keyring, key))),
        _ => {
            let key = file_key(true)?.ok_or("no key")?;
            eprintln!("Phi2ray: Store encryption uses a local key file. Keep it separate from store backups.");
            Ok((Kind::File, remember(Kind::File, key)))
        }
    }
}

fn key_for(kind: Kind) -> Result<Secret, String> {
    if let Some(key) = cached(kind) {
        return Ok(key);
    }
    let found = match kind {
        Kind::Keyring => keyring(false).map_err(|_| KEY_UNAVAILABLE.to_string())?,
        Kind::File => file_key(false).map_err(|error| {
            eprintln!("Phi2ray: {error}");
            KEY_UNAVAILABLE.to_string()
        })?,
    };
    found.map(|key| remember(kind, key)).ok_or_else(|| KEY_UNAVAILABLE.to_string())
}

fn aad(kind: Kind) -> [u8; 5] {
    let [a, b, c, d] = *MAGIC;
    [a, b, c, d, kind as u8]
}

pub fn protect(data: &[u8]) -> Result<Vec<u8>, String> {
    let (kind, key) = current_key()?;
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let header = aad(kind);
    let sealed = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: data, aad: &header })
        .map_err(|_| "encryption failed".to_string())?;
    let mut out = Vec::with_capacity(header.len() + NONCE_LEN + sealed.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub fn unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
    let damaged = || "the store is damaged".to_string();
    if data.len() < 5 + NONCE_LEN || &data[..4] != MAGIC {
        return Err(damaged());
    }
    let kind = match data[4] {
        1 => Kind::Keyring,
        2 => Kind::File,
        _ => return Err(damaged()),
    };
    let key = key_for(kind)?;
    let (nonce, sealed) = data[5..].split_at(NONCE_LEN);
    let header = aad(kind);
    XChaCha20Poly1305::new(Key::from_slice(&key))
        .decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad: &header })
        .map_err(|_| damaged())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_file_key() {
        let folder = std::env::temp_dir().join(format!("phi2ray-vault-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        set_folder(folder);
        let mut keys = KEYS.lock().unwrap();
        if keys.is_empty() {
            keys.push((Kind::File as u8, [7; KEY_LEN]));
        }
    }

    #[test]
    fn a_group_writable_data_folder_is_made_private() {
        let dir = std::env::temp_dir().join(format!("phi2ray-umask-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        // What a 002 umask (Ubuntu) gives a new folder.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o775)).unwrap();
        let uid = unsafe { libc::geteuid() };
        secure_folder(&dir, uid).unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        // Someone else's folder is never touched.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o775)).unwrap();
        secure_folder(&dir, uid.wrapping_add(1)).unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o775);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_is_sealed_opens_again_and_only_unchanged() {
        with_file_key();
        let sealed = protect(b"secret").unwrap();
        assert_eq!(unprotect(&sealed).unwrap(), b"secret");
        assert!(!sealed.windows(6).any(|w| w == b"secret"));

        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(unprotect(&tampered).is_err());
        assert!(unprotect(b"plain text that was never sealed by anyone").is_err());
    }
}
