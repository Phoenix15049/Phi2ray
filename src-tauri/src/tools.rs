//! The small programs a single-exe build carries (`src-tauri/cli`), unpacked when a setting needs
//! them into `Program Files\Phi2ray\bin`, where only administrators can write.

use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};

pub struct Tool {
    pub file: &'static str,
    packed: &'static [u8],
    sha256: &'static str,
}

/// The `phi2ray` console command.
pub const CONSOLE: Tool =
    Tool { file: "phi2ray.exe", packed: include_bytes!(env!("PHI2RAY_CLI_ZST")), sha256: env!("PHI2RAY_CLI_SHA256") };
/// Opens Phi2ray at sign-in.
pub const SIGN_IN: Tool = Tool {
    file: "phi2ray-signin.exe",
    packed: include_bytes!(env!("PHI2RAY_SIGNIN_ZST")),
    sha256: env!("PHI2RAY_SIGNIN_SHA256"),
};

/// Written next to the tools: the app's path and hash (see `record_app`).
const APP_RECORD: &str = "app.json";

/// Puts the tool in `bin`, replacing the one an earlier version left.
pub fn write(bin: &Path, tool: &Tool) -> Result<(), String> {
    let path = bin.join(tool.file);
    let old = path.with_extension("old");
    let _ = fs::remove_file(&old);
    if fs::read(&path).is_ok_and(|b| hex::encode(Sha256::digest(&b)) == tool.sha256) {
        return Ok(());
    }
    let data = zstd::decode_all(tool.packed).map_err(|e| format!("cannot unpack {}: {e}", tool.file))?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, &data).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    // A running tool can't be overwritten, but it can be moved aside.
    if fs::rename(&tmp, &path).is_err() {
        let _ = fs::rename(&path, &old);
        fs::rename(&tmp, &path).map_err(|e| format!("cannot replace {}: {e}", path.display()))?;
    }
    Ok(())
}

/// A tool that is running right now can't be deleted; it's replaced or removed next time.
pub fn remove(bin: &Path, tool: &Tool) {
    let _ = fs::remove_file(bin.join(tool.file));
}

/// Notes where this exe is and its hash, so the tools can start the app, and only this exact
/// file. Hashing takes a moment.
pub fn record_app(bin: &Path) -> Result<(), String> {
    // One at a time: both settings write the same file, also in the background at startup.
    static WRITING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = WRITING.lock().unwrap();
    // Hashed through the handle that keeps the exe from being swapped, so the record can only
    // ever name the file that is running now.
    let exe = crate::platform::own_exe()?;
    let sha256 = crate::platform::own_exe_sha256().ok_or("Phi2ray's own file can't be read.")?;
    let json = serde_json::json!({ "path": exe, "sha256": sha256 });
    let record = bin.join(APP_RECORD);
    let tmp = record.with_extension("tmp");
    fs::write(&tmp, json.to_string())
        .and_then(|_| fs::rename(&tmp, &record))
        .map_err(|e| format!("cannot write {}: {e}", record.display()))
}

pub fn remove_record(bin: &Path) {
    let _ = fs::remove_file(bin.join(APP_RECORD));
}
