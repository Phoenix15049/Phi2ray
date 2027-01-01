//! Starts the app on Windows, for `phi2ray start` and for the program that opens Phi2ray at
//! sign-in.
//!
//! The app is started from where it recorded itself (`Program Files\Phi2ray\bin\app.json`,
//! which only administrators can write), and only if the file there is still the exact one it
//! recorded. The exe often sits in a folder the user's programs can write to, and it runs as
//! administrator, so a swapped file must never be started. The file is held open with writing
//! blocked from the check until Windows has started it, so it can't be swapped in between.

use std::fs::OpenOptions;
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::ptr::null_mut;

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Threading::WaitForSingleObject;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramFiles, SHGetKnownFolderPath, ShellExecuteExW, KF_FLAG_DEFAULT, SEE_MASK_NOASYNC,
    SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// Others may read (and run) the file, but not change, rename or delete it.
const FILE_SHARE_READ: u32 = 0x1;

#[derive(serde::Deserialize)]
struct Record {
    path: PathBuf,
    sha256: String,
}

/// Why Phi2ray wasn't started.
pub enum Problem {
    /// No usable record: Phi2ray hasn't run yet with a setting that keeps one.
    Unknown,
    /// The recorded file isn't there or can't be opened.
    Missing(PathBuf, std::io::Error),
    /// Another file is in the recorded place.
    Changed(PathBuf),
    Cancelled,
    Other(String),
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Problem::Unknown => f.write_str("Phi2ray's location isn't known yet. Open Phi2ray yourself once, with console control on."),
            Problem::Missing(path, e) => write!(f, "cannot open {}: {e}. Open Phi2ray yourself once.", path.display()),
            Problem::Changed(path) => write!(
                f,
                "{} changed since Phi2ray last ran, so it wasn't started. Open it yourself if you replaced it.",
                path.display()
            ),
            Problem::Cancelled => f.write_str("Starting Phi2ray was cancelled."),
            Problem::Other(message) => f.write_str(message),
        }
    }
}

pub struct Process(HANDLE);

impl Process {
    pub fn exited(&self) -> bool {
        !self.0.is_null() && unsafe { WaitForSingleObject(self.0, 0) } == WAIT_OBJECT_0
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

pub fn start() -> Result<Process, Problem> {
    let record_path = program_files().ok_or(Problem::Unknown)?.join("Phi2ray").join("bin").join("app.json");
    let record: Record = std::fs::read(&record_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or(Problem::Unknown)?;
    let file = open_verified(&record)?;

    let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<u16>>();
    let verb = wide("open".as_ref());
    let exe = wide(record.path.as_os_str());
    let args = wide("--hidden".as_ref());
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = exe.as_ptr();
    info.lpParameters = args.as_ptr();
    info.nShow = SW_SHOWNORMAL;
    // Windows asks for administrator permission here, since Phi2ray needs it.
    let ok = unsafe { ShellExecuteExW(&mut info) } != 0;
    let error = unsafe { GetLastError() };
    drop(file);
    if !ok {
        return Err(match error {
            ERROR_CANCELLED => Problem::Cancelled,
            code => Problem::Other(format!("cannot start Phi2ray (error {code})")),
        });
    }
    Ok(Process(info.hProcess))
}

/// Opens the recorded file with writing blocked and checks it through that same handle.
fn open_verified(record: &Record) -> Result<std::fs::File, Problem> {
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&record.path)
        .map_err(|e| Problem::Missing(record.path.clone(), e))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| Problem::Other(format!("cannot read {}: {e}", record.path.display())))?;
    let hash: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    if !hash.eq_ignore_ascii_case(&record.sha256) {
        return Err(Problem::Changed(record.path.clone()));
    }
    Ok(file)
}

/// `C:\Program Files`, as registered with the system (not from environment variables).
fn program_files() -> Option<PathBuf> {
    let mut raw = null_mut();
    let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KF_FLAG_DEFAULT as _, null_mut(), &mut raw) };
    let path = (hr >= 0 && !raw.is_null()).then(|| {
        let len = (0..).take_while(|&i| unsafe { *raw.add(i) } != 0).count();
        PathBuf::from(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(raw, len) }))
    });
    unsafe { CoTaskMemFree(raw as _) };
    path.filter(|p| p.is_absolute())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_recorded_file_is_accepted() {
        let path = std::env::temp_dir().join(format!("phi2ray-launch-test-{}.bin", std::process::id()));
        std::fs::write(&path, b"phi2ray").unwrap();
        let sha256 = Sha256::digest(b"phi2ray").iter().map(|b| format!("{b:02X}")).collect();
        let record = Record { path: path.clone(), sha256 };
        // While it is held, nobody can write to it.
        let held = open_verified(&record).ok().unwrap();
        assert!(std::fs::write(&path, b"swapped").is_err());
        drop(held);
        std::fs::write(&path, b"swapped").unwrap();
        assert!(matches!(open_verified(&record), Err(Problem::Changed(_))));
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(open_verified(&record), Err(Problem::Missing(..))));
    }
}
