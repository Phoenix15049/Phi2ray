//! Opens Phi2ray in the tray when the user signs in to Windows. Phi2ray's scheduled task runs
//! this program with administrator rights, so no permission question appears at every start.
//!
//! The task can't run Phi2ray.exe itself: the portable exe usually sits in a folder every program
//! of the user can write to, and a swapped file would get administrator rights at the next
//! sign-in. This program sits in Program Files, and starts only the exact file Phi2ray recorded
//! (see `launch.rs`).
//!
//! It has no window. The one thing it may show is why Phi2ray wasn't started, when the file is a
//! different one now.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
#[allow(dead_code)]
mod launch;

#[cfg(windows)]
fn main() {
    use std::time::{Duration, Instant};

    use launch::Problem;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONWARNING, MB_OK};

    // A drive can take a moment to appear after sign-in.
    let deadline = Instant::now() + Duration::from_secs(60);
    let problem = loop {
        match launch::start() {
            Ok(_) => return,
            Err(Problem::Missing(..)) if Instant::now() < deadline => std::thread::sleep(Duration::from_secs(3)),
            Err(problem) => break problem,
        }
    };
    // A deleted or never recorded Phi2ray isn't worth a message at every sign-in.
    if matches!(problem, Problem::Changed(_) | Problem::Other(_)) {
        let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
        let (text, title) = (wide(&problem.to_string()), wide("Phi2ray"));
        unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONWARNING) };
    }
}

/// Only Windows needs it: a Linux desktop starts the app itself (`~/.config/autostart`).
#[cfg(not(windows))]
fn main() {}
