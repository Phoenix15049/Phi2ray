//! `phi2ray start`: launches the app into the tray, then waits until it takes commands.
//!
//! On Windows `launch.rs` does the starting, and only starts the exact file Phi2ray recorded.

use std::time::{Duration, Instant};

use crate::{pipe, Failure};

pub fn launch() -> Result<(), Failure> {
    let process = imp::start()?;
    eprintln!("Starting Phi2ray...");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let request = crate::ipc::Request { version: crate::ipc::VERSION, command: crate::ipc::Command::Status };
        match pipe::request(&request, |_| {}) {
            Ok(_) => return Ok(()),
            Err(f) if f.code != pipe::NOT_RUNNING => return Err(f),
            Err(_) => {}
        }
        if process.exited() {
            // Another copy was already running: the new one just brought its window forward.
            return Err("Phi2ray is already running, but console control is off. Turn it on in Settings → Console.".into());
        }
        if Instant::now() > deadline {
            return Err("Phi2ray didn't start in time.".into());
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

#[cfg(windows)]
mod imp {
    pub use crate::launch::Process;

    pub fn start() -> Result<Process, crate::Failure> {
        crate::launch::start().map_err(|problem| problem.to_string().into())
    }
}

/// Packages put the app in `/usr/bin`, which only root can change. An AppImage notes its own path
/// when console control is on; it runs as the user, like this tool, so no check is needed.
#[cfg(not(windows))]
mod imp {
    use std::os::unix::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::sync::Mutex;

    use crate::Failure;

    const INSTALLED: &str = "/usr/bin/phi2ray-app";

    pub struct Process(Mutex<Child>);

    impl Process {
        pub fn exited(&self) -> bool {
            !matches!(self.0.lock().unwrap().try_wait(), Ok(None))
        }
    }

    fn app() -> Result<PathBuf, Failure> {
        let installed = PathBuf::from(INSTALLED);
        if installed.exists() {
            return Ok(installed);
        }
        let home = std::env::var_os("HOME").map(PathBuf::from).ok_or("HOME isn't set")?;
        let path = std::fs::read_to_string(crate::ipc::app_record(&home))
            .map_err(|_| "Phi2ray's location isn't known yet. Open Phi2ray yourself once, with console control on.")?;
        Ok(PathBuf::from(path.trim()))
    }

    pub fn start() -> Result<Process, Failure> {
        let app = app()?;
        let child = Command::new(&app)
            .arg("--hidden")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // Its own process group, so closing this terminal doesn't close Phi2ray.
            .process_group(0)
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", app.display()))?;
        Ok(Process(Mutex::new(child)))
    }
}
