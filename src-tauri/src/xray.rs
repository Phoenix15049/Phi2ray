//! Runs Xray, the sing-box TUN adapter and the optional sing-box proxy bridge.
//! Configs are passed on stdin,
//! so credentials never touch the disk in plain text.

use std::collections::VecDeque;
use std::io::{BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

#[cfg(windows)]
pub const XRAY_EXE: &str = "xray.exe";
#[cfg(not(windows))]
pub const XRAY_EXE: &str = "xray";
#[cfg(windows)]
pub const SING_BOX_EXE: &str = "sing-box.exe";
#[cfg(not(windows))]
pub const SING_BOX_EXE: &str = "sing-box";

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Lines kept until the settings say otherwise.
const DEFAULT_LOG_LINES: usize = 1000;
/// Starts the error returned when another program holds one of xray's ports.
pub const PORT_TAKEN: &str = "Local port";
/// Longer lines are cut, so one runaway message can't take much memory.
const MAX_LINE_LEN: usize = 2000;

pub type Logs = Arc<Mutex<LogBuf>>;

/// The newest log lines, numbered: `total` counts every line ever added, so a reader can ask
/// for only the lines after the last one it saw (the console tool's `logs --follow`).
pub struct LogBuf {
    lines: VecDeque<String>,
    total: u64,
    limit: usize,
}

impl Default for LogBuf {
    fn default() -> Self {
        Self { lines: VecDeque::new(), total: 0, limit: DEFAULT_LOG_LINES }
    }
}

impl LogBuf {
    pub fn push(&mut self, line: String) {
        while self.lines.len() >= self.limit {
            self.lines.pop_front();
        }
        self.lines.push_back(log_line(line));
        self.total += 1;
    }

    /// Keeps at most `limit` lines from now on, dropping the oldest if there are more already.
    pub fn set_limit(&mut self, limit: usize) {
        self.limit = limit.max(1);
        while self.lines.len() > self.limit {
            self.lines.pop_front();
        }
    }

    #[cfg(test)]
    pub fn all(&self) -> Vec<String> {
        self.lines.iter().cloned().collect()
    }

    /// Lines numbered `since` and later (or the last `last` of them), and the number to ask
    /// for next time.
    pub fn since(&self, since: Option<u64>, last: usize) -> (Vec<String>, u64) {
        let first = self.total - self.lines.len() as u64;
        let skip = since.map_or(0, |n| n.saturating_sub(first).min(self.lines.len() as u64) as usize);
        let lines: Vec<String> = self.lines.iter().skip(skip).cloned().collect();
        let keep = lines.len().saturating_sub(last);
        (lines[keep..].to_vec(), self.total)
    }

    /// What the window's log view needs to stay in step without fetching every line each time:
    /// the lines after `since` (all kept lines when `None`), the number to ask for next, and how
    /// many lines the log keeps now. A reader appends `lines` and keeps only the newest `kept`,
    /// which drops whatever the log dropped (its limit, or a clear) since the last read.
    pub fn page(&self, since: Option<u64>) -> LogPage {
        let (lines, next) = self.since(since, usize::MAX);
        LogPage { lines, next, kept: self.lines.len() }
    }

    pub fn clear(&mut self) {
        self.lines.clear();
    }
}

#[derive(serde::Serialize, Debug, PartialEq)]
pub struct LogPage {
    pub lines: Vec<String>,
    pub next: u64,
    pub kept: usize,
}

/// A running core. On Linux, once the helper is up, it starts them as their own account.
enum Process {
    Local(Child),
    #[cfg(not(windows))]
    Helped(crate::helper_protocol::Core),
}

pub struct Core {
    xray: Option<Process>,
    tun: Option<Process>,
    bridge: Option<Process>,
    logs: Logs,
}

impl Core {
    pub fn new(logs: Logs) -> Self {
        Self { xray: None, tun: None, bridge: None, logs }
    }

    /// `ports` are xray's local listening ports; the first is the one sing-box uses.
    pub fn start_xray(&mut self, exe: &Path, asset_dir: &Path, config: &Value, ports: &[u16]) -> Result<(), String> {
        #[cfg(not(windows))]
        if self.uses_helper() || crate::helper::running() {
            // The helper replaces its own xray. One started here makes way first.
            if let Some(Process::Local(old)) = self.xray.take() {
                kill(old);
            }
            // Keep the helped identity on failure; recovery must never fall back to the user.
            self.xray = Some(Process::Helped(crate::helper_protocol::Core::Xray));
            crate::helper::start_xray(&config.to_string(), ports)?;
            return Ok(());
        }
        if let Some(old) = self.xray.take() {
            stop(old);
        }
        verify(exe)?;
        let mut cmd = Command::new(exe);
        crate::platform::clean_child_environment(&mut cmd);
        cmd.args(["run", "-format", "json", "-c", "stdin:"]).env("XRAY_LOCATION_ASSET", asset_dir);
        let mut child = self.launch("xray", cmd, &config.to_string())?;

        // Ready once xray itself listens on every local port.
        let deadline = Instant::now() + Duration::from_secs(5);
        let pid = child.id();
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!("Xray exited ({status}). See logs for details."));
            }
            match port_state(pid, ports) {
                PortState::Ready => break,
                PortState::Taken(port) => {
                    kill(child);
                    return Err(format!("{PORT_TAKEN} {port} is being used by another program. Connect again to use new ports."));
                }
                PortState::Unverified => {
                    kill(child);
                    return Err("Cannot verify the local Xray listeners.".into());
                }
                PortState::Waiting => {}
            }
            if Instant::now() > deadline {
                kill(child);
                return Err("Xray did not start in time. See logs for details.".into());
            }
            thread::sleep(Duration::from_millis(50));
        }
        self.xray = Some(Process::Local(child));
        Ok(())
    }

    /// Whether xray runs as the user instead of its own account, which the kill switch can't
    /// tell from every other program.
    #[cfg(not(windows))]
    pub fn xray_is_local(&self) -> bool {
        matches!(self.xray, Some(Process::Local(_)))
    }

    #[cfg(not(windows))]
    pub fn uses_helper(&self) -> bool {
        [&self.xray, &self.tun, &self.bridge].into_iter().any(|process| matches!(process, Some(Process::Helped(_))))
    }

    /// The helper checks the config and starts sing-box. An adapter left by an earlier run can
    /// make the first try fail, so it gets a second one.
    #[cfg(not(windows))]
    pub fn start_tun(&mut self, _exe: &Path, _work_dir: &Path, config: &Value) -> Result<(), String> {
        let config = config.to_string();
        self.tun = Some(Process::Helped(crate::helper_protocol::Core::Tun));
        if let Err(e) = crate::helper::start_tun(&config) {
            push_log(&self.logs, format!("[app] {e} Trying again."));
            thread::sleep(Duration::from_secs(2));
            crate::helper::start_tun(&config)?;
        }
        Ok(())
    }

    #[cfg(windows)]
    pub fn start_tun(&mut self, exe: &Path, work_dir: &Path, config: &Value) -> Result<(), String> {
        std::fs::create_dir_all(work_dir).map_err(|e| e.to_string())?;
        if let Some(old) = self.tun.take() {
            stop(old);
        }
        for attempt in 1..=2 {
            verify(exe)?;
            let mut cmd = Command::new(exe);
            crate::platform::clean_child_environment(&mut cmd);
            cmd.args(["run", "-c", "stdin", "--disable-color", "-D"]).arg(work_dir);
            let mut child = self.launch("tun", cmd, &config.to_string())?;
            match wait_for_adapter(&mut child) {
                Ok(()) => {
                    self.tun = Some(Process::Local(child));
                    return Ok(());
                }
                // An adapter left by an earlier run can make the first try fail ("already exists").
                // Windows clears it within moments, so one more try usually works.
                Err(Some(status)) if attempt == 1 => {
                    push_log(&self.logs, format!("[app] VPN adapter failed to start ({status}), trying again"));
                    thread::sleep(Duration::from_secs(2));
                }
                Err(Some(status)) => return Err(format!("VPN adapter failed to start ({status}). See logs for details.")),
                Err(None) => {
                    kill(child);
                    return Err("The VPN adapter didn't come up in time. See logs for details.".into());
                }
            }
        }
        unreachable!()
    }

    /// Stops the TUN first, so traffic is never routed to a dead proxy.
    pub fn stop(&mut self) {
        for process in [self.tun.take(), self.xray.take(), self.bridge.take()].into_iter().flatten() {
            stop(process);
        }
    }

    pub fn xray_alive(&mut self) -> bool {
        alive(&mut self.xray) == Some(true)
    }

    pub fn xray_ready(&mut self, ports: &[u16]) -> bool {
        if !self.xray_alive() { return false; }
        match &self.xray {
            Some(Process::Local(child)) => matches!(port_state(child.id(), ports), PortState::Ready),
            #[cfg(not(windows))]
            Some(Process::Helped(_)) => crate::helper::verify_xray_listeners(ports),
            None => false,
        }
    }

    /// None when no VPN adapter was started (proxy modes).
    pub fn tun_alive(&mut self) -> Option<bool> {
        alive(&mut self.tun)
    }

    pub fn start_bridge(&mut self, exe: &Path, work_dir: &Path, config: &Value, port: u16) -> Result<(), String> {
        if let Some(old) = self.bridge.take() { stop(old); }
        crate::helper_protocol::check_bridge(config, port)?;
        #[cfg(not(windows))]
        if crate::helper::running() {
            self.bridge = Some(Process::Helped(crate::helper_protocol::Core::Bridge));
            return crate::helper::start_bridge(config.to_string(), port);
        }

        verify(exe)?;
        std::fs::create_dir_all(work_dir).map_err(|e| e.to_string())?;
        let mut cmd = Command::new(exe);
        crate::platform::clean_child_environment(&mut cmd);
        cmd.args(["run", "-c", "stdin", "--disable-color", "-D"]).arg(work_dir);
        let mut child = self.launch("sing-box bridge", cmd, &config.to_string())?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let error = loop {
            if let Ok(Some(status)) = child.try_wait() {
                break format!("The sing-box bridge exited ({status}). See logs for details.");
            }
            match port_state(child.id(), &[port]) {
                PortState::Ready => {
                    self.bridge = Some(Process::Local(child));
                    return Ok(());
                }
                PortState::Taken(port) => break format!("{PORT_TAKEN} {port} is being used by another program."),
                PortState::Unverified => break "Cannot verify the sing-box bridge listener.".into(),
                PortState::Waiting if Instant::now() >= deadline => break "The sing-box bridge did not start in time.".into(),
                PortState::Waiting => thread::sleep(Duration::from_millis(50)),
            }
        };
        kill(child);
        Err(error)
    }

    pub fn bridge_ready(&mut self, port: Option<u16>) -> bool {
        let Some(port) = port else { return true };
        if alive(&mut self.bridge) != Some(true) { return false; }
        match &self.bridge {
            Some(Process::Local(child)) => matches!(port_state(child.id(), &[port]), PortState::Ready),
            #[cfg(not(windows))]
            Some(Process::Helped(_)) => crate::helper::verify_bridge_listener(port),
            None => false,
        }
    }

    fn launch(&self, tag: &'static str, mut cmd: Command, config: &str) -> Result<Child, String> {
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        #[cfg(not(windows))]
        let mut child = crate::platform::spawn_bound(cmd).map_err(|e| format!("Failed to start {tag}: {e}"))?;
        #[cfg(windows)]
        let mut child = cmd.spawn().map_err(|e| format!("Failed to start {tag}: {e}"))?;
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            if let Err(e) = crate::platform::bind_to_app(child.as_raw_handle()) {
                kill(child);
                return Err(format!("Failed to start {tag}: {e}"));
            }
        }

        if let Some(mut stdin) = child.stdin.take() {
            // Dropping stdin afterwards sends EOF, which tells the core the config is complete.
            if let Err(e) = stdin.write_all(config.as_bytes()) {
                kill(child);
                return Err(format!("Failed to send config to {tag}: {e}"));
            }
        }
        if let Some(out) = child.stdout.take() {
            pipe(self.logs.clone(), tag, out);
        }
        if let Some(err) = child.stderr.take() {
            pipe(self.logs.clone(), tag, err);
        }
        Ok(child)
    }
}

/// Collects a core's output into the shared log buffer. The UI polls it only while
/// the log view is open, so a chatty core can't slow the window down.
fn pipe(logs: Logs, tag: &'static str, stream: impl Read + Send + 'static) {
    thread::spawn(move || {
        let mut reader = BufReader::new(stream);
        let mut bytes = Vec::new();
        while let Ok(Some(_)) = crate::bounded_lines::read(&mut reader, &mut bytes, crate::bounded_lines::LOG_BYTES) {
            let line = String::from_utf8_lossy(&bytes);
            push_log(&logs, format!("[{tag}] {}", line.trim_end_matches('\r')));
        }
    });
}

pub enum PortState {
    Ready,
    Waiting,
    /// Another program listens on this port: it could pose as xray and receive the traffic
    /// (and the SOCKS password) meant for it.
    Taken(u16),
    Unverified,
}

/// Whether process `pid` (xray) listens on all `ports`, and nobody else does.
pub fn port_state(pid: u32, ports: &[u16]) -> PortState {
    if ports.is_empty() { return PortState::Unverified; }
    match crate::platform::listener_pids(ports) {
        Some(owners) => {
            if let Some((port, _)) = ports.iter().zip(&owners).find(|(_, pids)| pids.iter().any(|&p| p != pid)) {
                return PortState::Taken(*port);
            }
            if owners.iter().all(|pids| !pids.is_empty()) {
                PortState::Ready
            } else {
                PortState::Waiting
            }
        }
        None => PortState::Unverified,
    }
}

#[cfg(windows)]
/// Waits until sing-box's adapter actually has its address, so "connected" is never shown
/// while traffic would still take the normal route. Err(Some) if sing-box quit, Err(None) on
/// timeout.
fn wait_for_adapter(child: &mut Child) -> Result<(), Option<std::process::ExitStatus>> {
    // Never sooner than before: an old adapter may still hold the address for a moment.
    let earliest = Instant::now() + Duration::from_millis(1500);
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(Some(status));
        }
        let now = Instant::now();
        if now >= earliest && std::net::UdpSocket::bind((crate::tun::ADAPTER_V4, 0)).is_ok() {
            // Routes are set right after the address; give them a moment.
            thread::sleep(Duration::from_millis(300));
            return match child.try_wait() {
                Ok(Some(status)) => Err(Some(status)),
                _ => Ok(()),
            };
        }
        if now > deadline {
            return Err(None);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Keep each event on one line without changing normal right-to-left text.
fn log_line(line: String) -> String {
    let control = |ch: char| ch.is_control() || matches!(ch,
        '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}');
    if line.len() <= MAX_LINE_LEN && !line.chars().any(control) {
        return line;
    }
    let mut safe = String::with_capacity(line.len().min(MAX_LINE_LEN));
    for ch in line.chars() {
        let previous = safe.len();
        if control(ch) { safe.extend(ch.escape_default()); } else { safe.push(ch); }
        if safe.len() > MAX_LINE_LEN {
            safe.truncate(previous);
            safe.push('…');
            break;
        }
    }
    safe
}

/// Adds a line to the shared log, keeping only the newest ones.
pub fn push_log(logs: &Logs, line: String) {
    logs.lock().unwrap().push(line);
}

fn alive(process: &mut Option<Process>) -> Option<bool> {
    process.as_mut().map(|process| match process {
        Process::Local(child) => matches!(child.try_wait(), Ok(None)),
        #[cfg(not(windows))]
        Process::Helped(core) => crate::helper::alive(*core),
    })
}

fn stop(process: Process) {
    match process {
        Process::Local(child) => kill(child),
        #[cfg(not(windows))]
        Process::Helped(core) => crate::helper::stop(core),
    }
}

fn kill(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Embedded Windows builds keep verified cores locked until exit.
pub fn verify(exe: &Path) -> Result<(), String> {
    if crate::cores::EMBEDDED {
        return if crate::cores::trusted(exe) { Ok(()) } else { Err("Restart Phi2ray to verify its bundled core.".into()) };
    }
    if cfg!(all(windows, not(debug_assertions))) {
        return Err("Windows release builds require embedded, locked cores.".into());
    }
    crate::core_hashes::verify_launch(exe)
}

/// The version number printed by `<core> version`, e.g. "26.10.21".
pub fn version(exe: &Path) -> Option<String> {
    verify(exe).ok()?;
    let mut cmd = Command::new(exe);
    crate::platform::clean_child_environment(&mut cmd);
    cmd.arg("version").stdin(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let out = cmd.output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next()?;
    first.split_whitespace().find(|w| w.starts_with(|c: char| c.is_ascii_digit())).map(String::from)
}

#[cfg(test)]
mod tests {
    use super::{LogBuf, LogPage};

    #[cfg(not(windows))]
    #[test]
    fn helped_cores_remain_identified_after_the_helper_stops() {
        use super::{Core, Process};
        use crate::helper_protocol::Core as Helped;
        let mut core = Core::new(std::sync::Arc::new(std::sync::Mutex::new(LogBuf::default())));
        assert!(!core.uses_helper());
        core.xray = Some(Process::Helped(Helped::Xray));
        assert!(core.uses_helper());
        // No helper is running in a unit test: failure must preserve the helped identity.
        assert!(core.start_xray(std::path::Path::new(""), std::path::Path::new(""), &serde_json::json!({}), &[]).is_err());
        assert!(core.uses_helper());
        assert!(!core.xray_alive());
        core.xray = None;
        core.tun = Some(Process::Helped(Helped::Tun));
        assert!(core.uses_helper());
        assert!(core.start_tun(std::path::Path::new(""), std::path::Path::new(""), &serde_json::json!({})).is_err());
        assert_eq!(core.tun_alive(), Some(false));
    }

    #[test]
    fn log_readers_get_only_new_lines() {
        let mut logs = LogBuf::default();
        for i in 0..5 {
            logs.push(format!("line {i}"));
        }
        let (lines, next) = logs.since(None, 2);
        assert_eq!((lines, next), (vec!["line 3".to_string(), "line 4".to_string()], 5));
        logs.push("line 5".into());
        assert_eq!(logs.since(Some(next), usize::MAX), (vec!["line 5".to_string()], 6));
        // Cleared lines are gone, but the numbering goes on.
        logs.clear();
        assert_eq!(logs.since(Some(6), usize::MAX), (vec![], 6));
        logs.push("line 6".into());
        assert_eq!(logs.since(Some(6), usize::MAX).0, vec!["line 6".to_string()]);
    }

    /// Mirrors what the window does with each page: append, then keep the newest `kept`.
    fn follow(view: &mut Vec<String>, cursor: &mut Option<u64>, logs: &LogBuf) {
        let page = logs.page(*cursor);
        view.extend(page.lines);
        let extra = view.len().saturating_sub(page.kept);
        view.drain(..extra);
        *cursor = Some(page.next);
    }

    #[test]
    fn a_following_reader_always_matches_the_log() {
        let mut logs = LogBuf::default();
        let (mut view, mut cursor) = (Vec::new(), None);
        for i in 0..3 { logs.push(format!("line {i}")); }
        follow(&mut view, &mut cursor, &logs);
        assert_eq!(view, logs.all());
        // Nothing new: an empty page that keeps what the reader has.
        assert_eq!(logs.page(cursor), LogPage { lines: vec![], next: 3, kept: 3 });
        // New lines past a smaller limit, some of which the reader never saw.
        logs.set_limit(2);
        for i in 3..7 { logs.push(format!("line {i}")); }
        follow(&mut view, &mut cursor, &logs);
        assert_eq!(view, logs.all());
        // A clear followed by new lines before the next read.
        logs.clear();
        logs.push("line 7".into());
        follow(&mut view, &mut cursor, &logs);
        assert_eq!(view, ["line 7"]);
        // A reader that starts fresh gets everything kept.
        assert_eq!(logs.page(None).lines, logs.all());
    }

    #[test]
    fn the_log_keeps_only_the_chosen_number_of_lines() {
        let mut logs = LogBuf::default();
        for i in 0..5 {
            logs.push(format!("line {i}"));
        }
        logs.set_limit(2);
        assert_eq!(logs.all(), ["line 3", "line 4"]);
        logs.push("line 5".into());
        assert_eq!(logs.all(), ["line 4", "line 5"]);
        // The numbering still counts every line.
        assert_eq!(logs.since(Some(5), usize::MAX), (vec!["line 5".to_string()], 6));
    }

    #[test]
    fn log_escapes_controls_and_keeps_normal_persian() {
        let mut logs = LogBuf::default();
        logs.push("آزمون\u{200c}ها\r\n\u{1b}\u{202e}".into());
        assert_eq!(logs.all(), [r"آزمون‌ها\r\n\u{1b}\u{202e}"]);
        logs.push("\u{202e}".repeat(super::MAX_LINE_LEN));
        let output = logs.all().pop().unwrap();
        assert!(output.ends_with('…'));
        assert!(output.len() <= super::MAX_LINE_LEN + '…'.len_utf8());
        assert!(!output.contains('\u{202e}'));
    }
}
