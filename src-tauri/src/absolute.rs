//! Absolute is an effective settings overlay, plus a recoverable Windows timezone lease.
//! It does not erase application caches or spoof a device's identity.
use crate::{
    probe::LocalProxy,
    store::{Mode, Settings},
    AppState,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

const ZONES: &str = include_str!("windows-time-zones.json");

fn zones() -> &'static std::collections::BTreeMap<String, String> {
    static MAP: std::sync::OnceLock<std::collections::BTreeMap<String, String>> = std::sync::OnceLock::new();
    MAP.get_or_init(|| serde_json::from_str(ZONES).expect("bundled CLDR mapping"))
}

pub fn windows_zone(iana: &str) -> Result<String, String> {
    zones().get(iana).cloned().ok_or_else(|| "Unknown IANA timezone. Use a name such as America/Toronto.".into())
}

pub fn effective(s: &Settings) -> Settings {
    let mut s = s.clone();
    if s.absolute_mode {
        s.mode = Mode::Tun;
        s.kill_switch = true;
        s.auto_reconnect = true;
        s.bypass_lan = false;
        s.iran_direct = false;
        s.split.enabled = false;
        s.strict_route = true;
        s.ipv6 = false;
        s.fragment = false;
        s.remote_dns = "https://1.1.1.1/dns-query".into();
        if !s.test_url.trim().to_ascii_lowercase().starts_with("https://") {
            s.test_url = Settings::default().test_url;
        }
    }
    s
}

pub fn validate_profile(p: &crate::parser::Profile) -> Result<(),String> {
    if p.uses_bridge() {
        return Err("This sing-box profile is available in ordinary VPN and proxy modes. Choose an Xray profile for Absolute.".into());
    }
    if !matches!(p.stream.security.as_str(), "" | "none" | "tls" | "reality") || p.insecure().is_some() {
        return Err("Absolute requires an encrypted connection with verified security. Choose TLS/REALITY or a supported encrypted protocol.".into());
    }
    if p.protocol == crate::parser::Protocol::Wireguard && !crate::parser::wireguard::full_ipv4(p) {
        return Err("Absolute requires a WireGuard interface with IPv4 and a full IPv4 AllowedIPs route.".into());
    }
    Ok(())
}

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    #[serde(skip)]
    pub guarded: bool,
    pub phase: String,
    pub timezone: Option<String>,
    pub exit_ip: Option<String>,
    pub location_blocked: bool,
    pub browser_location_policy: bool,
    pub error: Option<String>,
}

pub fn phase(state: &AppState, phase: &str, error: Option<String>) {
    let mut status = state.absolute.lock().unwrap();
    status.phase = phase.into();
    status.error = error;
    if phase == "off" {
        status.timezone = None;
        status.exit_ip = None;
        status.location_blocked = false;
        status.browser_location_policy = false;
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Backup {
    #[serde(default)]
    lease: String,
    id: String,
    dst_disabled: bool,
    auto_start: u32,
    auto_running: bool,
    location: Option<String>,
    /// Absent in recovery records written before policy enforcement.
    #[serde(default)]
    policies: Option<LocationPolicies>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct LocationPolicies {
    windows: Option<u32>,
    browsers: Option<BrowserLocationPolicies>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct BrowserLocationPolicies {
    chrome: Option<u32>,
    edge: Option<u32>,
}

impl Backup {
    #[cfg_attr(not(windows), allow(dead_code))]
    fn same_settings(&self, other: &Self) -> bool {
        self.id == other.id && self.dst_disabled == other.dst_disabled && self.auto_start == other.auto_start
            && self.location == other.location
            && other.policies.as_ref().is_none_or(|saved| self.policies.as_ref().is_some_and(|now|
                now.windows == saved.windows && saved.browsers.as_ref().is_none_or(|b| now.browsers.as_ref() == Some(b))))
    }

    fn location_protected(&self, browsers: bool) -> bool {
        self.location.as_deref() == Some("Deny")
            && self.auto_start == 4 && !self.auto_running
            && self.policies.as_ref().is_some_and(|p| p.windows == Some(1)
                && (!browsers || p.browsers.as_ref().is_some_and(|b| b.chrome == Some(2) && b.edge == Some(2))))
    }
}

trait System {
    fn read(&self) -> Result<Backup, String>;
    fn apply_timezone(&self, windows_id: &str) -> Result<(), String>;
    fn restore(&self, backup: &Backup) -> Result<(), String>;
    fn create_backup(&self, path: &Path) -> Result<std::fs::File, String> {
        std::fs::OpenOptions::new().write(true).create_new(true).open(path).map_err(|e| e.to_string())
    }
}

pub fn marker(state: &AppState) -> std::path::PathBuf {
    state.paths.data.join("absolute-backup.json")
}

fn save_backup(path: &Path, system: &impl System, lease: &str, browsers: bool) -> Result<(), String> {
    use std::io::Write;
    if path.exists() {
        // Never replace the original timezone on reconnect or a server switch.
        read_backup(path)?;
        return Ok(());
    }
    let mut backup = system.read()?;
    backup.lease = lease.into();
    if !browsers {
        if let Some(policies) = &mut backup.policies { policies.browsers = None; }
    }
    let data = serde_json::to_vec(&backup).map_err(|e| e.to_string())?;
    let temp = path.with_file_name(format!("absolute-{lease}.tmp"));
    let result = (|| {
        let mut file = system.create_backup(&temp)?;
        file.write_all(&data).and_then(|_| file.sync_all()).map_err(|e| e.to_string())?;
        drop(file);
        std::fs::rename(&temp, path).map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

fn read_backup(path: &Path) -> Result<Backup, String> {
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    if bytes.len() > 4096 {
        return Err("Absolute recovery record is too large.".into());
    }
    let b: Backup = serde_json::from_slice(&bytes).map_err(|_| "Invalid Absolute recovery record")?;
    if b.lease.len() != 16
        || !b.lease.bytes().all(|b| b.is_ascii_hexdigit())
        || !zones().values().any(|id| id == &b.id)
        || b.auto_start > 4
        || b.location.as_deref().is_some_and(|s| !matches!(s, "Allow" | "Deny"))
    {
        return Err("Invalid Absolute recovery settings.".into());
    }
    Ok(b)
}

fn restore_with(path: &Path, system: &impl System) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    let backup = read_backup(path)?;
    system.restore(&backup)?;
    // Retain the record on every failed or partial restore so it can be retried.
    std::fs::remove_file(path).map_err(|e| format!("Timezone restored, but recovery record could not be removed: {e}"))
}

fn ensure_backup(state: &AppState, browsers: bool) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("Absolute mode needs Windows.".into());
    }
    crate::platform::elevate()?;
    let path = marker(state);
    let existed = path.exists();
    let lease = if existed { read_backup(&path)?.lease } else { crate::new_id() };
    let alive = state.absolute_guard.lock().unwrap().as_mut().is_some_and(|child| matches!(child.try_wait(), Ok(None)));
    if !state.absolute.lock().unwrap().guarded || !alive {
        let child = native::guard(&path, &lease)?;
        *state.absolute_guard.lock().unwrap() = Some(child);
        let mut status = state.absolute.lock().unwrap();
        status.guarded = true;
    }
    // Snapshot only after taking the machine-wide lease, never another session's timezone.
    if let Err(e) = save_backup(&path, &Native, &lease, browsers) {
        if let Some(mut child) = state.absolute_guard.lock().unwrap().take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        state.absolute.lock().unwrap().guarded = false;
        return Err(e);
    }
    Ok(())
}

pub fn arm(state: &AppState, settings: &Settings) -> Result<(), String> {
    ensure_backup(state, settings.absolute_browser_location)?;
    let policies = read_backup(&marker(state))?.policies.ok_or(
        "Restore the previous Absolute settings before enabling location policies.",
    )?;
    let browsers = policies.browsers.is_some();
    if browsers != settings.absolute_browser_location {
        return Err("Turn off Absolute before changing its browser location protection.".into());
    }
    {
        let mut status = state.absolute.lock().unwrap();
        status.location_blocked = false;
        status.browser_location_policy = false;
    }
    Native.block_location(browsers)?;
    phase(state, "armed", None);
    let mut status = state.absolute.lock().unwrap();
    status.location_blocked = true;
    status.browser_location_policy = browsers;
    Ok(())
}

pub fn restore(path: &Path) -> Result<(), String> {
    restore_with(path, &Native)
}

pub fn recover(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    // Acquire the machine-wide timezone lease before touching a leftover record.
    let mut guard = native::guard(path, &read_backup(path)?.lease)?;
    let result = restore(path);
    // Recovery is complete (or has reported its failure); do not strand its lease while
    // the main app starts a fresh guard or offers a retry. Its parent is still alive here.
    let _ = guard.kill();
    let _ = guard.wait();
    result
}

pub fn restore_owned(state: &AppState) -> Result<(), String> {
    let path = marker(state);
    if path.exists() {
        ensure_backup(state, false)?;
    }
    restore(&path)?;
    state.absolute.lock().unwrap().guarded = false;
    Ok(())
}

#[derive(Debug)]
struct Destination {
    ip: String,
    timezone: String,
}

fn destination(v: &serde_json::Value, manual: &str) -> Result<Destination, String> {
    let ip = v["ip"]
        .as_str()
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        .filter(|ip| crate::netinfo::is_public(*ip))
        .ok_or("The exit lookup did not return a public IP.")?;
    let timezone = if manual.is_empty() {
        v["timezone"].as_str().ok_or("The exit lookup did not return a timezone.")?
    } else {
        manual
    };
    windows_zone(timezone)?;
    Ok(Destination { ip: ip.to_string(), timezone: timezone.into() })
}

async fn lookup(proxy: &LocalProxy, manual: &str) -> Result<Destination, String> {
    let client = reqwest::Client::builder()
        .user_agent(concat!("Phi2ray/", env!("CARGO_PKG_VERSION")))
        .no_proxy()
        .proxy(proxy.for_reqwest()?)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .map_err(|_| "Could not create protected timezone lookup")?;
    async fn body(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
        let mut response = client.get(url).send().await.map_err(|_| "Timezone lookup through the VPN failed.")?;
        if !response.status().is_success() {
            return Err("Timezone provider did not return a successful response.".into());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| "Incomplete timezone response")? {
            if bytes.len() + chunk.len() > 64 * 1024 {
                return Err("Timezone response is too large.".into());
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }
    // A fresh connection's first requests can fail while the transport warms up (XHTTP and CDN
    // fronts especially), so each lookup gets three tries before Absolute gives up.
    async fn retried(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
        let mut last = Err("Timezone lookup through the VPN failed.".to_string());
        for attempt in 0..3 {
            if attempt > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            }
            last = body(client, url).await;
            if last.is_ok() { break; }
        }
        last
    }
    // Query a literal IPv4 destination so the result matches IPv4-only user traffic.
    let trace = retried(&client, "https://1.1.1.1/cdn-cgi/trace").await?;
    let trace = std::str::from_utf8(&trace).map_err(|_| "Invalid protected IP response")?;
    let ip = trace
        .lines()
        .find_map(|l| l.strip_prefix("ip="))
        .and_then(|s| s.trim().parse::<std::net::Ipv4Addr>().ok())
        .filter(|ip| crate::netinfo::is_public((*ip).into()))
        .ok_or("The protected IPv4 exit could not be verified")?;
    if !manual.is_empty() {
        return destination(&serde_json::json!({"ip":ip.to_string()}), manual);
    }
    let automatic: Result<Destination, String> = async {
        let bytes = retried(&client, &format!("https://ipapi.co/{ip}/json/")).await?;
        let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| "Invalid timezone response")?;
        if value["ip"].as_str().and_then(|s| s.parse::<std::net::Ipv4Addr>().ok()) != Some(ip) {
            return Err("Timezone lookup IP does not match the protected exit".into());
        }
        destination(&value, "")
    }.await;
    automatic.map_err(|err| format!(
        "Could not detect the exit timezone. Choose it manually in Settings → Protection → Absolute, then reconnect. ({err})"
    ))
}

pub fn prepare(state: &AppState, proxy: &LocalProxy, settings: &Settings) -> Result<(), String> {
    phase(state, "preparing", None);
    let result: Result<(), String> = (|| {
        if !marker(state).exists() {
            return Err("Absolute recovery record is missing. Disable and enable Absolute again.".into());
        }
        let dest = tauri::async_runtime::block_on(lookup(proxy, &settings.absolute_timezone))?;
        Native.apply_timezone(&windows_zone(&dest.timezone)?)?;
        let mut status = state.absolute.lock().unwrap();
        status.timezone = Some(dest.timezone);
        status.exit_ip = Some(dest.ip);
        Ok(())
    })();
    if let Err(e) = &result {
        phase(state, "error", Some(e.clone()));
    }
    result
}

pub fn verify_location(state: &AppState, settings: &Settings) -> Result<(), String> {
    let verified = Native.read().is_ok_and(|current| current.location_protected(settings.absolute_browser_location));
    let mut status = state.absolute.lock().unwrap();
    status.location_blocked = verified;
    status.browser_location_policy = verified && settings.absolute_browser_location;
    if verified { Ok(()) } else { Err("Windows location protection could not be verified.".into()) }
}

/// A failed periodic verification must close the data path before recovery is attempted.
pub fn verify(state: &AppState, proxy: &LocalProxy, settings: &Settings) -> Result<String, String> {
    if !state.absolute_guard.lock().unwrap().as_mut().is_some_and(|child| matches!(child.try_wait(), Ok(None))) {
        return Err("Timezone recovery guard stopped; rebuilding protection.".into());
    }
    let current = Native.read()?;
    if !current.location_protected(settings.absolute_browser_location) {
        return Err("Location protection changed; revalidating Absolute.".into());
    }
    let dest = tauri::async_runtime::block_on(lookup(proxy, &settings.absolute_timezone))?;
    let status = state.absolute.lock().unwrap().clone();
    if status.timezone.as_deref() != Some(&dest.timezone) {
        return Err("VPN exit timezone changed; revalidating protection.".into());
    }
    if current.id != windows_zone(&dest.timezone)?
        || current.dst_disabled
    {
        return Err("Windows protection settings changed; revalidating Absolute.".into());
    }
    Ok(dest.ip)
}

struct Native;

/// Runs one of Phi2ray's fixed scripts in Windows PowerShell with a clean environment.
#[cfg(all(windows, feature = "embed-cores"))]
pub(crate) use native::powershell;

#[cfg(windows)]
pub(crate) mod native {
    use super::*;
    use std::io::{BufRead, Write};
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};
    // Fixed scripts; data is read as JSON on stdin and is never interpolated into code.
    const REGISTRY: &str = r#"
$locationConsent='SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'
$locationPolicy='SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors'
$chromePolicy='SOFTWARE\Policies\Google\Chrome'
$edgePolicy='SOFTWARE\Policies\Microsoft\Edge'
function Read-RegistryValue($path,$name,[Microsoft.Win32.RegistryValueKind]$kind){
    $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path,$false)
    if($null -eq $key){return $null}
    try{
        $value=$key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if($null -eq $value){return $null}
        if($key.GetValueKind($name) -ne $kind){throw "Unexpected registry value type for $path\$name. Expected $kind."}
        return $value
    }finally{$key.Dispose()}
}
function Write-RegistryValue($path,$name,$value,[Microsoft.Win32.RegistryValueKind]$kind){
    if($null -eq $value){
        $key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path,$true)
        if($null -eq $key){return}
        try{$key.DeleteValue($name,$false)}finally{$key.Dispose()}
    }else{
        $key=[Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($path)
        try{$key.SetValue($name,$value,$kind)}finally{$key.Dispose()}
    }
}
"#;
    const READ: &str = r#"
$z=Get-TimeZone
$r=Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation'
$a=Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\tzautoupdate'
$l=Read-RegistryValue $locationConsent Value String
$w=Read-RegistryValue $locationPolicy DisableLocation DWord
$c=Read-RegistryValue $chromePolicy DefaultGeolocationSetting DWord
$e=Read-RegistryValue $edgePolicy DefaultGeolocationSetting DWord
@{id=$z.Id;dstDisabled=[bool]$r.DynamicDaylightTimeDisabled;autoStart=[uint32]$a.Start;autoRunning=((Get-Service tzautoupdate).Status -eq 'Running');location=$l;
  policies=@{windows=$w;browsers=@{chrome=$c;edge=$e}}}|ConvertTo-Json -Compress -Depth 4
"#;
    const BLOCK_LOCATION: &str = r#"
$d=[Console]::In.ReadToEnd()|ConvertFrom-Json
Write-RegistryValue $locationPolicy DisableLocation 1 DWord
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\tzautoupdate' Start 4
Stop-Service tzautoupdate -ErrorAction Stop
Write-RegistryValue $locationConsent Value 'Deny' String
if($d.browsers){
    Write-RegistryValue $chromePolicy DefaultGeolocationSetting 2 DWord
    Write-RegistryValue $edgePolicy DefaultGeolocationSetting 2 DWord
}
"#;
    const APPLY_TIMEZONE: &str = r#"
$d=[Console]::In.ReadToEnd()|ConvertFrom-Json
[void][TimeZoneInfo]::FindSystemTimeZoneById($d.id)
$o=& ([IO.Path]::Combine([Environment]::GetFolderPath('System'),'tzutil.exe')) /s $d.id 2>&1
if($LASTEXITCODE -ne 0){throw "Timezone update failed (tzutil $LASTEXITCODE): $o"}
if((Get-TimeZone).Id -ne $d.id){throw 'Timezone verification failed'}
"#;
    const RESTORE: &str = r#"
$d=[Console]::In.ReadToEnd()|ConvertFrom-Json
[void][TimeZoneInfo]::FindSystemTimeZoneById($d.id)
Stop-Service tzautoupdate -ErrorAction Stop
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\tzautoupdate' Start 4
$id=$d.id
if($d.dstDisabled){$id+='_dstoff'}
$o=& ([IO.Path]::Combine([Environment]::GetFolderPath('System'),'tzutil.exe')) /s $id 2>&1
if($LASTEXITCODE -ne 0){throw "Timezone restore failed (tzutil $LASTEXITCODE): $o"}
if((Get-TimeZone).Id -ne $d.id){throw 'Timezone restore verification failed'}
Write-RegistryValue $locationConsent Value $d.location String
if($null -ne $d.policies){
    Write-RegistryValue $locationPolicy DisableLocation $d.policies.windows DWord
    if($null -ne $d.policies.browsers){
        Write-RegistryValue $chromePolicy DefaultGeolocationSetting $d.policies.browsers.chrome DWord
        Write-RegistryValue $edgePolicy DefaultGeolocationSetting $d.policies.browsers.edge DWord
    }
}
if($d.autoRunning){
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\tzautoupdate' Start 3
    Start-Service tzautoupdate -ErrorAction Stop
}
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\tzautoupdate' Start $d.autoStart
"#;

    /// The script's own message, without the CLIXML records PowerShell may add to stderr.
    pub(super) fn script_error(stderr: &str) -> String {
        let text: Vec<&str> = stderr
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("#< CLIXML") && !line.starts_with('<'))
            .collect();
        let text = text.join(" ");
        if text.is_empty() { "no details".into() } else { text.chars().take(300).collect() }
    }

    #[derive(Debug, PartialEq)]
    pub(crate) enum ScriptError {
        Start(String),
        TimedOut,
        /// The script's own message.
        Failed(String),
    }

    /// `run_script` with the messages Absolute shows.
    pub(crate) fn powershell(script: &str, input: &str) -> Result<String, String> {
        run_script(script, input).map_err(|e| match e {
            ScriptError::Start(e) => format!("Windows timezone control could not start: {e}"),
            ScriptError::TimedOut => "Windows timezone control timed out. Recovery record retained.".into(),
            ScriptError::Failed(e) => format!("Windows protection update failed: {e}"),
        })
    }

    /// Runs a fixed script in Windows' own PowerShell, without a window.
    pub(crate) fn run_script(script: &str, input: &str) -> Result<String, ScriptError> {
        use base64::Engine;
        // No progress records: with stderr redirected PowerShell would write them there as CLIXML
        // ("Preparing modules for first use"), burying the real error message.
        let script = format!("$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false);try{{{REGISTRY}{script}}}catch{{[Console]::Error.WriteLine($_.Exception.Message);exit 1}}");
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(script.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>());
        use std::os::windows::ffi::OsStringExt;
        let mut buffer = vec![0u16; 32768];
        let n = unsafe {
            windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32)
        } as usize;
        if n == 0 || n >= buffer.len() {
            return Err(ScriptError::Start("Windows system directory unavailable".into()));
        }
        let system = std::path::PathBuf::from(std::ffi::OsString::from_wide(&buffer[..n]));
        let executable = system.join("WindowsPowerShell/v1.0/powershell.exe");
        let mut command = Command::new(executable);
        // Without COR_PROFILER and similar, which would load code into this elevated shell.
        crate::platform::clean_child_environment(&mut command);
        let mut child = command
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
            .env("PSModulePath", system.join("WindowsPowerShell/v1.0/Modules"))
            .creation_flags(crate::xray::CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| ScriptError::Start(e.to_string()))?;
        if let Err(e) = crate::platform::bind_to_app(child.as_raw_handle()) {
            let _ = child.kill();
            return Err(ScriptError::Start(e));
        }
        child.stdin.take().unwrap().write_all(input.as_bytes()).map_err(|e| ScriptError::Failed(e.to_string()))?;
        let deadline = Instant::now() + Duration::from_secs(25);
        loop {
            if child.try_wait().map_err(|e| ScriptError::Failed(e.to_string()))?.is_some() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ScriptError::TimedOut);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let output = child.wait_with_output().map_err(|e| ScriptError::Failed(e.to_string()))?;
        if !output.status.success() {
            return Err(ScriptError::Failed(script_error(&String::from_utf8_lossy(&output.stderr))));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim_start_matches('\u{feff}').trim().into())
    }

    impl Native {
        pub(super) fn block_location(&self, browsers: bool) -> Result<(), String> {
            if !self.read()?.location_protected(browsers) {
                powershell(BLOCK_LOCATION, &serde_json::json!({"browsers": browsers}).to_string())?;
                if !self.read()?.location_protected(browsers) {
                    return Err("Windows location protection could not be verified.".into());
                }
            }
            Ok(())
        }
    }

    impl System for Native {
        fn create_backup(&self, path: &Path) -> Result<std::fs::File, String> {
            use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
            use windows_sys::Win32::{
                Foundation::{LocalFree, INVALID_HANDLE_VALUE},
                Security::{
                    Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
                    SECURITY_ATTRIBUTES,
                },
                Storage::FileSystem::{
                    CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                    FILE_SHARE_READ,
                },
            };
            // Secure the original timezone before writing any bytes; ordinary apps cannot read it.
            let sddl: Vec<u16> = "O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)".encode_utf16().chain(Some(0)).collect();
            let mut descriptor = std::ptr::null_mut();
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    std::ptr::null_mut(),
                )
            } == 0
            {
                return Err("Could not secure the timezone recovery record".into());
            }
            let attributes = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    FILE_GENERIC_WRITE | FILE_GENERIC_READ,
                    FILE_SHARE_READ,
                    &attributes,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL,
                    std::ptr::null_mut(),
                )
            };
            let error = std::io::Error::last_os_error();
            unsafe {
                LocalFree(descriptor);
            }
            if handle == INVALID_HANDLE_VALUE {
                return Err(format!("Could not create protected timezone backup: {error}"));
            }
            Ok(unsafe { std::fs::File::from_raw_handle(handle) })
        }
        fn read(&self) -> Result<Backup, String> {
            let snapshot = powershell(READ, "").map_err(|e| format!("Could not read Windows protection settings: {e}"))?;
            serde_json::from_str(&snapshot).map_err(|e| format!(
                "Invalid Windows protection snapshot at line {}, column {}.", e.line(), e.column(),
            ))
        }
        fn apply_timezone(&self, id: &str) -> Result<(), String> {
            powershell(APPLY_TIMEZONE, &serde_json::json!({"id": id}).to_string())?;
            let now = self.read()?;
            if now.id != id
                || now.dst_disabled
            {
                return Err("Windows protection verification failed.".into());
            }
            Ok(())
        }
        fn restore(&self, b: &Backup) -> Result<(), String> {
            let before = self.read()?;
            if before.same_settings(b) && before.auto_running == b.auto_running {
                return Ok(());
            }
            powershell(RESTORE, &serde_json::to_string(b).map_err(|e| e.to_string())?)?;
            let now = self.read()?;
            // Windows may immediately idle or trigger this service again; verify its saved
            // startup configuration, not a transient running state after Start-Service.
            if !now.same_settings(b) {
                return Err("Windows settings were not fully restored. Recovery record retained.".into());
            }
            Ok(())
        }
    }

    pub fn guard(path: &Path, lease: &str) -> Result<Child, String> {
        let mut command = Command::new(crate::platform::own_exe()?);
        crate::platform::clean_child_environment(&mut command);
        let mut child = command
            .arg("--absolute-watchdog")
            .arg(std::process::id().to_string())
            .arg(path)
            .arg(lease)
            .creation_flags(crate::xray::CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Could not start timezone recovery guard: {e}"))?;
        // The guard opens its parent process before acknowledging readiness.
        let stdout = child.stdout.take().ok_or("Recovery guard has no handshake")?;
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = std::io::BufReader::new(stdout).read_line(&mut line);
            let _ = tx.send(line);
        });
        if rx.recv_timeout(Duration::from_secs(8)).ok().as_deref() != Some("ready\n") {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Timezone recovery guard did not start.".into());
        }
        Ok(child)
    }

    pub fn watchdog(parent: u32, path: &Path, lease: &str) -> Result<(), String> {
        use windows_sys::Win32::{
            Foundation::CloseHandle,
            System::Threading::{CreateMutexW, OpenProcess, ReleaseMutex, WaitForSingleObject, PROCESS_SYNCHRONIZE},
        };
        // Only the same protected data folder the main executable uses is accepted.
        let base = crate::cores::target_dir()
            .and_then(Result::ok)
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .ok_or("Recovery guard requires an embedded Windows release")?;
        let expected =
            crate::admin_data_dir(&base)?.join("absolute-backup.json");
        if path != expected || parent == std::process::id() {
            return Err("Invalid recovery guard arguments".into());
        }
        if lease.len() != 16 || !lease.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid recovery lease".into());
        }
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, parent) };
        if handle.is_null() {
            return Err("Could not monitor timezone owner".into());
        }
        let name: Vec<u16> = "Global\\Phi2rayAbsoluteTimezone".encode_utf16().chain(Some(0)).collect();
        let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if mutex.is_null() {
            unsafe {
                CloseHandle(handle);
            }
            return Err("Could not acquire global timezone lease".into());
        }
        let wait = unsafe { WaitForSingleObject(mutex, 5000) };
        if wait != 0 && wait != 0x80 {
            unsafe {
                CloseHandle(mutex);
                CloseHandle(handle);
            }
            return Err("Another Absolute session owns the system timezone".into());
        }
        let result = (|| {
            if path.exists() && read_backup(path)?.lease != lease {
                return Err("Recovery lease changed".into());
            }
            println!("ready");
            std::io::stdout().flush().map_err(|e| e.to_string())?;
            let deadline = Instant::now() + Duration::from_secs(40);
            let backup = loop {
                if let Ok(backup) = read_backup(path) {
                    if backup.lease != lease {
                        return Ok(());
                    }
                    break backup;
                }
                if unsafe { WaitForSingleObject(handle, 100) } == 0 {
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    return Err("Recovery snapshot was not published".into());
                }
            };
            loop {
                if !path.exists() || read_backup(path).is_ok_and(|b| b.lease != lease) {
                    return Ok(());
                }
                let result = unsafe { WaitForSingleObject(handle, 1000) };
                if result == 0 {
                    break;
                }
                if result != 258 {
                    return Err("Could not monitor Absolute owner".into());
                }
            }
            std::thread::sleep(Duration::from_millis(500));
            for _ in 0..5 {
                if !path.exists() || read_backup(path).is_ok_and(|b| b.lease != lease) {
                    return Ok(());
                }
                // Keep the original in memory as well, in case the on-disk record was damaged.
                if Native.restore(&backup).is_ok() {
                    if std::fs::remove_file(path).is_ok() {
                        return Ok(());
                    }
                }
                std::thread::sleep(Duration::from_secs(2));
            }
            Err("Recovery will be retried on next launch".into())
        })();
        unsafe {
            ReleaseMutex(mutex);
            CloseHandle(mutex);
            CloseHandle(handle);
        }
        result
    }
}

#[cfg(not(windows))]
mod native {
    use super::*;
    impl Native {
        pub(super) fn block_location(&self, _: bool) -> Result<(), String> {
            Err("Windows only".into())
        }
    }
    impl System for Native {
        fn read(&self) -> Result<Backup, String> {
            Err("Windows only".into())
        }
        fn apply_timezone(&self, _: &str) -> Result<(), String> {
            Err("Windows only".into())
        }
        fn restore(&self, _: &Backup) -> Result<(), String> {
            Err("Windows only".into())
        }
    }
    pub fn guard(_: &Path, _: &str) -> Result<std::process::Child, String> {
        Err("Windows only".into())
    }
    pub fn watchdog(_: u32, _: &Path, _: &str) -> Result<(), String> {
        Err("Windows only".into())
    }
}

pub fn watchdog_entry() -> bool {
    let args: Vec<_> = std::env::args_os().collect();
    if args.get(1).is_none_or(|s| s != "--absolute-watchdog") {
        return false;
    }
    if let (Some(pid), Some(path), Some(lease)) = (
        args.get(2).and_then(|s| s.to_str()).and_then(|s| s.parse().ok()),
        args.get(3),
        args.get(4).and_then(|s| s.to_str()),
    ) {
        let _ = native::watchdog(pid, Path::new(path), lease);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// Whether this run may change the machine's Windows settings: only on a GitHub-hosted runner
    /// (a throwaway VM) that the workflow marked for it. Asking for it anywhere else stops the
    /// test before it reads, let alone changes, anything.
    #[cfg(windows)]
    fn destructive_ci_allowed() -> bool {
        if std::env::var("PHI2RAY_DESTRUCTIVE_CI").as_deref() != Ok("1") {
            return false;
        }
        let hosted = std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
            && std::env::var("RUNNER_ENVIRONMENT").as_deref() == Ok("github-hosted");
        assert!(hosted, "PHI2RAY_DESTRUCTIVE_CI is only for GitHub-hosted runners; nothing was changed.");
        true
    }

    /// The whole Windows side of Absolute, as the app runs it: snapshot, location block, timezone
    /// change, then restoration to exactly the snapshot. It changes the machine, so it is ignored
    /// by plain `cargo test` and only runs on a GitHub-hosted runner (see `destructive_ci_allowed`
    /// and the Windows check workflow). No network, firewall or core is involved.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn ci_absolute_applies_and_restores_windows_settings() {
        if !destructive_ci_allowed() {
            eprintln!("Skipped: this test only runs on a GitHub-hosted runner with PHI2RAY_DESTRUCTIVE_CI=1.");
            return;
        }
        let original = Native.read().expect("read the runner's settings");
        let target = if original.id == "Tokyo Standard Time" { "W. Europe Standard Time" } else { "Tokyo Standard Time" };
        let dir = std::env::temp_dir().join(format!("phi2ray-absolute-ci-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let record = dir.join("absolute-backup.json");

        let applied = (|| -> Result<(), String> {
            save_backup(&record, &Native, "0123456789abcdef", true)?;
            Native.block_location(true)?;
            let blocked = Native.read()?;
            if !blocked.location_protected(true) {
                return Err("location protection was not applied".into());
            }
            Native.apply_timezone(target)?;
            let changed = Native.read()?;
            if changed.id != target || changed.dst_disabled {
                return Err(format!("timezone is {}, expected {target}", changed.id));
            }
            Ok(())
        })();
        // Restoration runs whatever happened above, as the app's recovery does.
        let restored = restore_with(&record, &Native);
        let now = Native.read().expect("read the runner's settings again");
        let record_left = record.exists();
        let _ = std::fs::remove_dir_all(&dir);

        applied.expect("Absolute's Windows settings could not be applied");
        restored.expect("Absolute's Windows settings could not be restored");
        assert!(now.same_settings(&original), "not restored: before {original:?}, after {now:?}");
        assert!(!record_left, "a restored record must be removed");
    }

    #[cfg(windows)]
    #[test]
    fn script_errors_drop_powershell_progress_records() {
        let stderr = "#< CLIXML
Timezone update failed (tzutil 1): boom
<Objs Version=\"1.1.0.1\"><Obj S=\"progress\">Preparing modules</Obj></Objs>
";
        assert_eq!(native::script_error(stderr), "Timezone update failed (tzutil 1): boom");
        assert_eq!(native::script_error(""), "no details");
    }

    /// The protection scripts run in PowerShell with the cleaned environment. Read-only: it
    /// only asks for the current timezone, which loads the same module the scripts use.
    #[cfg(windows)]
    #[test]
    fn powershell_runs_with_the_clean_environment() {
        let out = native::powershell("Get-TimeZone | Out-Null; Write-Output 'ok'", "");
        assert_eq!(out.as_deref().map(str::trim), Ok("ok"), "{out:?}");
    }

    struct Fake {
        fail: Cell<bool>,
        reads: Cell<u32>,
        restores: Cell<u32>,
    }
    impl System for Fake {
        fn read(&self) -> Result<Backup, String> {
            self.reads.set(self.reads.get() + 1);
            Ok(Backup {
                lease: String::new(),
                id: "Iran Standard Time".into(),
                dst_disabled: true,
                auto_start: 3,
                auto_running: true,
                location: Some("Allow".into()),
                policies: Some(LocationPolicies {
                    windows: None,
                    browsers: Some(BrowserLocationPolicies { chrome: Some(3), edge: None }),
                }),
            })
        }
        fn apply_timezone(&self, _: &str) -> Result<(), String> {
            panic!("not used")
        }
        fn restore(&self, b: &Backup) -> Result<(), String> {
            assert_eq!(b.id, "Iran Standard Time");
            self.restores.set(self.restores.get() + 1);
            if self.fail.get() {
                Err("simulated partial failure".into())
            } else {
                Ok(())
            }
        }
    }
    #[test]
    fn original_backup_survives_reconnect_and_failed_restoration() {
        let dir = std::env::temp_dir().join(format!("phi2ray-absolute-test-{}", crate::new_id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("backup.json");
        let fake = Fake { fail: Cell::new(true), reads: Cell::new(0), restores: Cell::new(0) };
        save_backup(&path, &fake, "1234567890abcdef", false).unwrap();
        save_backup(&path, &fake, "fedcba0987654321", true).unwrap();
        assert_eq!(fake.reads.get(), 1);
        assert!(read_backup(&path).unwrap().policies.unwrap().browsers.is_none());
        assert!(restore_with(&path, &fake).is_err());
        assert!(path.exists());
        fake.fail.set(false);
        restore_with(&path, &fake).unwrap();
        assert!(!path.exists());
        restore_with(&path, &fake).unwrap();
        assert_eq!(fake.restores.get(), 2);
        std::fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn restoration_checks_settings_without_failing_on_service_idle() {
        let fake = Fake { fail: Cell::new(false), reads: Cell::new(0), restores: Cell::new(0) };
        let original = fake.read().unwrap();
        let mut current = original.clone();
        current.auto_running = !current.auto_running;
        assert!(current.same_settings(&original));
        current.location = Some("Deny".into());
        assert!(!current.same_settings(&original));
        current = original.clone();
        current.id = "UTC".into();
        assert!(!current.same_settings(&original));
        current = original.clone();
        current.dst_disabled = !current.dst_disabled;
        assert!(!current.same_settings(&original));
    }

    #[test]
    fn location_snapshot_preserves_missing_and_existing_registry_values() {
        let json = r#"{
            "id":"UTC","dstDisabled":false,"autoStart":3,"autoRunning":false,"location":null,
            "policies":{"windows":null,"browsers":{"chrome":2,"edge":null}}
        }"#;
        let original: Backup = serde_json::from_str(json).unwrap();
        assert_eq!(original.location, None);
        let policies = original.policies.as_ref().unwrap();
        assert_eq!(policies.windows, None);
        assert_eq!(policies.browsers, Some(BrowserLocationPolicies { chrome: Some(2), edge: None }));
        let restored: Backup = serde_json::from_str(&serde_json::to_string(&original).unwrap()).unwrap();
        assert!(restored.same_settings(&original));
        assert!(serde_json::from_str::<Backup>(&json.replace("\"windows\":null", "\"windows\":{}")).is_err());
    }

    #[test]
    fn absolute_checks_nested_xhttp_transport_without_breaking_ordinary_imports() {
        let mut p = crate::parser::parse_link("vless://test@proxy.example:443?security=tls&type=xhttp").unwrap();
        p.stream.options = Some(serde_json::json!({
            "network": "xhttp", "security": "tls", "xhttpSettings": {"extra": {
                "downloadSettings": {"network": "xhttp", "security": "tls", "xhttpSettings": {
                    "downloadSettings": {"network": "xhttp", "security": "none"}
                }}
            }}
        }));
        assert_eq!(p.insecure(), Some("unencrypted"));
        assert!(validate_profile(&p).is_err());
        p.stream.options.as_mut().unwrap()["xhttpSettings"]["extra"]["downloadSettings"]
            ["xhttpSettings"]["downloadSettings"]["security"] = serde_json::json!("reality");
        assert_eq!(p.insecure(), None);
        assert!(validate_profile(&p).is_ok());
    }

    #[test]
    fn location_protection_requires_all_requested_policies() {
        let fake = Fake { fail: Cell::new(false), reads: Cell::new(0), restores: Cell::new(0) };
        let mut current = fake.read().unwrap();
        let mut legacy = current.clone();
        legacy.policies = None;
        current.policies.as_mut().unwrap().windows = Some(1);
        assert!(current.same_settings(&legacy), "old backups must ignore new policies");
        assert!(!current.location_protected(false));
        current.location = Some("Deny".into());
        current.auto_start = 4;
        current.auto_running = false;
        assert!(current.location_protected(false));
        assert!(!current.location_protected(true));
        current.policies.as_mut().unwrap().browsers = Some(BrowserLocationPolicies { chrome: Some(2), edge: Some(2) });
        assert!(current.location_protected(true));
    }
    #[test]
    fn overlay_preserves_user_settings_and_disables_direct_paths() {
        let s = Settings {
            absolute_mode: true,
            mode: Mode::Manual,
            kill_switch: false,
            iran_direct: true,
            ipv6: true,
            ..Settings::default()
        };
        let original = serde_json::to_string(&s).unwrap();
        let e = effective(&s);
        assert!(e.kill_switch && e.strict_route && e.auto_reconnect);
        assert_eq!(e.mode, Mode::Tun);
        assert!(!e.bypass_lan && !e.iran_direct && !e.ipv6 && !e.split.enabled);
        assert_eq!(serde_json::to_string(&s).unwrap(), original);
    }
    #[test]
    fn locations_require_a_real_zone_and_public_exit() {
        assert_eq!(windows_zone("America/Toronto").unwrap(), "Eastern Standard Time");
        assert_eq!(windows_zone("America/Vancouver").unwrap(), "Pacific Standard Time");
        assert_eq!(windows_zone("Asia/Kolkata").unwrap(), "India Standard Time");
        assert_eq!(windows_zone("Europe/Kyiv").unwrap(), "FLE Standard Time");
        assert_eq!(windows_zone("UTC").unwrap(), "UTC");
        assert!(destination(&serde_json::json!({"ip":"1.1.1.1","country":"CA"}), "").is_err());
        assert!(destination(&serde_json::json!({"ip":"127.0.0.1","timezone":"America/Toronto"}), "").is_err());
        assert!(destination(&serde_json::json!({"ip":"1.1.1.1","timezone":"bad"}), "").is_err());
        assert_eq!(
            destination(&serde_json::json!({"ip":"1.1.1.1"}), "America/Toronto").unwrap().timezone,
            "America/Toronto"
        );
    }

    #[test]
    fn absolute_requires_encryption_but_accepts_native_vless_encryption() {
        let plain = crate::parser::parse_link("vless://id@example.invalid:443?security=none").unwrap();
        assert!(validate_profile(&plain).is_err());
        let secure = crate::parser::parse_link("trojan://password@example.invalid:443").unwrap();
        assert!(validate_profile(&secure).is_ok());
        let mut unverified = secure;
        unverified.stream.allow_insecure = true;
        assert!(validate_profile(&unverified).is_err());
        let native = crate::parser::custom::tests::sample(false);
        let profile = crate::parser::parse_many(&native.to_string()).profiles.remove(0);
        assert!(validate_profile(&profile).is_ok());
    }
}
