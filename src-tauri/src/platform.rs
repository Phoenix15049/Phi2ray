//! What differs between systems: tying child processes to the app's lifetime, administrator
//! rights, and the list of running apps for split tunnelling. Linux lives in `platform_linux.rs`.

/// A running program, offered when adding apps to the split tunnel.
#[derive(serde::Serialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RunningApp {
    pub name: String,
    pub path: String,
}

#[cfg(windows)]
mod imp {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;

    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_INSUFFICIENT_BUFFER, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TokenUser, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    /// The job handle, stored as usize because raw handles are not Send/Sync.
    static JOB: OnceLock<usize> = OnceLock::new();

    /// The job, or null if it couldn't be created with "kill on close".
    fn job() -> HANDLE {
        *JOB.get_or_init(|| unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return 0;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let set = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const c_void,
                std::mem::size_of_val(&info) as u32,
            );
            if set == 0 {
                CloseHandle(job);
                return 0;
            }
            job as usize
        }) as HANDLE
    }

    /// Windows kills every process in our job when Phi2ray exits, even after a crash,
    /// so no orphaned core keeps tunnelling traffic. A core that can't be tied to the job
    /// must not run.
    pub fn bind_to_app(process: *mut c_void) -> Result<(), String> {
        let job = job();
        if job.is_null() || unsafe { AssignProcessToJobObject(job, process) } == 0 {
            return Err("Couldn't tie the core to Phi2ray's lifetime.".into());
        }
        Ok(())
    }

    /// For each of `ports`, the processes listening on it on 127.0.0.1 or all addresses.
    /// None when the table can't be read.
    pub fn listener_pids(ports: &[u16]) -> Option<Vec<Vec<u32>>> {
        let mut size = 0u32;
        unsafe { GetExtendedTcpTable(null_mut(), &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_LISTENER, 0) };
        for _ in 0..4 {
            // u32 elements keep the buffer aligned for the table's fields.
            let mut buf = vec![0u32; size as usize / 4 + 256];
            let mut len = (buf.len() * 4) as u32;
            let code = unsafe {
                GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut len, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_LISTENER, 0)
            };
            if code == ERROR_INSUFFICIENT_BUFFER {
                size = len;
                continue;
            }
            if code != 0 {
                return None;
            }
            let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
            let rows = unsafe { std::slice::from_raw_parts((*table).table.as_ptr(), (*table).dwNumEntries as usize) };
            let loopback = u32::from_ne_bytes([127, 0, 0, 1]);
            return Some(
                ports
                    .iter()
                    .map(|&port| {
                        rows.iter()
                            .filter(|r| u16::from_be(r.dwLocalPort as u16) == port)
                            .filter(|r| r.dwLocalAddr == loopback || r.dwLocalAddr == 0)
                            .map(|r| r.dwOwningPid)
                            .collect()
                    })
                    .collect(),
            );
        }
        None
    }

    /// The app either has administrator rights from the start or needs a restart to get them.
    pub fn elevate() -> Result<(), String> {
        if is_elevated() {
            Ok(())
        } else {
            Err(crate::connection::ADMIN_REQUIRED.into())
        }
    }

    /// Only the Linux cores run under an account of their own.
    pub fn core_uid() -> Option<u32> {
        None
    }

    /// Windows' own resolver already avoids the tunnel for sing-box's direct lookups.
    pub fn system_dns() -> Option<std::net::IpAddr> {
        None
    }

    pub fn is_elevated() -> bool {
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut _ as *mut c_void,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }

    /// The Windows account running Phi2ray, as a SID string like "S-1-5-21-…".
    pub fn current_user_sid() -> Option<String> {
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return None;
            }
            let mut len = 0u32;
            GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len);
            // u64 elements keep the buffer aligned for the pointer inside TOKEN_USER.
            let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
            let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut len);
            CloseHandle(token);
            if ok == 0 {
                return None;
            }
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut text = null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 || text.is_null() {
                return None;
            }
            let n = (0..).take_while(|&i| *text.add(i) != 0).count();
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
            LocalFree(text as _);
            sid.starts_with("S-1-").then_some(sid)
        }
    }

    /// Permit elevated writes only below directories owned and writable by trusted identities.
    pub fn check_admin_entry(path: &std::path::Path) -> Result<(), String> {
        use windows_sys::Win32::Security::{
            GetAce, IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
            ACCESS_ALLOWED_ACE, ACE_HEADER, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSID,
        };
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
        };

        super::check_write_target(path)?;
        let fail = || format!("Windows permissions for {} do not allow safe administrator access.", path.display());
        const WRITE_RIGHTS: u32 = 0x500d_0156; // generic write/all and file write, delete, DAC and owner rights
        const INHERIT_ONLY: u8 = 0x08;
        let wide = |value: &OsStr| value.encode_wide().chain(Some(0)).collect::<Vec<_>>();
        let name = wide(path.as_os_str());
        let installer_sid = wide(OsStr::new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"));
        unsafe {
            let mut owner = null_mut();
            let mut acl = null_mut();
            let mut descriptor = null_mut();
            let mut installer = null_mut();
            let status = GetNamedSecurityInfoW(name.as_ptr(), SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &mut owner, null_mut(),
                &mut acl, null_mut(), &mut descriptor);
            let installer_ok = ConvertStringSidToSidW(installer_sid.as_ptr(), &mut installer) != 0;
            let trusted = |sid: PSID| !sid.is_null() && (
                IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0 || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                    || (installer_ok && windows_sys::Win32::Security::EqualSid(sid, installer) != 0)
            );
            let ok = status == 0 && !acl.is_null() && trusted(owner)
                && (0..u32::from((*acl).AceCount)).all(|index| {
                    let mut ace: *mut c_void = null_mut();
                    if GetAce(acl, index, &mut ace) == 0 || ace.is_null() { return false; }
                    let header = &*ace.cast::<ACE_HEADER>();
                    if header.AceFlags & INHERIT_ONLY != 0 { return true; }
                    match header.AceType {
                        0 => {
                            let ace = &*ace.cast::<ACCESS_ALLOWED_ACE>();
                            ace.Mask & WRITE_RIGHTS == 0 || trusted(std::ptr::addr_of!(ace.SidStart).cast_mut().cast())
                        }
                        1 => true, // Ordinary deny ACE.
                        _ => false,
                    }
                });
            LocalFree(descriptor);
            LocalFree(installer);
            if ok { Ok(()) } else { Err(fail()) }
        }
    }

    pub fn create_admin_directory(path: &std::path::Path) -> Result<(), String> {
        let parent = path.parent().ok_or("Missing administrator directory parent.")?;
        for ancestor in parent.ancestors().take_while(|p| p.file_name().is_some()) {
            check_admin_entry(ancestor)?;
        }
        if let Err(e) = std::fs::create_dir(path) {
            if e.kind() != std::io::ErrorKind::AlreadyExists || !path.is_dir() {
                return Err(format!("Cannot create {}: {e}", path.display()));
            }
        }
        check_admin_entry(path)
    }

    pub fn show_startup_error(error: &str) {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
        let title: Vec<u16> = "Phi2ray".encode_utf16().chain(Some(0)).collect();
        let message: Vec<u16> = format!("Could not open Phi2ray's protected data folder.\n\n{error}")
            .encode_utf16().chain(Some(0)).collect();
        unsafe { MessageBoxW(null_mut(), message.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR) };
    }

    /// Programs currently running, one entry per executable, without Windows' own components.
    pub fn running_apps() -> Vec<super::RunningApp> {
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
        };
        use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};

        let mut apps = Vec::new();
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot.is_null() || snapshot as isize == -1 {
                return apps;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut more = Process32FirstW(snapshot, &mut entry) != 0;
            while more {
                let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, entry.th32ProcessID);
                if !process.is_null() {
                    let mut buf = [0u16; 1024];
                    let mut len = buf.len() as u32;
                    if QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut len) != 0 {
                        let path = String::from_utf16_lossy(&buf[..len as usize]);
                        let name = path.rsplit('\\').next().unwrap_or(&path).to_string();
                        apps.push(super::RunningApp { name, path });
                    }
                    CloseHandle(process);
                }
                more = Process32NextW(snapshot, &mut entry) != 0;
            }
            CloseHandle(snapshot);
        }
        let windows_dir = windows_dir().map_or_else(|| "c:\\windows".into(), |d| d.to_string_lossy().to_ascii_lowercase());
        apps.retain(|a| !a.path.to_ascii_lowercase().starts_with(&windows_dir));
        apps.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()).then(a.path.cmp(&b.path)));
        apps.dedup_by(|a, b| a.path.eq_ignore_ascii_case(&b.path));
        apps
    }

    /// The real Windows folder, from the system rather than the (user-editable) environment.
    fn windows_dir() -> Option<std::path::PathBuf> {
        let mut buf = [0u16; 260];
        let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        (len > 0 && len < buf.len()).then(|| std::path::PathBuf::from(String::from_utf16_lossy(&buf[..len])))
    }

    /// Opens a web page in the default browser. Phi2ray runs as administrator, so the page is
    /// handed to Explorer, which opens it as the signed-in user instead of elevated.
    pub fn open_url(url: &str) -> Result<(), String> {
        let explorer = windows_dir().ok_or("Windows folder not found.")?.join("explorer.exe");
        std::process::Command::new(explorer).arg(url).spawn().map(drop).map_err(|e| e.to_string())
    }

    /// Starts a new elevated instance (UAC prompt). The caller should then exit.
    pub fn relaunch_as_admin() -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let wide = |s: &OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<u16>>();
        let verb = wide(OsStr::new("runas"));
        let file = wide(exe.as_os_str());
        let result = unsafe { ShellExecuteW(null_mut(), verb.as_ptr(), file.as_ptr(), null(), null(), SW_SHOWNORMAL) };
        // ShellExecute returns a value greater than 32 on success.
        if result as isize > 32 {
            Ok(())
        } else {
            Err("Administrator permission was not granted.".into())
        }
    }
}

#[cfg(not(windows))]
#[path = "platform_linux.rs"]
mod imp;

pub use imp::*;

// The elevated app gets its environment from the user's profile (`HKCU\Environment`), which any
// program running as the user can change without admin rights. Variables read by WebView2,
// .NET, Go, PowerShell or the cores could then make an elevated process load the attacker's code
// or config. Release builds drop them before anything else runs, and every program Phi2ray
// starts gets the inherited environment without them, with `PATH` and the Windows folder fixed
// to the system's. The rest stays: Windows' own tools (PowerShell, `tzutil`) need the session's
// normal variables, and with an empty environment `tzutil /s` fails.

/// Prefixes of variables that change how WebView2, .NET, Go, PowerShell or the cores behave,
/// or where they send traffic or look for certificates.
#[cfg(windows)]
const UNTRUSTED_PREFIXES: [&str; 16] = [
    "WEBVIEW2_", "COR_", "CORECLR_", "COMPLUS_", "DOTNET_", "XRAY_", "V2RAY_", "GO", "SING_BOX",
    "PSMODULEPATH", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "SSL_CERT_", "PSEXECUTIONPOLICY",
];

#[cfg(windows)]
fn untrusted(name: &std::ffi::OsStr) -> bool {
    let name = name.to_string_lossy().to_ascii_uppercase();
    UNTRUSTED_PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

/// Removes the variables above from this process. Call first thing, while only one thread runs.
#[cfg(windows)]
#[cfg_attr(debug_assertions, allow(dead_code))]
pub fn drop_untrusted_environment() {
    let names: Vec<_> = std::env::vars_os().map(|(name, _)| name).filter(|name| untrusted(name)).collect();
    for name in names {
        std::env::remove_var(name);
    }
}

/// The environment for a program Phi2ray starts (cores, PowerShell, its own recovery guard and
/// an updated copy of itself): inherited, minus the untrusted variables, with `PATH`,
/// `SystemRoot` and `windir` set to the system's own folders.
#[cfg(windows)]
pub fn clean_child_environment(cmd: &mut std::process::Command) {
    use std::os::windows::ffi::OsStringExt;
    for (name, _) in std::env::vars_os() {
        if untrusted(&name) {
            cmd.env_remove(&name);
        }
    }
    let mut buffer = vec![0u16; 1024];
    let n = unsafe { windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) }
        as usize;
    if n == 0 || n >= buffer.len() {
        return;
    }
    let windows = std::path::PathBuf::from(std::ffi::OsString::from_wide(&buffer[..n]));
    let mut path = std::ffi::OsString::from(windows.join("System32").as_os_str());
    path.push(";");
    path.push(windows.as_os_str());
    path.push(";");
    path.push(windows.join("System32").join("Wbem").as_os_str());
    cmd.env("SystemRoot", &windows).env("windir", &windows).env("PATH", path);
}

/// The running exe, held open without delete sharing. The portable exe usually sits in a folder
/// the user's programs can write to, and a running exe can't be overwritten there but can be
/// renamed and replaced. While this handle is open it can't be renamed either, so the elevated
/// app only ever starts (the Absolute recovery guard) or records (`phi2ray start`) its own file.
#[cfg(windows)]
static OWN_EXE: std::sync::Mutex<Option<(std::path::PathBuf, std::fs::File)>> = std::sync::Mutex::new(None);

#[cfg(windows)]
pub fn lock_own_exe() -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 0x1;
    let path = std::env::current_exe().map_err(|e| format!("Cannot find Phi2ray's own file: {e}"))?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)
        .map_err(|e| format!("Cannot protect {}: {e}", path.display()))?;
    *OWN_EXE.lock().unwrap() = Some((path, file));
    Ok(())
}

/// Lets go of the exe, for an update that replaces it.
#[cfg(windows)]
#[cfg_attr(not(feature = "embed-cores"), allow(dead_code))]
pub fn unlock_own_exe() {
    OWN_EXE.lock().unwrap().take();
}

/// The locked exe's path; nothing else may be started as Phi2ray itself.
#[cfg(windows)]
pub fn own_exe() -> Result<std::path::PathBuf, String> {
    OWN_EXE.lock().unwrap().as_ref().map(|(path, _)| path.clone())
        .ok_or_else(|| "Phi2ray's own file isn't protected. Restart Phi2ray.".into())
}

/// SHA-256 of the locked exe, read through the same handle that keeps it from changing.
#[cfg(windows)]
#[cfg_attr(not(feature = "embed-cores"), allow(dead_code))]
pub fn own_exe_sha256() -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Seek};
    let mut locked = OWN_EXE.lock().unwrap();
    let (_, file) = locked.as_mut()?;
    file.rewind().ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        match file.read(&mut buffer).ok()? {
            0 => break,
            n => hasher.update(&buffer[..n]),
        }
    }
    Some(hex::encode(hasher.finalize()))
}

/// On Linux the app runs as the user, so the environment is no privilege boundary.
#[cfg(not(windows))]
pub fn clean_child_environment(_cmd: &mut std::process::Command) {}

/// Phi2ray runs as administrator but keeps its data in the user's own folder. If that folder
/// or the file were a link (symlink or junction), a write could land in a place the user
/// can't normally touch. Writing is refused in that case.
pub fn check_write_target(path: &std::path::Path) -> Result<(), String> {
    let is_link = |p: &std::path::Path| {
        std::fs::symlink_metadata(p).is_ok_and(|m| {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
                m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            }
            #[cfg(not(windows))]
            m.file_type().is_symlink()
        })
    };
    #[cfg(windows)]
    let linked = path.ancestors().any(is_link);
    #[cfg(not(windows))]
    let linked = path.parent().is_some_and(is_link) || is_link(path);
    if linked {
        return Err(format!("Refusing to write {}: it points somewhere else (a link).", path.display()));
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn finds_the_process_listening_on_a_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let owners = super::listener_pids(&[port, 1]).unwrap();
        assert_eq!(owners[0], vec![std::process::id()]);
        assert!(owners[1].is_empty());
    }

    #[test]
    fn started_programs_get_only_the_system_environment() {
        use std::os::windows::process::CommandExt;
        // Variables the user can set for every program, inherited the way the elevated app would
        // inherit them without its startup drop.
        let planted = [("XRAY_LOCATION_CONFDIR", r"C:\x"), ("COR_PROFILER_PATH", r"C:\x.dll"), ("GODEBUG", "x=1")];
        for (name, value) in planted {
            std::env::set_var(name, value);
        }
        let mut cmd = std::process::Command::new(std::env::var_os("ComSpec").unwrap());
        cmd.args(["/d", "/c", "set"]).creation_flags(crate::xray::CREATE_NO_WINDOW);
        super::clean_child_environment(&mut cmd);
        let output = cmd.output();
        for (name, _) in planted {
            std::env::remove_var(name);
        }
        let out = String::from_utf8_lossy(&output.unwrap().stdout).to_ascii_uppercase();
        let names: Vec<&str> = out.lines().filter_map(|line| line.split_once('=').map(|(name, _)| name)).collect();
        // The session's normal variables stay: Windows' own tools need them.
        for expected in ["SYSTEMROOT", "WINDIR", "PATH", "USERPROFILE"] {
            assert!(names.contains(&expected), "{expected} missing from {names:?}");
        }
        for (name, _) in planted {
            assert!(!names.contains(&name), "{name} was passed on");
        }
        let path = out.lines().find_map(|line| line.strip_prefix("PATH=")).unwrap();
        assert!(path.starts_with(&std::env::var("SystemRoot").unwrap().to_ascii_uppercase()), "{path}");
    }

    #[test]
    fn the_locked_exe_cannot_be_renamed() {
        // The test binary stands in for Phi2ray.exe; a copy keeps the real one untouched.
        let dir = std::env::temp_dir().join(format!("phi2ray-lock-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("app.exe");
        std::fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
        {
            use std::os::windows::fs::OpenOptionsExt;
            let _held = std::fs::OpenOptions::new().read(true).share_mode(0x1).open(&copy).unwrap();
            assert!(std::fs::rename(&copy, dir.join("moved.exe")).is_err(), "a locked exe was renamed");
            assert!(std::fs::OpenOptions::new().write(true).open(&copy).is_err(), "a locked exe was opened for writing");
            assert!(std::fs::OpenOptions::new().read(true).open(&copy).is_ok(), "others can still read and start it");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn untrusted_variables_are_dropped_from_this_process() {
        std::env::set_var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "--remote-debugging-port=9222");
        std::env::set_var("Xray_Location_Confdir", r"C:\x");
        std::env::set_var("PHI2RAY_KEEP_ME", "1");
        super::drop_untrusted_environment();
        assert!(std::env::var_os("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS").is_none());
        assert!(std::env::var_os("Xray_Location_Confdir").is_none());
        assert_eq!(std::env::var("PHI2RAY_KEEP_ME").as_deref(), Ok("1"));
        std::env::remove_var("PHI2RAY_KEEP_ME");
    }

    #[test]
    fn knows_the_current_account() {
        let sid = super::current_user_sid().unwrap();
        assert!(sid.starts_with("S-1-5-") && sid.chars().all(|c| c.is_ascii_digit() || c == '-' || c == 'S'));
    }
}
