//! Opens Phi2ray in the tray when the user signs in. Off by default; turned on in Settings. It
//! only opens the app: whether it also connects is the separate "connect on launch" setting.
//!
//! On Windows a scheduled task does it, because Phi2ray runs as administrator and the usual
//! startup entries would show a permission question every time, or be ignored. The task runs a
//! small program in Program Files that starts only the exact exe recorded there (see
//! `cli/src/signin.rs`), so replacing the portable exe never gives another program administrator
//! rights at the next sign-in. Only administrators can change the task.
//!
//! On Linux it is an ordinary entry in `~/.config/autostart`.

use crate::AppState;

/// Applies the setting.
pub fn apply(state: &AppState, enabled: bool) -> Result<(), String> {
    let result = if enabled { imp::enable(state) } else { imp::disable(state) };
    result.map_err(|e| format!("Starting Phi2ray at sign-in couldn't be turned {}: {e}", if enabled { "on" } else { "off" }))?;
    crate::connection::log(state, format!("[app] Start at sign-in {}", if enabled { "on" } else { "off" }));
    Ok(())
}

/// At startup, when the setting is on: note where the app is now. An update or a moved exe
/// would otherwise not be started at the next sign-in.
pub fn startup(state: &AppState) {
    if !state.store.lock().unwrap().settings.autostart {
        return;
    }
    if let Err(e) = imp::refresh(state) {
        crate::connection::log(state, format!("[app] Start at sign-in: {e}"));
    }
}

#[cfg(all(windows, feature = "embed-cores"))]
mod imp {
    use crate::{console, platform, tools, AppState};

    pub fn enable(state: &AppState) -> Result<(), String> {
        let sid = platform::current_user_sid().ok_or("cannot identify the Windows account")?;
        let bin = console::bin_dir(state).ok_or("Phi2ray's protected folder is missing")?;
        platform::create_admin_directory(&bin)?;
        tools::write(&bin, &tools::SIGN_IN)?;
        tools::record_app(&bin)?;
        super::task::register(&sid, &bin.join(tools::SIGN_IN.file))
    }

    pub fn disable(state: &AppState) -> Result<(), String> {
        let sid = platform::current_user_sid().ok_or("cannot identify the Windows account")?;
        // The task goes first: without it nothing starts, whatever stays behind.
        super::task::remove(&sid)?;
        if let Some(bin) = console::bin_dir(state) {
            tools::remove(&bin, &tools::SIGN_IN);
            if !state.store.lock().unwrap().settings.console {
                tools::remove_record(&bin);
            }
        }
        Ok(())
    }

    pub fn refresh(state: &AppState) -> Result<(), String> {
        let bin = console::bin_dir(state).ok_or("Phi2ray's protected folder is missing")?;
        platform::create_admin_directory(&bin)?;
        tools::write(&bin, &tools::SIGN_IN)?;
        let logs = state.logs.clone();
        std::thread::spawn(move || {
            if let Err(e) = tools::record_app(&bin) {
                crate::xray::push_log(&logs, format!("[app] Start at sign-in: {e}"));
            }
        });
        Ok(())
    }
}

#[cfg(all(windows, not(feature = "embed-cores")))]
mod imp {
    use crate::AppState;

    pub fn enable(_: &AppState) -> Result<(), String> {
        Err("this build has no protected folder to start from. Use the released Phi2ray.exe.".into())
    }

    pub fn disable(_: &AppState) -> Result<(), String> {
        Ok(())
    }

    pub fn refresh(_: &AppState) -> Result<(), String> {
        Ok(())
    }
}

/// The scheduled task. Compiled in every Windows build so the tests cover it.
#[cfg(windows)]
#[cfg_attr(not(feature = "embed-cores"), allow(dead_code))]
mod task {
    use std::path::Path;

    use crate::absolute::native::{run_script, ScriptError};

    /// Data comes as JSON on stdin and is never part of the script. Flags: 1 only checks the
    /// task, 2 creates it; 3 is "run with the signed-in user's own token". An existing task is
    /// deleted rather than updated, so it can't keep looser permissions than the ones given here.
    const REGISTER: &str = r#"
$d=[Console]::In.ReadToEnd()|ConvertFrom-Json
$service=New-Object -ComObject Schedule.Service
$service.Connect()
$folder=$service.GetFolder('\')
if($d.check){
    [void]$folder.RegisterTask($d.name,$d.xml,1,$null,$null,3,$d.sddl)
}else{
    foreach($task in $folder.GetTasks(1)){if($task.Name -eq $d.name){$folder.DeleteTask($d.name,0)}}
    if($null -ne $d.xml){
        [void]$folder.RegisterTask($d.name,$d.xml,2,$null,$null,3,$d.sddl)
        if(-not $folder.GetTask($d.name).Enabled){throw 'The task is disabled.'}
    }
}
"#;

    fn name(sid: &str) -> String {
        format!("Phi2ray sign-in {sid}")
    }

    /// Administrators and the system may do anything; the user may only see and run it.
    fn permissions(sid: &str) -> String {
        format!("D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;GRGX;;;{sid})")
    }

    pub(super) fn definition(sid: &str, program: &Path) -> String {
        let escape = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let (sid, program) = (escape(sid), escape(&program.to_string_lossy()));
        // Priority 7, the default for tasks, would leave Phi2ray and its cores running slower
        // than everything else.
        format!(
            r#"<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Opens Phi2ray in the tray at sign-in. Turn it off in Phi2ray's settings.</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{sid}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>{program}</Command></Exec></Actions>
</Task>"#
        )
    }

    fn run(input: serde_json::Value) -> Result<(), String> {
        run_script(REGISTER, &input.to_string()).map(drop).map_err(|e| match e {
            ScriptError::Start(e) => format!("PowerShell could not start: {e}"),
            ScriptError::TimedOut => "Windows didn't answer in time".into(),
            ScriptError::Failed(e) => e,
        })
    }

    pub fn register(sid: &str, program: &Path) -> Result<(), String> {
        run(serde_json::json!({ "name": name(sid), "xml": definition(sid, program), "sddl": permissions(sid) }))
    }

    pub fn remove(sid: &str) -> Result<(), String> {
        run(serde_json::json!({ "name": name(sid) }))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_definition_escapes_its_values() {
            let xml = definition("S-1-5-21-1", Path::new(r"C:\A & B\<x>.exe"));
            assert!(xml.contains(r"<Command>C:\A &amp; B\&lt;x&gt;.exe</Command>"));
            assert_eq!(xml.matches("<UserId>S-1-5-21-1</UserId>").count(), 2);
        }

        /// Windows itself checks the definition. Nothing is registered.
        #[test]
        fn windows_accepts_the_definition() {
            let sid = crate::platform::current_user_sid().unwrap();
            let check = |xml: String| run(serde_json::json!({ "check": true, "name": name(&sid), "xml": xml, "sddl": permissions(&sid) }));
            let xml = definition(&sid, Path::new(r"C:\Program Files\Phi2ray\bin\phi2ray-signin.exe"));
            check(xml.clone()).unwrap();
            assert!(check(xml.replace("InteractiveToken", "Nonsense")).is_err());
        }

        /// Registers the real task, checks it and removes it. Only on a throwaway CI machine.
        #[test]
        #[ignore]
        fn ci_registers_and_removes_the_task() {
            if std::env::var("PHI2RAY_DESTRUCTIVE_CI").as_deref() != Ok("1") || std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true") {
                panic!("this test registers a scheduled task and runs only on CI");
            }
            let sid = crate::platform::current_user_sid().unwrap();
            let program = std::env::temp_dir().join("phi2ray-signin.exe");
            let exists = || run_script("$s=New-Object -ComObject Schedule.Service;$s.Connect();foreach($t in $s.GetFolder('\\').GetTasks(1)){$t.Name}", "")
                .ok().unwrap().contains(&name(&sid));
            // Twice, since turning it on again replaces the old task.
            register(&sid, &program).unwrap();
            register(&sid, &program).unwrap();
            assert!(exists());
            remove(&sid).unwrap();
            assert!(!exists());
            remove(&sid).unwrap();
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::fs;
    use std::path::{Path, PathBuf};

    use crate::AppState;

    const INSTALLED: &str = "/usr/bin/phi2ray-app";

    fn entry_path() -> Result<PathBuf, String> {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
            .map(|config| config.join("autostart/com.phi2ray.app.desktop"))
            .ok_or_else(|| "HOME isn't set".into())
    }

    /// An AppImage runs from a mount that changes every time; `APPIMAGE` names the file itself.
    fn program() -> Result<PathBuf, String> {
        if let Some(image) = std::env::var_os("APPIMAGE").filter(|_| std::env::var_os("APPDIR").is_some()) {
            return Ok(image.into());
        }
        if Path::new(INSTALLED).exists() {
            return Ok(INSTALLED.into());
        }
        std::env::current_exe().map_err(|e| e.to_string())
    }

    /// Quoted for `Exec`, whose value goes through two rounds of unescaping: the string's own
    /// backslashes, then the quoted argument's.
    pub(super) fn entry(program: &Path) -> Result<String, String> {
        let path = program.to_str().filter(|p| !p.chars().any(char::is_control)).ok_or("Phi2ray's path has unusual characters")?;
        let mut quoted = String::new();
        for c in path.chars() {
            match c {
                '\\' => quoted.push_str(r"\\\\"),
                '"' | '`' | '$' => {
                    quoted.push_str(r"\\");
                    quoted.push(c);
                }
                '%' => quoted.push_str("%%"),
                c => quoted.push(c),
            }
        }
        Ok(format!(
            "[Desktop Entry]\nType=Application\nName=Phi2ray\nComment=Opens Phi2ray in the tray at sign-in\nExec=\"{quoted}\" --hidden\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
        ))
    }

    pub fn enable(_: &AppState) -> Result<(), String> {
        let path = entry_path()?;
        let error = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
        fs::create_dir_all(path.parent().ok_or("HOME isn't set")?).map_err(error)?;
        fs::write(&path, entry(&program()?)?).map_err(error)
    }

    pub fn disable(_: &AppState) -> Result<(), String> {
        let path = entry_path()?;
        match fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("cannot remove {}: {e}", path.display())),
            _ => Ok(()),
        }
    }

    /// Only an AppImage moves. An entry the user removed or switched off in their desktop's own
    /// settings stays that way.
    pub fn refresh(state: &AppState) -> Result<(), String> {
        let Ok(current) = fs::read_to_string(entry_path()?) else { return Ok(()) };
        let wanted = entry(&program()?)?;
        let exec = |text: &str| text.lines().find(|l| l.starts_with("Exec=")).map(String::from);
        let off = current.lines().any(|l| matches!(l.trim(), "Hidden=true" | "X-GNOME-Autostart-enabled=false"));
        if off || std::env::var_os("APPIMAGE").is_none() || exec(&current) == exec(&wanted) {
            return Ok(());
        }
        enable(state)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_desktop_entry_quotes_the_path() {
            let text = entry(Path::new("/home/a b/100%/$x.AppImage")).unwrap();
            assert!(text.contains("Exec=\"/home/a b/100%%/\\\\$x.AppImage\" --hidden\n"), "{text}");
            assert!(entry(Path::new("/tmp/a\nHidden=true")).is_err());
        }
    }
}
