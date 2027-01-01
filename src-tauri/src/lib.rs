// Windows release builds run as administrator. Without embedded cores they would run xray and
// sing-box from a folder next to the exe that normal users can usually write to. On Linux the app
// runs as the user and packages keep the cores in a folder only root can change.
#[cfg(all(windows, not(debug_assertions), not(feature = "embed-cores")))]
compile_error!("Release builds must embed the cores: use `npm run build:exe`.");

mod absolute;
mod autostart;
mod backup;
mod bounded_lines;
mod config;
mod connection;
mod console;
mod cores;
mod core_hashes;
mod delay;
mod dns;
mod fastest;
mod firewall;
#[cfg(not(windows))]
mod helper;
#[allow(dead_code)]
mod helper_protocol;
mod ipc;
mod linecheck;
mod netinfo;
mod bridge;
mod parser;
mod platform;
mod probe;
mod qr;
mod proxy;
mod servertest;
mod share;
mod split;
mod store;
mod subscription;
#[cfg(feature = "embed-cores")]
mod tools;
mod tray;
mod tun;
mod update;
mod usage;
mod xray;
mod zip_import;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::Rng;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use tokio::sync::Semaphore;
// Registered in release builds only (see `run`); named here so every build uses the dependency.
#[cfg(debug_assertions)]
use tauri_plugin_single_instance as _;

use crate::connection::{now_ms, Health, Link, Session};
use crate::parser::{Profile, ProfileView};
use crate::store::{Group, Settings, Store, DEFAULT_GROUP};
use crate::subscription::Subscription;
use crate::xray::{Core, Logs, SING_BOX_EXE, XRAY_EXE};

/// How many throwaway xray processes the delay test runs at once.
const DELAY_TEST_PARALLEL: usize = 4;
/// How often due subscriptions are looked for.
const SUBSCRIPTION_CHECK: Duration = Duration::from_secs(10 * 60);

pub(crate) struct Paths {
    data: PathBuf,
    store: PathBuf,
    proxy_marker: PathBuf,
    core: PathBuf,
    /// sing-box's working folder (its cache). Next to the cores in single-exe builds, where only
    /// administrators can write, since sing-box runs elevated.
    work: PathBuf,
}

impl Paths {
    fn xray(&self) -> PathBuf {
        self.core.join(XRAY_EXE)
    }

    fn sing_box(&self) -> PathBuf {
        self.core.join(SING_BOX_EXE)
    }
}

pub(crate) struct AppState {
    absolute: Mutex<absolute::Status>,
    absolute_guard: Mutex<Option<std::process::Child>>,
    delay_testing: AtomicBool,
    /// The newest release found by the last update check.
    update: Mutex<Option<update::Found>>,
    store: Mutex<Store>,
    core: Mutex<Core>,
    link: Mutex<Option<Link>>,
    confirmed_server: Mutex<Option<connection::ConfirmedServer>>,
    prepared_absolute_server: Mutex<Option<connection::ConfirmedServer>>,
    /// Bumped whenever a connection is replaced or stopped; supervisors exit when it changes.
    generation: AtomicU64,
    /// The kill switch is holding the internet blocked after the connection gave up.
    blocked: AtomicBool,
    logs: Logs,
    /// Serializes connect, disconnect and supervisor restarts.
    switching: Mutex<()>,
    /// Why the bundled cores couldn't be unpacked, shown to the user.
    core_error: Option<String>,
    paths: Paths,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    groups: Vec<Group>,
    /// Without credentials: the window never needs them.
    profiles: Vec<ProfileView>,
    settings: Settings,
    /// What the last update check found, for a window that wasn't listening yet.
    update: Option<update::UpdateInfo>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    absolute: absolute::Status,
    absolute_supported: bool,
    session: Option<Session>,
    /// The kill switch firewall is active.
    firewall: bool,
    /// Blocked by the kill switch with no connection (auto-reconnect is off).
    blocked: bool,
    xray_found: bool,
    tun_found: bool,
    elevated: bool,
    core_error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ImportResult {
    group_id: String,
    added: usize,
    errors: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SubscriptionResult {
    group_id: String,
    count: usize,
    skipped: usize,
}

#[derive(Clone, Serialize)]
pub(crate) struct DelayResult {
    id: String,
    ms: Option<u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AboutInfo {
    app: String,
    xray: Option<String>,
    sing_box: Option<String>,
    core_dir: String,
    data_dir: String,
}

/// Runs blocking work on a worker thread. Tauri runs plain (non-async) commands on the
/// UI thread, so anything slow must go through here to keep the window responsive.
async fn blocking<T: Send + 'static>(
    app: AppHandle,
    work: impl FnOnce(&AppHandle, &AppState) -> T + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(move || work(&app, &app.state::<AppState>()))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_state(state: State<AppState>) -> Snapshot {
    let update = state.update.lock().unwrap().as_ref().map(|found| found.info.clone());
    let store = state.store.lock().unwrap();
    Snapshot { update, groups: store.groups.clone(), profiles: store.profiles.iter().map(Profile::view).collect(), settings: store.settings.clone() }
}

// ---------- Servers and groups ----------

#[tauri::command]
async fn import_links(app: AppHandle, text: String, group_id: String, new_group_name: Option<String>) -> Result<ImportResult, String> {
    blocking(app, move |_, state| import_into(state, &text, &group_id, new_group_name.as_deref())).await?
}

#[tauri::command]
async fn read_config_archive(app: AppHandle, base64: String) -> Result<zip_import::Preview, String> {
    static PREVIEW: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let permit = PREVIEW.try_acquire().map_err(|_| "Another ZIP is being processed.")?;
    blocking(app, move |_, _| {
        let _permit = permit;
        zip_import::read_base64(&base64)
    }).await?
}

pub(crate) fn add_links(state: &AppState, text: &str, group_id: &str) -> Result<ImportResult, String> {
    import_into(state, text, group_id, None)
}

fn edit_library<T>(state: &AppState, edit: impl FnOnce(&mut Store) -> Result<T, String>) -> Result<T, String> {
    let mut store = state.store.lock().unwrap();
    let mut updated = store.clone();
    let result = edit(&mut updated)?;
    updated.save(&state.paths.store)?;
    *store = updated;
    Ok(result)
}

fn import_into(state: &AppState, text: &str, group_id: &str, new_group_name: Option<&str>) -> Result<ImportResult, String> {
    let name = new_group_name.map(clean_name).transpose()?;
    let parser::Parsed { mut profiles, errors, .. } = parser::parse_many(text);
    let added = profiles.len();
    if added == 0 {
        return Ok(ImportResult { group_id: group_id.into(), added, errors });
    }
    edit_library(state, |store| {
        let group_id = if let Some(name) = name {
            let id = new_id();
            store.groups.push(Group { id: id.clone(), name, subscription: None, sort_by_delay: false });
            id
        } else {
            store.group(group_id).ok_or("That group no longer exists.")?;
            group_id.into()
        };
        for p in &mut profiles {
            p.group_id = group_id.clone();
            p.library.local = true;
        }
        store.profiles.extend(profiles);
        store.fix_selection();
        Ok(ImportResult { group_id, added, errors })
    })
}

#[tauri::command]
fn delete_profile(state: State<AppState>, id: String) -> Result<(), String> {
    edit_library(&state, |store| {
        let Some(profile) = store.profiles.iter().find(|p| p.id == id) else { return Ok(()) };
        if !profile.library.local && store.group(&profile.group_id).is_some_and(|g| g.subscription.is_some()) {
            let fingerprint = subscription::fingerprint(profile);
            let group_id = profile.group_id.clone();
            let another_copy = store.profiles.iter().any(|p| p.id != id && p.group_id == group_id &&
                !p.library.local && subscription::fingerprint(p) == fingerprint);
            if !another_copy { store.hidden_profiles.entry(group_id).or_default().insert(fingerprint); }
        }
        store.profiles.retain(|p| p.id != id);
        store.fix_selection();
        Ok(())
    })
}

#[tauri::command]
fn update_profile(state: State<AppState>, id: String, name: Option<String>, starred: Option<bool>, absolute_entry_ip: Option<String>) -> Result<(), String> {
    let name = name.as_deref().map(clean_name).transpose()?;
    let absolute_entry_ip = absolute_entry_ip.as_deref().map(connection::parse_absolute_entry_ip).transpose()?;
    edit_library(&state, |store| {
        let profile = store.profiles.iter_mut().find(|p| p.id == id).ok_or("Server no longer exists.")?;
        if let Some(ip) = absolute_entry_ip {
            if ip.is_some() {
                if !cfg!(windows) || profile.address.parse::<std::net::IpAddr>().is_ok() {
                    return Err("Absolute entry IP requires a Windows profile with a hostname.".into());
                }
                absolute::validate_profile(&profile.validated()?)?;
            }
            profile.library.absolute_entry_ip = ip;
        }
        if let Some(name) = name {
            profile.name = name;
            profile.library.custom_name = true;
        }
        if let Some(starred) = starred { profile.library.starred = starred; }
        Ok(())
    })
}

#[derive(Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
enum LibraryKind { Group, Profile }

fn move_in_list<T>(
    list: &mut [T], index: usize, earlier: bool, target: Option<usize>, eligible: impl Fn(&T) -> bool,
) -> Result<(), String> {
    let positions: Vec<_> = list.iter().enumerate().filter_map(|(i, item)| eligible(item).then_some(i)).collect();
    let from = positions.iter().position(|&i| i == index).ok_or("Item cannot be moved.")?;
    let to = match target {
        Some(index) => positions.iter().position(|&i| i == index).ok_or("Item cannot be moved to that position.")?,
        None if earlier => from.saturating_sub(1),
        None => (from + 1).min(positions.len() - 1),
    };
    if from < to {
        for pair in positions[from..=to].windows(2) { list.swap(pair[0], pair[1]); }
    } else {
        for pair in positions[to..=from].windows(2).rev() { list.swap(pair[0], pair[1]); }
    }
    Ok(())
}

#[tauri::command]
fn move_library_item(state: State<AppState>, kind: LibraryKind, id: String, earlier: bool, target_id: Option<String>) -> Result<(), String> {
    edit_library(&state, |store| {
        match kind {
            LibraryKind::Group => {
                let index = store.groups.iter().position(|g| g.id == id).ok_or("Group no longer exists.")?;
                let target = target_id.as_ref().map(|id| store.groups.iter().position(|g| &g.id == id).ok_or("Group no longer exists.")).transpose()?;
                move_in_list(&mut store.groups, index, earlier, target, |_| true)?;
            }
            LibraryKind::Profile => {
                let index = store.profiles.iter().position(|p| p.id == id).ok_or("Server no longer exists.")?;
                let profile = &store.profiles[index];
                if store.group(&profile.group_id).is_some_and(|g| g.sort_by_delay) {
                    return Err("Turn off delay sorting to change the manual order.".into());
                }
                let (group_id, starred) = (profile.group_id.clone(), profile.library.starred);
                let target = target_id.as_ref().map(|id| store.profiles.iter().position(|p| &p.id == id).ok_or("Server no longer exists.")).transpose()?;
                move_in_list(&mut store.profiles, index, earlier, target, |p| p.group_id == group_id && p.library.starred == starred)?;
            }
        }
        Ok(())
    })
}

#[cfg(test)]
#[test]
fn moving_through_a_partition_keeps_other_items_in_place() {
    let mut list = ['a', 'x', 'b', 'y', 'c'];
    let eligible = |ch: &char| *ch <= 'c';
    move_in_list(&mut list, 0, false, Some(4), eligible).unwrap();
    assert_eq!(list, ['b', 'x', 'c', 'y', 'a']);
    assert!(move_in_list(&mut list, 4, true, Some(1), eligible).is_err());
    move_in_list(&mut list, 4, true, None, eligible).unwrap();
    assert_eq!(list, ['b', 'x', 'a', 'y', 'c']);
}

#[tauri::command]
fn set_group_sort(state: State<AppState>, id: String, by_delay: bool) -> Result<(), String> {
    edit_library(&state, |store| {
        store.group_mut(&id).ok_or("Group no longer exists.")?.sort_by_delay = by_delay;
        Ok(())
    })
}

#[tauri::command]
fn export_library_item(state: State<AppState>, kind: LibraryKind, id: String) -> Result<String, String> {
    let store = state.store.lock().unwrap();
    let export = match kind {
        LibraryKind::Profile => config::for_export(&store.profiles.iter().find(|p| p.id == id).ok_or("Server no longer exists.")?.validated()?),
        LibraryKind::Group => {
            store.group(&id).ok_or("Group no longer exists.")?;
            let profiles: Vec<_> = store.profiles.iter().filter(|p| p.group_id == id)
                .map(|p| p.validated().map(|p| config::for_export(&p))).collect::<Result<_, _>>()?;
            if profiles.is_empty() { return Err("This group has no servers to export.".into()); }
            serde_json::Value::Array(profiles)
        }
    };
    serde_json::to_string_pretty(&export).map_err(|_| "Could not export the configuration.".into())
}

#[derive(Serialize)]
struct ShareView {
    link: String,
    /// None when the link is too long for a QR code.
    qr: Option<qr::Drawing>,
}

/// The server's share link and QR code. Both contain its credentials, so the window asks only
/// when the user opens the share dialog.
#[tauri::command]
fn share_profile(state: State<AppState>, id: String) -> Result<ShareView, String> {
    let link = {
        let store = state.store.lock().unwrap();
        share::link(store.profiles.iter().find(|p| p.id == id).ok_or("Server no longer exists.")?)?
    };
    let qr = qr::draw(&link);
    Ok(ShareView { link, qr })
}

/// Reads the QR codes on the screen, with Phi2ray's own window out of the way for a moment.
#[tauri::command]
async fn scan_screen(app: AppHandle) -> Result<Vec<String>, String> {
    let window = app.get_webview_window("main").ok_or("The window is gone.")?;
    window.hide().map_err(|e| e.to_string())?;
    // The window takes a moment to fade out.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let picture = blocking(app.clone(), |_, _| qr::capture()).await;
    tray::show_window(&app);
    let picture = picture??;
    blocking(app, move |_, _| qr::read(&picture)).await
}

/// Reads the QR codes in a picture the window decoded: one byte of brightness per pixel, base64.
#[tauri::command]
async fn read_qr(app: AppHandle, width: usize, height: usize, pixels: String) -> Result<Vec<String>, String> {
    blocking(app, move |_, _| {
        let pixels = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, pixels).map_err(|_| "The picture is damaged.")?;
        Ok(qr::read(&qr::Picture::new(width, height, pixels)?))
    }).await?
}

// ---------- Backup ----------

/// Saves a backup in the user's Downloads folder and returns where it is.
#[tauri::command]
async fn create_backup(app: AppHandle, password: String, stamp: String) -> Result<backup::Saved, String> {
    blocking(app, move |app, state| {
        let dir = app.path().download_dir().or_else(|_| app.path().home_dir()).map_err(|_| "Cannot find the Downloads folder.")?;
        backup::create(state, app.package_info().version.to_string(), &dir, &stamp, &password)
    }).await?
}

/// What is in a backup, before anything is replaced.
#[tauri::command]
async fn read_backup(app: AppHandle, text: String, password: String) -> Result<backup::Summary, String> {
    blocking(app, move |_, _| backup::open(&text, &password).map(|contents| contents.summary())).await?
}

#[tauri::command]
async fn restore_backup(app: AppHandle, text: String, password: String) -> Result<(), String> {
    blocking(app, move |app, state| {
        let settings = backup::restore(state, backup::open(&text, &password)?)?;
        apply_window_settings(app, &settings);
        state.logs.lock().unwrap().set_limit(settings.log_lines as usize);
        Ok(())
    }).await?
}

#[tauri::command]
fn create_group(state: State<AppState>, name: String) -> Result<String, String> {
    let name = clean_name(&name)?;
    edit_library(&state, |store| {
        let id = new_id();
        store.groups.push(Group { id: id.clone(), name, subscription: None, sort_by_delay: false });
        Ok(id)
    })
}

#[tauri::command]
fn update_group(
    state: State<AppState>,
    id: String,
    name: String,
    url: Option<String>,
    auto_update: Option<bool>,
) -> Result<(), String> {
    let name = clean_name(&name)?;
    edit_library(&state, |store| {
        let group = store.group_mut(&id).ok_or("That group no longer exists.")?;
        group.name = name;
        if let Some(sub) = group.subscription.as_mut() {
            if let Some(url) = url {
                let url = url.trim().to_string();
                let parsed = url::Url::parse(&url).map_err(|_| "That doesn't look like a valid link.")?;
                if !matches!(parsed.scheme(), "https" | "http") { return Err("Subscription links must use HTTPS or HTTP.".into()); }
                if sub.url != url { sub.updated_at = None; }
                sub.url = url;
            }
            if let Some(auto) = auto_update { sub.auto_update = auto; }
            sub.enforce_policy();
        }
        Ok(())
    })
}

#[tauri::command]
fn delete_group(state: State<AppState>, id: String) -> Result<(), String> {
    if id == DEFAULT_GROUP {
        return Err("The default group can't be deleted.".into());
    }
    edit_library(&state, |store| {
        store.groups.retain(|g| g.id != id);
        store.hidden_profiles.remove(&id);
        store.profiles.retain(|p| p.group_id != id);
        store.fix_selection();
        Ok(())
    })
}

#[tauri::command]
async fn add_subscription(app: AppHandle, url: String) -> Result<SubscriptionResult, String> {
    add_subscription_url(&app, &url).await
}

pub(crate) async fn add_subscription_url(app: &AppHandle, url: &str) -> Result<SubscriptionResult, String> {
    let url = url.trim().to_string();
    let state = app.state::<AppState>();
    if state.store.lock().unwrap().groups.iter().any(|g| g.subscription.as_ref().is_some_and(|s| s.url == url)) {
        return Err("This subscription is already added.".into());
    }
    let fetched = fetch_subscription(app, &url).await?;

    let id = new_id();
    let name = fetched.title.clone().unwrap_or_else(|| {
        url::Url::parse(&url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_else(|| "Subscription".into())
    });
    let mut sub = Subscription { url, ..Subscription::default() };
    sub.enforce_policy();
    let (count, skipped) = (fetched.profiles.len(), fetched.skipped);
    apply_fetched(&mut sub, &fetched);

    edit_library(&state, |store| {
        if store.groups.iter().any(|g| g.subscription.as_ref().is_some_and(|current| current.url == sub.url)) {
            return Err("This subscription is already added.".into());
        }
        store.profiles.extend(subscription::merge(&[], fetched.profiles, &id));
        store.groups.push(Group { id: id.clone(), name: clean_name(&name).unwrap_or_else(|_| "Subscription".into()), subscription: Some(sub), sort_by_delay: false });
        store.fix_selection();
        Ok(SubscriptionResult { group_id: id, count, skipped })
    })
}

#[tauri::command]
async fn update_subscription(app: AppHandle, id: String) -> Result<SubscriptionResult, String> {
    let result = refresh_subscription(&app, &id).await;
    let _ = app.emit("groups-changed", ());
    result
}

async fn refresh_subscription(app: &AppHandle, id: &str) -> Result<SubscriptionResult, String> {
    let state = app.state::<AppState>();
    let url = {
        let store = state.store.lock().unwrap();
        let group = store.group(id).ok_or("That group no longer exists.")?;
        group.subscription.as_ref().ok_or("This group isn't a subscription.")?.url.clone()
    };
    let fetched = fetch_subscription(app, &url).await;

    edit_library(&state, |store| {
        let sub = store.group_mut(id).and_then(|g| g.subscription.as_mut()).ok_or("This group was removed during the update.")?;
        if sub.url != url { return Err("The subscription link changed during the update. Refresh it again.".into()); }
        let fetched = match fetched {
            Ok(fetched) => fetched,
            Err(error) => {
                sub.last_error = Some(error.clone());
                return Ok(Err(error));
            }
        };
        apply_fetched(sub, &fetched);
        let hidden = store.hidden_profiles.get(id).filter(|hidden| !hidden.is_empty());
        let fresh = fetched.profiles.into_iter().filter(|p| hidden.is_none_or(|hidden| !hidden.contains(&subscription::fingerprint(p)))).collect();
        let old: Vec<Profile> = store.profiles.iter().filter(|p| p.group_id == id).cloned().collect();
        let merged = subscription::merge(&old, fresh, id);
        let count = merged.len();
        store.profiles.retain(|p| p.group_id != id);
        store.profiles.extend(merged);
        store.fix_selection();
        Ok(Ok(SubscriptionResult { group_id: id.to_string(), count, skipped: fetched.skipped }))
    })?
}

fn apply_fetched(sub: &mut Subscription, f: &subscription::Fetched) {
    sub.updated_at = Some(now_ms());
    sub.last_error = None;
    sub.upload = f.upload;
    sub.download = f.download;
    sub.total = f.total;
    sub.expire = f.expire;
    if let Some(hours) = f.interval_hours {
        sub.interval_hours = hours.clamp(1, 168);
    }
}

/// Updates due subscriptions in the background.
async fn subscription_updater(app: AppHandle) {
    tokio::time::sleep(Duration::from_secs(30)).await;
    loop {
        let due: Vec<String> = {
            let state = app.state::<AppState>();
            let store = state.store.lock().unwrap();
            let now = now_ms();
            store
                .groups
                .iter()
                .filter(|g| g.subscription.as_ref().is_some_and(|s| s.is_due(now)))
                .map(|g| g.id.clone())
                .collect()
        };
        for id in &due {
            let result = refresh_subscription(&app, id).await;
            let state = app.state::<AppState>();
            match result {
                Ok(r) => connection::log(&state, format!("[app] Subscription updated: {} servers", r.count)),
                Err(e) => connection::log(&state, format!("[app] Subscription update failed: {e}")),
            }
        }
        if !due.is_empty() {
            let _ = app.emit("groups-changed", ());
        }
        tokio::time::sleep(SUBSCRIPTION_CHECK).await;
    }
}

/// When connected, diagnostic and subscription requests go through the connection, always to the server
/// (split tunnel rules don't apply to Phi2ray's own requests).
fn proxy_port(state: &AppState) -> Result<Option<probe::LocalProxy>, String> {
    if let Some(proxy) = connection::internal_proxy(state) { return Ok(Some(proxy)); }
    if state.link.lock().unwrap().is_some() || state.blocked.load(Ordering::SeqCst)
        || state.store.lock().unwrap().settings.absolute_mode || absolute::marker(state).exists() {
        return Err("Wait until the protected connection is ready.".into());
    }
    Ok(None)
}

async fn with_connection_route<T, F>(
    app: AppHandle,
    request: impl FnOnce(Option<probe::LocalProxy>) -> F + Send + 'static,
) -> Result<T, String>
where
    T: Send + 'static,
    F: std::future::Future<Output = Result<T, String>> + Send + 'static,
{
    enum Routed<T, F> {
        Direct(T),
        Proxied(F),
    }
    // Keep idle-only direct requests inside the same guard used to change the connection.
    // An already-proxied request can finish independently and never falls back to direct.
    let routed = blocking(app, move |_, state| {
        let _idle = state.switching.try_lock().map_err(|_| "Wait until the connection is ready.".to_string())?;
        match proxy_port(state)? {
            Some(proxy) => Ok(Routed::Proxied(request(Some(proxy)))),
            None => tauri::async_runtime::block_on(request(None)).map(Routed::Direct),
        }
    }).await??;
    match routed {
        Routed::Direct(result) => Ok(result),
        Routed::Proxied(request) => request.await,
    }
}

pub(crate) const CONNECTION_CHANGING: &str = "The connection is changing. Try again in a moment.";

/// Runs `work` directly, only while nothing is connected or blocked and as long as `wanted`.
///
/// Unlike `with_connection_route` this doesn't hold `switching`: it is for work that takes
/// seconds or more, and pressing connect must never wait for it. The work is dropped as soon as
/// a connection change begins instead.
async fn while_idle<T: Send + 'static>(
    app: &AppHandle,
    work: impl std::future::Future<Output = Result<T, String>> + Send + 'static,
    wanted: impl Fn() -> bool,
) -> Result<T, String> {
    let generation = blocking(app.clone(), |_, state| {
        let _idle = state.switching.try_lock().map_err(|_| CONNECTION_CHANGING.to_string())?;
        match proxy_port(state)? {
            Some(_) => Err(CONNECTION_CHANGING.to_string()),
            None => Ok(state.generation.load(Ordering::SeqCst)),
        }
    }).await??;
    let mut task = tauri::async_runtime::spawn(work);
    loop {
        if let Ok(done) = tokio::time::timeout(Duration::from_millis(100), &mut task).await {
            return done.map_err(|e| e.to_string())?;
        }
        let state = app.state::<AppState>();
        if !wanted() || state.generation.load(Ordering::SeqCst) != generation || state.switching.try_lock().is_err() {
            task.abort();
            return Err(CONNECTION_CHANGING.into());
        }
    }
}

/// Through the connection when there is one; otherwise directly, while idle.
async fn with_update_route<T, F>(app: &AppHandle, request: impl FnOnce(Option<probe::LocalProxy>) -> F) -> Result<T, String>
where
    T: Send + 'static,
    F: std::future::Future<Output = Result<T, String>> + Send + 'static,
{
    match blocking(app.clone(), |_, state| proxy_port(state)).await?? {
        Some(proxy) => request(Some(proxy)).await,
        None => while_idle(app, request(None), || true).await,
    }
}

async fn fetch_subscription(app: &AppHandle, url: &str) -> Result<subscription::Fetched, String> {
    let url = url.to_owned();
    with_connection_route(app.clone(), move |proxy| async move {
        subscription::fetch(&url, proxy.as_ref()).await
    }).await
}

// ---------- Settings ----------

#[tauri::command]
async fn update_settings(app: AppHandle, patch: serde_json::Map<String, serde_json::Value>) -> Result<Settings, String> {
    let retry_absolute = patch.get("absoluteMode").and_then(serde_json::Value::as_bool) == Some(false);
    blocking(app, move |app, state| edit_settings(app, state, retry_absolute, |settings| {
        *settings = settings.patched(patch)?;
        Ok(())
    }))
    .await?
}

/// Checks, applies and saves new settings. Blocking: changing the kill switch or console
/// control can take a moment. Returns the cleaned-up version (e.g. canonical split tunnel
/// entries).
pub(crate) fn edit_settings(
    app: &AppHandle,
    state: &AppState,
    retry_absolute: bool,
    edit: impl FnOnce(&mut Settings) -> Result<(), String>,
) -> Result<Settings, String> {
    // Share the connection lock so no connect/disconnect observes a half-applied update.
    let _guard = state.switching.lock().unwrap();
    let mut settings = state.store.lock().unwrap().settings.clone();
    let previous = settings.clone();
    edit(&mut settings)?;
    settings.validate()?;
    settings.split.normalize()?;
    let kill_switch_changed = previous.kill_switch != settings.kill_switch;
    let console_changed = previous.console != settings.console;
    let autostart_changed = previous.autostart != settings.autostart;
    let absolute_changed = previous.absolute_mode != settings.absolute_mode;
    if absolute_changed && settings.absolute_mode && state.delay_testing.load(Ordering::SeqCst) {
        return Err("Wait for the server tests to finish before enabling Absolute.".into());
    }
    if previous.absolute_mode && settings.absolute_mode
        && previous.absolute_browser_location != settings.absolute_browser_location
    {
        return Err("Turn off Absolute before changing its browser location protection.".into());
    }
    let recovery_pending = !previous.absolute_mode &&
        (absolute::marker(state).exists() || state.absolute.lock().unwrap().phase == "error");
    let release_absolute = !settings.absolute_mode && (absolute_changed || (retry_absolute && recovery_pending));
    if absolute_changed || release_absolute || (settings.absolute_mode && previous.absolute_timezone != settings.absolute_timezone) {
        if settings.absolute_mode {
            platform::elevate()?;
            connection::prepare_absolute_entry(state, &settings);
            if let Err(e) = connection::absolute_barrier(state, &settings, false)
                .map(|_| {
                    connection::teardown(state);
                    state.blocked.store(true, Ordering::SeqCst);
                })
                .and_then(|_| absolute::arm(state, &settings))
            {
                absolute::phase(state, "error", Some(e.clone()));
                return Err(e);
            }
        } else {
            // Keep the barrier until all system state has been restored successfully.
            if let Err(e) = connection::absolute_barrier(state, &settings, false) {
                absolute::phase(state, "error", Some(e.clone()));
                return Err(e);
            }
            connection::teardown(state);
            state.blocked.store(true, Ordering::SeqCst);
            if let Err(e) = absolute::restore_owned(state) {
                absolute::phase(state, "error", Some(e.clone()));
                return Err(e);
            }
        }
    }
    let change_firewall = kill_switch_changed && !settings.absolute_mode && !recovery_pending && !release_absolute;
    let mut store = state.store.lock().unwrap();
    store.settings = settings.clone();
    if let Err(e) = store.save(&state.paths.store) {
        store.settings = previous;
        drop(store);
        if absolute_changed { absolute::phase(state,"error",Some("Settings could not be saved; traffic remains protected. Retry the change.".into())); }
        return Err(e);
    }
    drop(store);
    let applied = (|| {
        if console_changed { console::apply(app, settings.console)?; }
        if autostart_changed { autostart::apply(state, settings.autostart)?; }
        if change_firewall { connection::apply_kill_switch(state, &settings)?; }
        Ok::<_, String>(())
    })();
    if let Err(error) = applied {
        let persisted = {
            let mut store = state.store.lock().unwrap();
            store.settings = previous.clone();
            store.save(&state.paths.store).is_ok()
        };
        let console_restored = !console_changed || console::apply(app, previous.console).is_ok();
        let autostart_restored = !autostart_changed || autostart::apply(state, previous.autostart).is_ok();
        let firewall_restored = !change_firewall || connection::apply_kill_switch(state, &previous).is_ok();
        if absolute_changed || release_absolute {
            absolute::phase(state, "error", Some(error.clone()));
        }
        if !firewall_restored {
            connection::log(state, "[app] Previous kill-switch state could not be restored.");
            state.blocked.store(firewall::is_active(), Ordering::SeqCst);
        }
        if !(console_restored && autostart_restored && firewall_restored && persisted) {
            return Err(format!("{error} Some previous settings could not be restored."));
        }
        return Err(error);
    }
    apply_window_settings(app, &settings);
    state.logs.lock().unwrap().set_limit(settings.log_lines as usize);
    if release_absolute {
        if let Err(e) = firewall::disable() {
            absolute::phase(state, "error", Some(e.clone()));
            state.blocked.store(firewall::is_active(), Ordering::SeqCst);
            return Err(e);
        }
        absolute::phase(state, "off", None);
        state.blocked.store(firewall::is_active(),Ordering::SeqCst);
    }
    Ok(settings)
}

fn apply_window_settings(app: &AppHandle, settings: &Settings) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.set_always_on_top(settings.always_on_top);
    }
}

/// Tests DNS-over-HTTPS servers. When connected, through the connection, as VPN mode uses them.
#[tauri::command]
async fn ping_dns(app: AppHandle, servers: Vec<String>) -> Result<Vec<Option<u32>>, String> {
    static DNS_BATCH: Semaphore = Semaphore::const_new(1);
    if servers.len() > 16 { return Err("A DNS test accepts up to 16 servers.".into()); }
    let batch_guard = DNS_BATCH.try_acquire().map_err(|_| "A DNS test is already in progress.")?;
    with_connection_route(app, move |proxy| async move {
        let _batch_guard = batch_guard;
        let mut results = vec![None; servers.len()];
        let mut tasks = tokio::task::JoinSet::new();
        for (offset, batch) in servers.chunks(4).enumerate() {
            for (index, server) in batch.iter().enumerate() {
                let (server, proxy) = (server.clone(), proxy.clone());
                tasks.spawn(async move {
                    (offset * 4 + index, dns::ping(&server, proxy.as_ref()).await.ok().flatten())
                });
            }
            while let Some(result) = tasks.join_next().await {
                if let Ok((index, latency)) = result { results[index] = latency; }
            }
        }
        Ok(results)
    }).await
}

/// Disconnects (restoring the network) and exits.
#[tauri::command]
async fn quit_app(app: AppHandle) -> Result<(), String> {
    // Quitting never gets stuck. If something can't be restored, its recovery record stays: the
    // Absolute recovery guard retries as soon as this process is gone, and the next start does
    // too. Rules that are still in place keep blocking (fail-closed) until then.
    blocking(app, |app, state| {
        if let Err(e) = connection::shutdown(state) {
            connection::log(state, format!("[app] Quit before everything was restored: {e}"));
        }
        app.exit(0);
        Ok(())
    })
    .await?
}

/// Running programs, for picking split tunnel apps.
#[tauri::command]
async fn running_apps() -> Result<Vec<platform::RunningApp>, String> {
    tauri::async_runtime::spawn_blocking(platform::running_apps).await.map_err(|e| e.to_string())
}

#[tauri::command]
fn hide_window(app: AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
}

/// The title bar is drawn by the window itself, so its buttons come here. Minimize keeps the
/// window on the taskbar; the tray button next to it calls `hide_window`. Hiding used to follow
/// a minimize through the resize event, which Windows doesn't always report as minimized, so the
/// same click sometimes went to the taskbar and sometimes to the tray.
#[tauri::command]
fn minimize_window(app: AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.minimize();
    }
}

/// Same as the system close button: asks first while connected.
#[tauri::command]
fn close_window(app: AppHandle) {
    tray::request_quit(&app);
}

// ---------- Connection ----------

/// `pick`: the user pressed connect, rather than choosing this exact server, so the "pick the
/// fastest" setting applies.
#[tauri::command]
async fn connect(app: AppHandle, id: String, pick: Option<bool>) -> Result<Session, String> {
    blocking(app, move |app, state| {
        let id = if pick == Some(true) { fastest::choose(app, state, &id)? } else { id };
        connection::connect(app, state, &id)
    }).await?
}

#[tauri::command]
async fn disconnect(app: AppHandle) -> Result<(), String> {
    blocking(app, |_, state| connection::disconnect(state)).await
}

#[tauri::command]
async fn status(app: AppHandle) -> Result<Status, String> {
    blocking(app, |_, state| Status {
        absolute: state.absolute.lock().unwrap().clone(),
        absolute_supported: cfg!(windows),
        session: state.link.lock().unwrap().as_ref().map(|l| l.session.clone()),
        firewall: firewall::verified(),
        blocked: state.blocked.load(Ordering::SeqCst),
        xray_found: state.paths.xray().exists(),
        tun_found: state.paths.sing_box().exists(),
        elevated: platform::is_elevated(),
        core_error: state.core_error.clone(),
    })
    .await
}

#[tauri::command]
async fn check_connection(app: AppHandle) -> Result<Health, String> {
    blocking(app, |_, state| connection::check_now(state)).await?
}

/// The SOCKS link with its password, asked for only when the user copies it.
#[tauri::command]
fn socks_url(state: State<AppState>) -> Result<String, String> {
    let link = state.link.lock().unwrap();
    let s = &link.as_ref().ok_or("Not connected.")?.session;
    Ok(format!("socks5://{}:{}@127.0.0.1:{}", s.socks_user, s.socks_pass, s.socks_port))
}

#[tauri::command]
fn http_url(state: State<AppState>) -> Result<String, String> {
    let link = state.link.lock().unwrap();
    let s = &link.as_ref().ok_or("Not connected.")?.session;
    match s.mode {
        store::Mode::Manual => Ok(format!("http://{}:{}@127.0.0.1:{}", s.socks_user, s.socks_pass, s.http_port)),
        store::Mode::System => Ok(format!("127.0.0.1:{}", s.http_port)),
        store::Mode::Tun => Err("VPN mode has no HTTP proxy.".into()),
    }
}

/// The only pages the window may open: a fixed list, so the WebView can't open arbitrary URLs.
const LINKS: [(&str, &str); 3] =
    [("github", "https://github.com/Phoenix15049"), ("site", "https://inosila.com/"), ("releases", update::RELEASES_PAGE)];

#[tauri::command]
async fn open_link(name: String) -> Result<(), String> {
    let url = LINKS.iter().find(|(n, _)| *n == name).map(|(_, url)| *url).ok_or("Unknown link.")?;
    platform::open_url(url)
}

// ---------- Updates ----------

/// Checks GitHub now: through the connection when there is one, otherwise directly, since the
/// user asked for it.
#[tauri::command]
async fn check_update(app: AppHandle) -> Result<update::UpdateInfo, String> {
    let version = app.package_info().version.to_string();
    let found = with_update_route(&app, move |proxy| async move {
        update::check(proxy.as_ref(), &version).await
    }).await?;
    *app.state::<AppState>().update.lock().unwrap() = Some(found.clone());
    Ok(found.info)
}

/// Downloads and verifies the release found by the last check, puts it in place of this exe,
/// starts it and exits. Windows single-file builds only.
#[tauri::command]
async fn install_update(app: AppHandle) -> Result<(), String> {
    #[cfg(all(windows, feature = "embed-cores"))]
    {
        static INSTALLING: Semaphore = Semaphore::const_new(1);
        let _one = INSTALLING.try_acquire().map_err(|_| "The update is already being installed.")?;
        let found = app.state::<AppState>().update.lock().unwrap().clone()
            .filter(|found| found.info.installable).ok_or("Check for updates first.")?;
        let asset = found.asset.ok_or("This release has no verifiable Windows file.")?;
        let version = found.info.latest;
        let (download_asset, download_version) = (asset.clone(), version.clone());
        let (window, shown) = (app.clone(), AtomicU64::new(0));
        let progress = move |percent: u64| {
            if shown.swap(percent, Ordering::Relaxed) != percent {
                let _ = window.emit("update-progress", percent);
            }
        };
        let path = with_update_route(&app, move |proxy| async move {
            update::install::download(&download_asset, &download_version, proxy.as_ref(), progress).await
        }).await?;
        blocking(app, move |app, state| {
            update::install::verify(&path, &version)?;
            // The new exe waits for this one to exit before it starts anything.
            update::install::replace_and_start(&path, &asset.sha256)?;
            connection::log(state, format!("[app] Updating to Phi2ray {version}"));
            if let Err(e) = connection::shutdown(state) {
                connection::log(state, format!("[app] {e}"));
            }
            app.exit(0);
            Ok(())
        }).await?
    }
    #[cfg(not(all(windows, feature = "embed-cores")))]
    {
        let _ = app;
        Err("Install updates with your package manager or from the release page.".into())
    }
}

/// Checks for a new release once after Phi2ray opens, then once a day. The first check goes out
/// directly when nothing is connected; the daily ones only ever go through the connection. Off
/// with the setting.
async fn update_checker(app: AppHandle) {
    const MINUTE_MS: u64 = 60 * 1000;
    const DAY_MS: u64 = 24 * 60 * MINUTE_MS;
    const TICK: Duration = Duration::from_secs(10);
    let opened = now_ms();
    let version = app.package_info().version.to_string();
    let mut announced: Option<String> = None;
    let mut retry_at = 0u64;
    let mut failures = 0u32;
    let mut was_connected = false;
    // The window comes first.
    tokio::time::sleep(Duration::from_secs(4)).await;
    loop {
        let state = app.state::<AppState>();
        let now = now_ms();
        let via = connection::internal_proxy(&state);
        if via.is_some() && !was_connected {
            // A new way out, worth trying soon, but not in the middle of connecting.
            retry_at = now + 5000;
            failures = 0;
        }
        was_connected = via.is_some();
        let (enabled, connecting_soon) = {
            let settings = &state.store.lock().unwrap().settings;
            (settings.update_check, settings.auto_connect && settings.selected.is_some() && now.saturating_sub(opened) < MINUTE_MS)
        };
        // Checks by hand count too.
        let last = state.update.lock().unwrap().as_ref().map(|found| found.info.checked_at);
        let due = match last {
            None => via.is_some() || !connecting_soon,
            Some(at) => via.is_some() && now.saturating_sub(at) >= DAY_MS,
        };
        if enabled && due && now >= retry_at {
            let result = match &via {
                Some(proxy) => update::check(Some(proxy), &version).await,
                None => {
                    let version = version.clone();
                    while_idle(&app, async move { update::check(None, &version).await }, || true).await
                }
            };
            match result {
                Ok(found) => {
                    failures = 0;
                    let info = found.info.clone();
                    *state.update.lock().unwrap() = Some(found);
                    if info.newer && announced.as_deref() != Some(info.latest.as_str()) {
                        connection::log(&state, format!("[app] Phi2ray {} is available", info.latest));
                        announced = Some(info.latest.clone());
                        let _ = app.emit("update-available", info);
                    }
                }
                Err(e) => {
                    // Without a connection, being offline is the usual reason and not worth a line.
                    if via.is_some() {
                        connection::log(&state, format!("[app] Update check failed: {e}"));
                    }
                    retry_at = now_ms() + (MINUTE_MS << failures.min(4)).min(15 * MINUTE_MS);
                    failures += 1;
                }
            }
        }
        tokio::time::sleep(TICK).await;
    }
}

/// Only on request: it asks several outside services, so it never runs on its own.
#[tauri::command]
async fn connection_info(app: AppHandle) -> Result<netinfo::Report, String> {
    let (target, generation) = blocking(app.clone(), |_, state| {
        let generation = state.generation.load(Ordering::SeqCst);
        connection::info_target(state).map(|target| (target, generation))
    }).await??;
    let report = netinfo::lookup(target).await?;
    if app.state::<AppState>().generation.load(Ordering::SeqCst) != generation {
        return Err("The connection changed during the IP check. Try again.".into());
    }
    Ok(report)
}

/// The PC's own connection, checked directly and only while nothing is connected or blocked.
#[tauri::command]
async fn check_line(app: AppHandle) -> Result<linecheck::Report, String> {
    // Opening the page again replaces a check that is still running.
    static LATEST: AtomicU64 = AtomicU64::new(0);
    let run = LATEST.fetch_add(1, Ordering::SeqCst) + 1;
    while_idle(&app, linecheck::run(), || LATEST.load(Ordering::SeqCst) == run).await
}

/// Only the lines the window hasn't seen yet; see `LogBuf::page`.
#[tauri::command]
fn get_logs(state: State<AppState>, since: Option<u64>) -> xray::LogPage {
    state.logs.lock().unwrap().page(since)
}

#[tauri::command]
fn clear_logs(state: State<AppState>) {
    state.logs.lock().unwrap().clear();
}

/// Tests the given profiles (all if `ids` is empty) and emits a `delay` event per result.
#[tauri::command]
async fn test_delays(app: AppHandle, ids: Vec<String>) -> Result<(), String> {
    run_delay_tests(&app, ids, |_| {}).await
}

/// Marks a server test as running for as long as any part of it exists.
struct TestBatch(AppHandle);

impl Drop for TestBatch {
    fn drop(&mut self) {
        self.0.state::<AppState>().delay_testing.store(false, Ordering::SeqCst);
    }
}

/// What the tests need, taken together before the first one starts.
#[derive(Clone)]
struct TestSetup {
    app: AppHandle,
    target: Arc<delay::TestTarget>,
    exe: PathBuf,
    assets: PathBuf,
    _batch: Arc<TestBatch>,
}

/// The profiles named by `ids`, in that order (all if it is empty), and what testing them needs.
/// Only one test runs at a time.
async fn begin_tests(app: &AppHandle, ids: Vec<String>) -> Result<(Vec<Profile>, TestSetup), String> {
    blocking(app.clone(), move |app, state| -> Result<_, String> {
        let _switching = state.switching.lock().unwrap();
        let store = state.store.lock().unwrap();
        if store.settings.absolute_mode || absolute::marker(state).exists() || state.absolute.lock().unwrap().phase == "error" {
            return Err("Direct server tests are unavailable while Absolute protection is on.".into());
        }
        let exe = state.paths.xray();
        if !exe.exists() {
            return Err(format!("Xray core not found. Put {XRAY_EXE} in {}", state.paths.core.display()));
        }
        let target = delay::TestTarget::parse(&store.settings.test_url, store.settings.fragment)?;
        let profiles = if ids.is_empty() {
            store.profiles.clone()
        } else {
            let mut by_id: std::collections::HashMap<&str, &Profile> = store.profiles.iter().map(|p| (p.id.as_str(), p)).collect();
            ids.iter().filter_map(|id| by_id.remove(id.as_str())).cloned().collect()
        };
        if state.delay_testing.swap(true, Ordering::SeqCst) {
            return Err("A server test is already in progress.".into());
        }
        let _batch = Arc::new(TestBatch(app.clone()));
        Ok((profiles, TestSetup { app: app.clone(), target: Arc::new(target), exe, assets: state.paths.core.clone(), _batch }))
    }).await?
}

impl TestSetup {
    /// The profile as a core can use it: checked, and with its address looked up when the core
    /// can't do that itself.
    async fn prepare(&self, p: Profile) -> Option<Profile> {
        match p.validated() {
            Err(error) => {
                xray::push_log(&self.app.state::<AppState>().logs, format!("[app] {error}"));
                None
            }
            Ok(p) if p.uses_bridge()
                || (p.protocol == parser::Protocol::Wireguard && p.address.parse::<std::net::IpAddr>().is_err()) => {
                blocking(self.app.clone(), move |_, state| {
                    connection::resolve_profile_server(state, &p).map(|ip| connection::pin_address(&p, ip))
                }).await.ok().and_then(Result::ok)
            }
            Ok(p) => Some(p),
        }
    }
}

/// Tests the given profiles (all if `ids` is empty). Each result is emitted as a `delay` event
/// for the window and handed to `on_result`. Dropping this ends the tests still running.
pub(crate) async fn run_delay_tests(
    app: &AppHandle,
    ids: Vec<String>,
    on_result: impl Fn(&DelayResult) + Send + Sync + 'static,
) -> Result<(), String> {
    let (profiles, setup) = begin_tests(app, ids).await?;
    let on_result = Arc::new(on_result);
    run_windowed(profiles, DELAY_TEST_PARALLEL, |p| {
        let (setup, on_result) = (setup.clone(), on_result.clone());
        async move {
            let id = p.id.clone();
            let ms = match setup.prepare(p).await {
                Some(profile) => delay::test(&setup.exe, &setup.assets, &profile, &setup.target).await,
                None => None,
            };
            let result = DelayResult { id, ms };
            on_result(&result);
            let _ = setup.app.emit("delay", result);
        }
    }).await;
    Ok(())
}

/// Counts detailed tests; a test ends early once its number is no longer the latest.
static SERVER_TEST: AtomicU64 = AtomicU64::new(0);

/// The detailed test of the given servers (`servertest.rs`), with a download of `megabytes` each
/// unless it is 0. Progress arrives as `server-test` events. Stops early on `stop_server_test`.
#[tauri::command]
async fn test_servers(app: AppHandle, ids: Vec<String>, megabytes: u32) -> Result<(), String> {
    if ids.is_empty() || (megabytes != 0 && !servertest::SIZES.contains(&megabytes)) {
        return Err("Invalid server test.".into());
    }
    let run = SERVER_TEST.fetch_add(1, Ordering::SeqCst) + 1;
    let (profiles, setup) = begin_tests(&app, ids).await?;
    let mut task = tauri::async_runtime::spawn(run_server_tests(setup, profiles, megabytes));
    loop {
        if let Ok(done) = tokio::time::timeout(Duration::from_millis(100), &mut task).await {
            return done.map_err(|e| e.to_string());
        }
        if SERVER_TEST.load(Ordering::SeqCst) != run {
            task.abort();
            // The next test can start as soon as this returns, so wait for the last core to end.
            for _ in 0..50 {
                if !app.state::<AppState>().delay_testing.load(Ordering::SeqCst) { break; }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            return Ok(());
        }
    }
}

#[tauri::command]
fn stop_server_test() {
    SERVER_TEST.fetch_add(1, Ordering::SeqCst);
}

async fn run_server_tests(setup: TestSetup, profiles: Vec<Profile>, megabytes: u32) {
    use servertest::{Progress, Quality};
    let working = Arc::new(Mutex::new(Vec::<(Profile, Quality)>::new()));
    let order: Vec<String> = profiles.iter().map(|p| p.id.clone()).collect();
    run_windowed(profiles, DELAY_TEST_PARALLEL, |p| {
        let (setup, working) = (setup.clone(), working.clone());
        async move {
            let id = p.id.clone();
            let emit = |progress: Progress| { let _ = setup.app.emit("server-test", progress); };
            emit(Progress { id: id.clone(), stage: "measuring", quality: None, speed: None });
            let prepared = setup.prepare(p).await;
            let quality = match &prepared {
                Some(profile) => servertest::measure(&setup.exe, &setup.assets, profile, &setup.target).await,
                None => Quality::default(),
            };
            // The list on the main page shows the same number as after an ordinary test.
            let _ = setup.app.emit("delay", DelayResult { id: id.clone(), ms: quality.first });
            let download = megabytes != 0 && quality.answered > 0;
            emit(Progress { id, stage: if download { "waiting" } else { "done" }, quality: Some(quality.clone()), speed: None });
            if let Some(profile) = prepared.filter(|_| download) {
                working.lock().unwrap().push((profile, quality));
            }
        }
    }).await;
    let mut working = std::mem::take(&mut *working.lock().unwrap());
    working.sort_by_key(|(p, _)| order.iter().position(|id| *id == p.id));
    for (profile, quality) in working {
        let emit = |stage, speed| {
            let _ = setup.app.emit("server-test", Progress { id: profile.id.clone(), stage, quality: Some(quality.clone()), speed });
        };
        emit("downloading", None);
        let speed = servertest::download(&setup.exe, &setup.assets, &profile, &setup.target, megabytes).await;
        emit("done", speed);
    }
}

/// Runs `work` for every item with at most `limit` running at once. A sliding window: each one
/// that ends frees its slot for the next item straight away, so a single server that runs into
/// its timeout holds up only its own slot, not the finished tests next to it.
///
/// Dropping the future ends everything that is still running.
async fn run_windowed<T, F>(items: Vec<T>, limit: usize, work: impl Fn(T) -> F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let slots = Arc::new(Semaphore::new(limit.max(1)));
    let mut tasks = tokio::task::JoinSet::new();
    for item in items {
        // The semaphore is never closed, so this only waits for a free slot.
        let Ok(slot) = slots.clone().acquire_owned().await else { break };
        let job = work(item);
        tasks.spawn(async move {
            let _slot = slot;
            job.await;
        });
    }
    while tasks.join_next().await.is_some() {}
}

#[cfg(test)]
#[test]
fn dropping_windowed_tests_ends_the_running_ones() {
    use std::sync::atomic::AtomicUsize;
    let finished = Arc::new(AtomicUsize::new(0));
    let alive = Arc::new(());
    let (f, a) = (finished.clone(), alive.clone());
    tauri::async_runtime::block_on(async move {
        let work = run_windowed((0..4).collect(), 2, move |_: u32| {
            let (finished, alive) = (f.clone(), a.clone());
            async move {
                let _alive = alive;
                tokio::time::sleep(Duration::from_millis(300)).await;
                finished.fetch_add(1, Ordering::SeqCst);
            }
        });
        assert!(tokio::time::timeout(Duration::from_millis(50), work).await.is_err());
        tokio::time::sleep(Duration::from_millis(500)).await;
    });
    assert_eq!(finished.load(Ordering::SeqCst), 0);
    assert_eq!(Arc::strong_count(&alive), 1);
}

#[cfg(test)]
#[test]
fn windowed_tests_refill_a_slot_as_soon_as_it_frees() {
    use std::sync::atomic::AtomicUsize;
    let running = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let finished = Arc::new(Mutex::new(Vec::new()));
    let (r, m, f) = (running.clone(), most.clone(), finished.clone());
    tauri::async_runtime::block_on(run_windowed((0..8).collect(), 3, move |i: u32| {
        let (running, most, finished) = (r.clone(), m.clone(), f.clone());
        async move {
            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
            most.fetch_max(now, Ordering::SeqCst);
            // The first item is the slow server; the rest answer quickly.
            tokio::time::sleep(Duration::from_millis(if i == 0 { 400 } else { 20 })).await;
            running.fetch_sub(1, Ordering::SeqCst);
            finished.lock().unwrap().push(i);
        }
    }));
    let finished = finished.lock().unwrap();
    assert_eq!(finished.len(), 8);
    assert!(most.load(Ordering::SeqCst) <= 3, "never more than the limit at once");
    // With fixed batches items 3..8 would wait for item 0; in a window they all end before it.
    assert_eq!(finished.last(), Some(&0));
}

// ---------- Usage log ----------

/// Finished connections of the last 30 days, oldest first. The running one isn't included; the
/// window adds it from the status it already has.
#[tauri::command]
fn get_usage(state: State<AppState>) -> Vec<usage::UsageRecord> {
    let mut store = state.store.lock().unwrap();
    usage::prune(&mut store.usage, now_ms());
    store.usage.clone()
}

#[tauri::command]
fn clear_usage(state: State<AppState>) -> Result<(), String> {
    edit_library(&state, |store| {
        store.usage.clear();
        Ok(())
    })
}

#[tauri::command]
async fn about(app: AppHandle) -> Result<AboutInfo, String> {
    let version = app.package_info().version.to_string();
    blocking(app, move |_, state| {
        // Only run a core binary after its hash check passed.
        let core_version = |exe: PathBuf| {
            xray::version(&exe)
        };
        AboutInfo {
            app: version,
            xray: core_version(state.paths.xray()),
            sing_box: core_version(state.paths.sing_box()),
            core_dir: state.paths.core.display().to_string(),
            data_dir: state.paths.data.display().to_string(),
        }
    })
    .await
}

#[tauri::command]
fn relaunch_as_admin(app: AppHandle) -> Result<(), String> {
    platform::relaunch_as_admin()?;
    // On Linux the app stays as it is: the helper is what needed starting.
    if cfg!(windows) {
        app.exit(0);
    }
    Ok(())
}

fn clean_name(name: &str) -> Result<String, String> {
    let name: String = name.trim().chars().take(60).collect();
    if name.is_empty() {
        Err("Please enter a name.".into())
    } else {
        Ok(name)
    }
}

fn new_id() -> String {
    hex::encode(rand::thread_rng().gen::<[u8; 8]>())
}

/// Single-exe builds keep the store and proxy backup in `Program Files\Phi2ray\data\<account>`.
/// Phi2ray runs as administrator, and writing in the user's own AppData would let any program
/// running as that user redirect the writes with links. Under Program Files only administrators
/// can change anything; the store stays encrypted for the account (DPAPI) as before.
#[cfg(windows)]
fn admin_data_dir(base: &Path) -> Result<PathBuf, String> {
    let sid = platform::current_user_sid().ok_or("Cannot identify the Windows account.")?;
    let data = base.join("data");
    let user = data.join(sid);
    for dir in [base, &data, &user, &base.join("sing-box")] {
        platform::create_admin_directory(dir)?;
    }
    for name in ["store.bin", "store.tmp", "proxy-backup.json", "proxy-backup.tmp", "absolute-backup.json"] {
        let entry = user.join(name);
        match std::fs::symlink_metadata(&entry) {
            Ok(_) => platform::check_admin_entry(&entry)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(format!("Cannot inspect {}: {e}", entry.display())),
        }
    }
    Ok(user)
}

fn find_core_dir(app: &AppHandle) -> PathBuf {
    let mut candidates = Vec::new();
    if let Ok(dir) = app.path().resource_dir() {
        candidates.push(dir.join("core"));
    }
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.to_path_buf())) {
        candidates.push(dir.join("core"));
    }
    #[cfg(not(windows))]
    {
        candidates.insert(0, PathBuf::from("/usr/lib/phi2ray"));
        if let Some(app_dir) = std::env::var_os("APPDIR") {
            candidates.insert(1, PathBuf::from(app_dir).join("usr/lib/phi2ray"));
        }
    }
    #[cfg(debug_assertions)]
    candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("core"));

    let fallback = candidates.last().cloned().unwrap_or_else(|| PathBuf::from("core"));
    candidates.into_iter().find(|d| d.join(XRAY_EXE).exists()).unwrap_or(fallback)
}

/// Runs before anything else on Windows, while this is the only thread. Release builds run
/// elevated, often from Downloads, so they trust neither the inherited environment nor DLLs
/// next to the exe; see `platform::drop_untrusted_environment` and `platform::lock_own_exe`.
#[cfg(windows)]
fn harden_windows_process() -> Result<(), String> {
    #[cfg(not(debug_assertions))]
    {
        use windows_sys::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};
        // Libraries loaded by name at run time come from System32 only. The link flag in
        // build.rs covers the exe's own imports; this covers later LoadLibrary calls.
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
        platform::drop_untrusted_environment();
    }
    platform::lock_own_exe()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(windows)]
    let exe_lock = harden_windows_process();
    if absolute::watchdog_entry() { return; }
    // A freshly updated exe first waits for the old one to finish exiting.
    #[cfg(windows)]
    update::after_update();
    // WebKitGTK draws an empty window with NVIDIA's driver unless this is off.
    #[cfg(not(windows))]
    if Path::new("/proc/driver/nvidia").exists() && std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
    }
    let builder = tauri::Builder::default();
    // Opening the exe again brings the running window forward instead of starting a second copy
    // (two copies would fight over the tunnel and the firewall). Release builds only: in
    // development the "restart as administrator" flow briefly needs two instances.
    #[cfg(not(debug_assertions))]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| tray::show_window(app)));

    builder
        .setup(move |app| {
            let data = app.path().app_data_dir()?;
            let paths = Paths {
                store: data.join("store.bin"),
                proxy_marker: data.join("proxy-backup.json"),
                core: find_core_dir(app.handle()),
                work: data.join("sing-box"),
                data,
            };
            let logs: Logs = Arc::new(Mutex::new(xray::LogBuf::default()));
            #[cfg(not(windows))]
            {
                helper::init(logs.clone());
                store::set_key_folder(paths.data.clone());
            }
            // Single-exe builds unpack their cores first; other builds use the core folder.
            // When unpacking fails they run no core at all: never one found next to the exe,
            // where anyone could have put it.
            #[cfg_attr(not(windows), allow(unused_mut))]
            let mut paths = paths;
            let core_error = match cores::target_dir() {
                None => {
                    std::fs::create_dir_all(&paths.data)?;
                    None
                }
                #[cfg(windows)]
                Some(target) => {
                    let (dir, secure, work) = target.and_then(|dir| {
                        let parent = dir.parent().ok_or("Cannot find Phi2ray's protected directory.")?;
                        let secure = admin_data_dir(parent)?;
                        let work = parent.join("sing-box");
                        Ok((dir, secure, work))
                    }).inspect_err(|error| platform::show_startup_error(error))?;
                    paths.work = work;
                    if platform::check_write_target(&paths.store).is_ok() {
                        Store::migrate(&paths.store, &secure.join("store.bin"));
                    }
                    paths.store = secure.join("store.bin");
                    paths.proxy_marker = secure.join("proxy-backup.json");
                    paths.data = secure;
                    paths.core = dir;
                    cores::install(&paths.core).err()
                }
                #[cfg(not(windows))]
                Some(_) => unreachable!("Embedding cores is Windows-only"),
            };
            if let Some(e) = &core_error {
                logs.lock().unwrap().push(format!("[app] {e}"));
            }
            #[cfg(windows)]
            {
                if let Err(e) = &exe_lock {
                    logs.lock().unwrap().push(format!("[app] {e}"));
                }
            }
            // Recover only from the current data directory.
            if let Err(e) = proxy::restore(&paths.proxy_marker) {
                logs.lock().unwrap().push(format!("[app] {e}"));
            }
            // Kill switch rules left by a crash keep blocking until the user reconnects or unblocks.
            let blocked = firewall::recover();
            if blocked {
                logs.lock().unwrap().push(
                    "[app] Phi2ray closed unexpectedly while the kill switch was on. The internet stays blocked until you reconnect or unblock.".into(),
                );
            }
            let recovery_error = absolute::recover(&paths.data.join("absolute-backup.json")).err();
            let store = Store::load(&paths.store);
            let invalid = store.profiles.iter().filter(|p| p.validated().is_err()).count();
            if invalid != 0 {
                logs.lock().unwrap().push(format!("[app] {invalid} saved profile(s) have invalid or unsupported settings. They stay in the library and cannot start a core."));
            }
            #[cfg(not(windows))]
            if store::uses_file_key() {
                logs.lock().unwrap().push("[app] Store encryption uses a local key file. Keep it separate from store backups.".into());
            }
            let absolute_enabled = store.settings.absolute_mode;
            let core_error = core_error.or_else(|| {
                store.locked.then(|| "Your saved servers are locked. Unlock your keyring and restart Phi2ray.".to_string())
            });
            app.manage(AppState {
                absolute_guard: Mutex::new(None),
                delay_testing: AtomicBool::new(false),
                update: Mutex::new(None),
                absolute: Mutex::new(absolute::Status {phase: if recovery_error.is_some() {"error"} else if absolute_enabled {"armed"} else {"off"}.into(), error: recovery_error, ..Default::default()}),
                store: Mutex::new(store),
                core: Mutex::new(Core::new(logs.clone())),
                link: Mutex::new(None),
                confirmed_server: Mutex::new(None),
                prepared_absolute_server: Mutex::new(None),
                generation: AtomicU64::new(0),
                blocked: AtomicBool::new(blocked),
                logs,
                switching: Mutex::new(()),
                core_error,
                paths,
            });
            tauri::async_runtime::spawn(subscription_updater(app.handle().clone()));
            tauri::async_runtime::spawn(update_checker(app.handle().clone()));
            #[cfg(all(windows, feature = "embed-cores"))]
            update::install::clean();
            let settings = app.state::<AppState>().store.lock().unwrap().settings.clone();
            if settings.absolute_mode {
                let state = app.state::<AppState>();
                if let Err(e) = connection::absolute_barrier(&state, &settings, false).and_then(|_| absolute::arm(&state, &settings)) {
                    absolute::phase(&state, "error", Some(e.clone()));
                    connection::log(&state, format!("[absolute] Startup protection failed: {e}"));
                    // Do not start ordinary connections after a failed protected startup.
                    state.store.lock().unwrap().settings.auto_connect = false;
                }
                state.blocked.store(firewall::is_active(), Ordering::SeqCst);
            }
            apply_window_settings(app.handle(), &settings);
            app.state::<AppState>().logs.lock().unwrap().set_limit(settings.log_lines as usize);
            tray::create(app.handle())?;
            console::startup(app.handle());
            autostart::startup(&app.state::<AppState>());
            // `phi2ray start` and the sign-in task launch the app into the tray; otherwise the window opens.
            if !std::env::args().any(|a| a == "--hidden") {
                tray::show_window(app.handle());
            }
            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                tray::request_quit(window.app_handle());
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            import_links,
            read_config_archive,
            update_profile,
            move_library_item,
            set_group_sort,
            export_library_item,
            delete_profile,
            create_group,
            update_group,
            delete_group,
            add_subscription,
            update_subscription,
            update_settings,
            connect,
            disconnect,
            status,
            check_connection,
            connection_info,
            check_line,
            socks_url,
            http_url,
            open_link,
            get_logs,
            clear_logs,
            test_delays,
            test_servers,
            stop_server_test,
            share_profile,
            scan_screen,
            read_qr,
            create_backup,
            read_backup,
            restore_backup,
            about,
            relaunch_as_admin,
            ping_dns,
            get_usage,
            clear_usage,
            check_update,
            install_update,
            quit_app,
            hide_window,
            minimize_window,
            close_window,
            running_apps
        ])
        .build(tauri::generate_context!())
        .expect("error while building Phi2ray")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                if let Some(state) = app.try_state::<AppState>() {
                    if let Err(e) = connection::shutdown(&state) { connection::log(&state, format!("[absolute] Exit recovery failed: {e}")); }
                }
            }
        });
}
