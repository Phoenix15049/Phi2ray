//! Connecting, disconnecting, and the supervisor that keeps a connection alive.
//!
//! Leak protection rules:
//! - When something fails while connected, the tunnel (or system proxy) stays in place and
//!   dependent routes are withdrawn before the connection is rebuilt.
//! - With the kill switch on, the firewall stays up through every restart, and even after
//!   giving up, until the user disconnects.

use std::net::{IpAddr, TcpListener, ToSocketAddrs};
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::distributions::Alphanumeric;
use rand::Rng;
use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, Manager};

use crate::parser::{wireguard, Profile, Protocol, VerifiedEntry};
use crate::probe::{self, ExitInfo, LocalProxy};
use crate::store::{Mode, Settings};
use crate::xray::{SING_BOX_EXE, XRAY_EXE};
use crate::{config, firewall, platform, proxy, tun, AppState};

/// Returned by `connect` when the chosen options need an elevated process.
pub const ADMIN_REQUIRED: &str = "ADMIN_REQUIRED";

const HEALTHY_INTERVAL: Duration = Duration::from_secs(15);
const UNHEALTHY_INTERVAL: Duration = Duration::from_secs(5);
/// Failed checks in a row before xray is restarted. When restarts don't help (the server
/// itself is down), each further one waits twice as long, up to `MAX_FAILURES << 3` checks:
/// every restart drops all open connections, so restarting every 15 seconds only hurts.
const MAX_FAILURES: u32 = 3;
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// A remembered server address is only used as a fallback for this long.
const RESOLVED_MAX_AGE_SECS: u64 = 30 * 86_400;
/// How old a remembered address may get before a successful lookup saves it again.
const RESOLVED_REFRESH_SECS: u64 = 6 * 3600;
/// When encrypted DNS fails, an address confirmed this recently is used before asking the
/// network's DNS, which would see the server's name.
const RESOLVED_RECENT_SECS: u64 = 7 * 86_400;
const CONFIRMED_SERVER_MAX_AGE: Duration = Duration::from_secs(120);
const PREPARED_SERVER_MAX_AGE: Duration = Duration::from_secs(15);
const SAVED_ENTRY_MAX_AGE_SECS: u64 = 24 * 3600;
const SAVED_ENTRY_REFRESH_SECS: u64 = 1800;

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkState {
    Connected,
    Reconnecting,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Health {
    pub ok: bool,
    pub ms: Option<u32>,
    /// Unix time in milliseconds.
    pub checked_at: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    pub profile_id: String,
    pub mode: Mode,
    pub socks_port: u16,
    pub http_port: u16,
    /// Never sent with the status the window polls; only on request (copying the SOCKS link).
    #[serde(skip_serializing)]
    pub socks_user: String,
    #[serde(skip_serializing)]
    pub socks_pass: String,
    /// Unix time in milliseconds.
    pub started_at: u64,
    /// When the user's connection began. Unlike `started_at` it survives automatic restarts, so
    /// the usage log sees one connection.
    pub connected_at: u64,
    pub state: LinkState,
    pub health: Option<Health>,
    pub exit: Option<ExitInfo>,
    pub reconnects: u32,
    pub kill_switch: bool,
    pub traffic: Traffic,
    /// Times the connection dropped since it was started by hand, newest last, at most
    /// `MAX_OUTAGES`. `outage_count` keeps counting past that.
    pub outages: Vec<Outage>,
    pub outage_count: u32,
}

/// A stretch when traffic stopped getting through (or a core had to be restarted) after the
/// connection was up, until it came back by itself.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Outage {
    /// Unix time in milliseconds.
    pub started_at: u64,
    /// None while it lasts.
    pub ended_at: Option<u64>,
}

/// How many drops a session keeps the times of.
const MAX_OUTAGES: usize = 50;

impl Session {
    /// Starts an outage unless one is already open. Returns whether it did.
    fn begin_outage(&mut self, now: u64) -> bool {
        if self.outages.last().is_some_and(|o| o.ended_at.is_none()) {
            return false;
        }
        self.outage_count = self.outage_count.saturating_add(1);
        self.outages.push(Outage { started_at: now, ended_at: None });
        if self.outages.len() > MAX_OUTAGES {
            self.outages.remove(0);
        }
        true
    }

    /// Takes back an open outage that turned out not to be one.
    fn dismiss_outage(&mut self) {
        if self.outages.last().is_some_and(|o| o.ended_at.is_none()) {
            self.outages.pop();
            self.outage_count = self.outage_count.saturating_sub(1);
        }
    }

    fn end_outage(&mut self, now: u64) {
        if let Some(open) = self.outages.last_mut().filter(|o| o.ended_at.is_none()) {
            open.ended_at = Some(now.max(open.started_at));
        }
    }
}

/// Bytes through the server: current speed (per second) and totals for this session.
#[derive(Clone, Copy, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Traffic {
    pub up_speed: u64,
    pub down_speed: u64,
    pub up_total: u64,
    pub down_total: u64,
}

/// Turns xray's raw counters into speeds and totals. xray's counters restart at zero
/// when it is restarted, so earlier totals are kept as a base.
#[derive(Default)]
struct TrafficMeter {
    base: (u64, u64),
    last_raw: (u64, u64),
    last_at: Option<Instant>,
}

impl TrafficMeter {
    fn sample(&mut self, raw: (u64, u64), now: Instant) -> Traffic {
        if raw.0 < self.last_raw.0 || raw.1 < self.last_raw.1 {
            self.base.0 += self.last_raw.0;
            self.base.1 += self.last_raw.1;
            self.last_raw = (0, 0);
        }
        let secs = self.last_at.map_or(0.0, |t| now.duration_since(t).as_secs_f64());
        let speed = |now: u64, before: u64| if secs > 0.0 { ((now - before) as f64 / secs) as u64 } else { 0 };
        let traffic = Traffic {
            up_speed: speed(raw.0, self.last_raw.0),
            down_speed: speed(raw.1, self.last_raw.1),
            up_total: self.base.0 + raw.0,
            down_total: self.base.1 + raw.1,
        };
        self.last_raw = raw;
        self.last_at = Some(now);
        traffic
    }
}

/// The running connection: what the UI sees plus what's needed to restart its parts.
pub struct Link {
    pub session: Session,
    profile: Profile,
    /// Fingerprint before pinning any endpoint, so a refreshed profile cannot reuse its old IP.
    profile_key: String,
    settings: Settings,
    test_url: String,
    metrics_port: u16,
    metrics_client: Option<reqwest::Client>,
    local_ports: Vec<u16>,
    bridge_port: Option<u16>,
    /// xray's probe inbound, which always goes to the server.
    probe_proxy: LocalProxy,
    /// The server as configured, and the IP xray dials when it was looked up beforehand.
    server_address: String,
    server_port: u16,
    server_ip: Option<IpAddr>,
}

pub(crate) struct ConfirmedServer {
    profile_key: String,
    ip: IpAddr,
    checked: Instant,
}

impl ConfirmedServer {
    fn address_for(&self, profile_key: &str, now: Instant) -> Option<IpAddr> {
        self.address_for_age(profile_key, now, CONFIRMED_SERVER_MAX_AGE)
    }

    fn address_for_age(&self, profile_key: &str, now: Instant, max_age: Duration) -> Option<IpAddr> {
        (self.profile_key == profile_key
            && now.saturating_duration_since(self.checked) <= max_age
            && crate::netinfo::is_public(self.ip))
            .then_some(self.ip)
    }
}

/// The settings transition will stop the old tunnel. Save only the selected profile's
/// encrypted DNS result from that tunnel for the immediate reconnect.
pub(crate) fn prepare_absolute_entry(state: &AppState, settings: &Settings) {
    let profile = {
        let store = state.store.lock().unwrap();
        settings.selected.as_ref()
            .and_then(|id| store.profiles.iter().find(|p| &p.id == id))
            .or_else(|| store.profiles.first())
            .and_then(|p| p.validated().ok())
    };
    if let Some(profile) = profile.filter(|p| crate::absolute::validate_profile(p).is_ok()) {
        prepare_entry_over_active_tunnel(state, &profile, &crate::subscription::fingerprint(&profile));
    }
}

fn prepare_entry_over_active_tunnel(state: &AppState, profile: &Profile, profile_key: &str) {
    if profile.library.absolute_entry_ip.is_some() || profile.address.parse::<IpAddr>().is_ok() {
        return;
    }
    let Some(via) = internal_proxy(state) else { return };
    if can_remember_server(profile) {
        // A working session already knows its dial address. Keep it for the protected probe.
        let live_ip = state.link.lock().unwrap().as_ref().filter(|link| {
            link.profile_key == profile_key && link.probe_proxy.port == via.port
                && link.session.health.as_ref().is_some_and(|health| {
                    health.ok && now_ms().checked_sub(health.checked_at)
                        .is_some_and(|age| age <= CONFIRMED_SERVER_MAX_AGE.as_millis() as u64)
                })
                && !(link.settings.absolute_mode && link.profile.library.absolute_entry_ip.is_some())
        }).and_then(|link| link.server_ip).filter(|ip| crate::netinfo::is_public(*ip));
        if let Some(ip) = live_ip {
            *state.prepared_absolute_server.lock().unwrap() = Some(ConfirmedServer {
                profile_key: profile_key.to_owned(), ip, checked: Instant::now(),
            });
            log(state, "[absolute] Reusing the active connection's entry address for the protected check.");
            return;
        }
    }
    match tauri::async_runtime::block_on(crate::dns::resolve_bootstrap(&profile.address, Some(&via), None, crate::dns::Lookup::Strict)) {
        Ok(ip) => {
            *state.prepared_absolute_server.lock().unwrap() = Some(ConfirmedServer {
                profile_key: profile_key.to_owned(), ip, checked: Instant::now(),
            });
            log(state, "[absolute] Resolved the selected server through the active tunnel before switching.");
        }
        Err(error) => log(state, format!("[absolute] Encrypted DNS through the active tunnel failed: {error}")),
    }
}

fn can_remember_server(profile: &Profile) -> bool {
    if crate::absolute::validate_profile(profile).is_err() {
        return false;
    }
    // A separate download server means a successful probe alone may not prove the primary link.
    if profile.stream.options.as_ref().is_some_and(|stream| {
        let xhttp = &stream["xhttpSettings"];
        xhttp.get("downloadSettings").is_some() || xhttp["extra"].get("downloadSettings").is_some()
    }) {
        return false;
    }
    matches!(profile.stream.security.as_str(), "tls" | "reality")
        // `validate_profile` left only their authenticated ciphers, which need the server's key.
        || matches!(profile.protocol, Protocol::Wireguard | Protocol::Shadowsocks | Protocol::Vmess)
        || (profile.protocol == Protocol::Vless && profile.method.starts_with("mlkem768x25519plus."))
}

fn remember_server(state: &AppState, link: &Link, https_probe_passed: bool) -> Option<(String, VerifiedEntry)> {
    let ip = link.server_ip.filter(|ip| crate::netinfo::is_public(*ip))?;
    if !https_probe_passed || link.session.state != LinkState::Connected || !can_remember_server(&link.profile)
        || (link.settings.absolute_mode && link.profile.library.absolute_entry_ip.is_some())
    {
        return None;
    }
    let profile_key = link.profile_key.clone();
    *state.confirmed_server.lock().unwrap() = Some(ConfirmedServer {
        profile_key: profile_key.clone(), ip, checked: Instant::now(),
    });
    Some((link.session.profile_id.clone(), VerifiedEntry { profile_key, ip, checked_at: now_ms() / 1000 }))
}

fn saved_entry_address(entry: &VerifiedEntry, profile_key: &str, now: u64, max_age: u64) -> Option<IpAddr> {
    (entry.profile_key == profile_key).then_some(())?;
    recent_public_entry(entry.ip, entry.checked_at, now, max_age)
}

fn recent_public_entry(ip: IpAddr, checked_at: u64, now: u64, max_age: u64) -> Option<IpAddr> {
    (crate::netinfo::is_public(ip) && now.checked_sub(checked_at).is_some_and(|age| age <= max_age)).then_some(ip)
}

/// What Absolute dials when the first encrypted lookup gave nothing: an address seen in the last
/// day, then more resolvers, then an address up to 30 days old. An old one may simply not work
/// any more, but it can't do harm: nothing opens until the server has proved who it is.
fn absolute_fallback(state: &AppState, profile: &Profile, profile_key: &str) -> Option<IpAddr> {
    cached_absolute_entry(state, profile, profile_key, SAVED_ENTRY_MAX_AGE_SECS).or_else(|| {
        log(state, "[absolute] Trying more encrypted DNS servers.");
        tauri::async_runtime::block_on(crate::dns::resolve_bootstrap(&profile.address, None, None, crate::dns::Lookup::StrictRetry))
            .map_err(|details| log(state, format!("[absolute] They didn't help either: {details}"))).ok()
    }).or_else(|| cached_absolute_entry(state, profile, profile_key, RESOLVED_MAX_AGE_SECS))
}

fn cached_absolute_entry(state: &AppState, profile: &Profile, profile_key: &str, max_age: u64) -> Option<IpAddr> {
    // DNS caches only supply a dial address. Use them only when the transport authenticates
    // the server, and keep the user traffic gate closed until the new tunnel passes its probe.
    if !can_remember_server(profile) { return None; }
    let now = now_ms() / 1000;
    let confirmed = state.confirmed_server.lock().unwrap().as_ref()
        .and_then(|entry| entry.address_for(profile_key, Instant::now()));
    let verified = confirmed.or_else(|| profile.library.verified_absolute_entry.as_ref()
        .and_then(|entry| saved_entry_address(entry, profile_key, now, max_age)));
    if verified.is_some() {
        log(state, "[absolute] Encrypted DNS unavailable; trying the verified address of this profile.");
        return verified;
    }
    let cached = {
        let store = state.store.lock().unwrap();
        let address = &profile.address;
        store.resolved.get(address).zip(store.resolved_at.get(address))
            .and_then(|(&ip, &at)| recent_public_entry(ip, at, now, max_age))
    };
    if cached.is_some() {
        log(state, "[absolute] Encrypted DNS unavailable; checking an address learned in ordinary mode.");
        return cached;
    }
    #[cfg(windows)]
    if let Some(ip) = crate::dns::cached_public_address(&profile.address) {
        log(state, "[absolute] Encrypted DNS unavailable; checking an address from the local Windows DNS cache.");
        return Some(ip);
    }
    None
}

fn save_verified_entry(state: &AppState, remember: Option<(String, VerifiedEntry)>) {
    if !cfg!(windows) { return; }
    let Some((id, entry)) = remember else { return };
    let Ok(_switching) = state.switching.try_lock() else { return };
    let mut store = state.store.lock().unwrap();
    let Some(index) = store.profiles.iter().position(|p| p.id == id) else { return };
    let saved = &mut store.profiles[index].library.verified_absolute_entry;
    if saved.as_ref().and_then(|old| saved_entry_address(old, &entry.profile_key, entry.checked_at, SAVED_ENTRY_REFRESH_SECS)) == Some(entry.ip) {
        return;
    }
    let old = saved.replace(entry);
    if store.save(&state.paths.store).is_err() {
        store.profiles[index].library.verified_absolute_entry = old;
        log(state, "[absolute] The verified server address could not be saved.");
    }
}

pub(crate) fn parse_absolute_entry_ip(text: &str) -> Result<Option<IpAddr>, String> {
    let text = text.trim();
    if text.is_empty() { return Ok(None); }
    text.parse().ok().filter(|ip| crate::netinfo::is_public(*ip)).map(Some)
        .ok_or_else(|| "Enter a public IPv4 or IPv6 address from the provider.".into())
}

fn is_https_probe(url: &str) -> bool {
    url::Url::parse(url.trim()).is_ok_and(|url| url.scheme() == "https")
}

/// Phi2ray's own way through the server, for subscription downloads and DNS tests.
pub fn internal_proxy(state: &AppState) -> Option<LocalProxy> {
    let (proxy, ports, bridge_port) = {
        let link = state.link.lock().unwrap();
        let link = link.as_ref().filter(|l| l.session.state == LinkState::Connected)?;
        (link.probe_proxy.clone(), link.local_ports.clone(), link.bridge_port)
    };
    let mut core = state.core.lock().unwrap();
    (core.xray_ready(&ports) && core.bridge_ready(bridge_port)).then_some(proxy)
}

/// What the connection info lookup needs: a way through the server, and the server's IP.
pub struct InfoTarget {
    pub via: LocalProxy,
    pub server_address: String,
    pub server_ip: Option<IpAddr>,
}

/// Always goes through xray's probe inbound, so the answer is what the server's side sees
/// in every mode, split tunnel included. Resolving the server here uses the same DNS that
/// xray itself used to reach it.
pub fn info_target(state: &AppState) -> Result<InfoTarget, String> {
    let via = internal_proxy(state).ok_or("The connection is not ready.")?;
    let (address, port, ip) = {
        let link = state.link.lock().unwrap();
        let link = link.as_ref().filter(|l| l.session.state == LinkState::Connected).ok_or("Not connected.")?;
        if link.probe_proxy.port != via.port { return Err("The connection changed. Try again.".into()); }
        (link.server_address.clone(), link.server_port, link.server_ip)
    };
    let ip = ip.or_else(|| resolve_server(state, &address, port).ok());
    Ok(InfoTarget { via, server_address: address, server_ip: ip })
}

pub fn connect(app: &AppHandle, state: &AppState, id: &str) -> Result<Session, String> {
    let _guard = state.switching.lock().unwrap();
    let result = connect_locked(app,state,id);
    if let Err(e) = &result {
        log(state, format!("[app] Connect failed: {e}"));
        if state.store.lock().unwrap().settings.absolute_mode {
            crate::absolute::phase(state,"error",Some(e.clone()));
            state.blocked.store(firewall::is_active(),Ordering::SeqCst);
        }
    }
    result
}

fn connect_locked(app: &AppHandle, state: &AppState, id: &str) -> Result<Session,String> {
    let (mut profile, settings) = {
        let mut store = state.store.lock().unwrap();
        let profile = store.profiles.iter().find(|p| p.id == id).ok_or("Server not found.")?.validated()?;
        store.settings.selected = Some(id.to_string());
        store.save(&state.paths.store)?;
        (profile, crate::absolute::effective(&store.settings))
    };

    let xray_exe = state.paths.xray();
    if !settings.absolute_mode && (crate::absolute::marker(state).exists() || state.absolute.lock().unwrap().phase == "error") {
        return Err("Restore the previous Absolute settings before connecting. See Settings → Protection.".into());
    }
    if settings.absolute_mode { crate::absolute::validate_profile(&profile)?; }
    if !settings.absolute_mode && profile.insecure().is_some() {
        log(state, "[app] This profile has an unencrypted or unverified transport.");
    }
    if profile.protocol == Protocol::Wireguard && settings.mode == Mode::Tun &&
        !settings.ipv6 && !wireguard::permits_ipv4(&profile)
    {
        return Err("This WireGuard profile requires IPv6. Enable IPv6 in VPN settings.".into());
    }
    if !xray_exe.exists() {
        return Err(format!("Xray core not found. Put {XRAY_EXE} in {}", state.paths.core.display()));
    }
    if settings.mode == Mode::Tun && !state.paths.sing_box().exists() {
        return Err(format!(
            "VPN mode needs {SING_BOX_EXE} in {}. Or switch to System proxy mode.",
            state.paths.core.display()
        ));
    }
    if profile.uses_bridge() && !state.paths.sing_box().exists() {
        return Err(format!("This profile needs {SING_BOX_EXE} in {}.", state.paths.core.display()));
    }
    if settings.mode == Mode::Tun || settings.kill_switch {
        platform::elevate()?;
    }
    let profile_key = crate::subscription::fingerprint(&profile);
    let prepared_ip = if settings.absolute_mode {
        prepare_entry_over_active_tunnel(state, &profile, &profile_key);
        absolute_barrier(state, &settings, false)?;
        teardown(state);
        state.blocked.store(true, Ordering::SeqCst);
        state.prepared_absolute_server.lock().unwrap().take()
            .and_then(|entry| entry.address_for_age(&profile_key, Instant::now(), PREPARED_SERVER_MAX_AGE))
    } else { None };

    // The Absolute barrier is already up. Direct lookups are limited to encrypted bootstrap.
    let pin = settings.mode == Mode::Tun || settings.kill_switch || profile.protocol == Protocol::Wireguard || profile.uses_bridge();
    let manual_ip = settings.absolute_mode.then_some(profile.library.absolute_entry_ip).flatten()
        .filter(|ip| crate::netinfo::is_public(*ip) && profile.address.parse::<IpAddr>().is_err());
    let server_ip = if let Some(ip) = manual_ip {
        log(state, "[absolute] Using the configured entry IP for this profile.");
        Some(ip)
    } else if prepared_ip.is_some() {
        prepared_ip
    } else if pin {
        let ip = resolve_profile_server(state, &profile);
        Some(if settings.absolute_mode {
            ip.or_else(|error| absolute_fallback(state, &profile, &profile_key).ok_or(error))?
        } else { ip? })
    } else { None };
    let original_address = profile.address.clone();
    if pin {
        profile.pin_downloads(|address, port| {
            if let Some(ip) = server_ip.filter(|_| address.trim_end_matches('.').eq_ignore_ascii_case(original_address.trim_end_matches('.'))) {
                Ok(ip)
            } else {
                resolve_server(state, address, port)
            }
        })?;
    }
    let profile = match server_ip {
        Some(ip) => pin_address(&profile, ip),
        None => profile,
    };

    // Whether the kill switch was already protecting the user (connected, or holding the
    // internet blocked). A failed switch to another server must not drop that protection.
    let was_protected = firewall::is_active();
    if settings.kill_switch {
        firewall::enable(&firewall_rules(state, &settings))?;
        log(state, "[app] Kill switch on");
    } else if firewall::is_active() {
        firewall::disable()?;
        log(state, "[app] Kill switch off");
    }
    state.blocked.store(false, Ordering::SeqCst);

    // Stop the previous connection (its supervisor exits when the generation changes).
    state.generation.fetch_add(1, Ordering::SeqCst);
    restore_proxy(state);
    state.core.lock().unwrap().stop();
    end_link(state);

    let mut result = start(state, &profile, &settings, &original_address, server_ip, &profile_key);
    if let Err(e) = &result {
        // Random ports: someone grabbed one in the moment before xray did. New ports, once.
        if e.starts_with(crate::xray::PORT_TAKEN) && !settings.fixed_ports {
            log(state, format!("[app] {e} Retrying with new ports."));
            state.core.lock().unwrap().stop();
            result = start(state, &profile, &settings, &original_address, server_ip, &profile_key);
        }
    }
    match result {
        Ok(link) => {
            let session = link.session.clone();
            *state.link.lock().unwrap() = Some(link);
            let generation = state.generation.load(Ordering::SeqCst);
            let app = app.clone();
            thread::spawn(move || supervise(app, generation));
            Ok(session)
        }
        Err(e) => {
            state.core.lock().unwrap().stop();
            restore_proxy(state);
            if settings.absolute_mode || (settings.kill_switch && was_protected) {
                // The previous connection is already gone: keep blocking until the user
                // reconnects or chooses to unblock.
                state.blocked.store(true, Ordering::SeqCst);
                log(state, "[app] The kill switch keeps blocking the internet until you reconnect or disconnect.");
                if settings.absolute_mode { crate::absolute::phase(state, "error", Some(e.clone())); }
            } else {
                // A failed connect from idle leaves the network as it was before.
                if let Err(error) = firewall::disable() {
                    state.blocked.store(true, Ordering::SeqCst);
                    log(state, format!("[app] Could not release the kill switch: {error}"));
                }
            }
            Err(e)
        }
    }
}

/// `profile` may already point at `server_ip`; `original_address` is what the user configured.
fn start(
    state: &AppState,
    profile: &Profile,
    settings: &Settings,
    original_address: &str,
    server_ip: Option<IpAddr>,
    profile_key: &str,
) -> Result<Link, String> {
    let (socks_port, http_port) = if settings.fixed_ports {
        ensure_free(settings.socks_port)?;
        ensure_free(settings.http_port)?;
        (settings.socks_port, settings.http_port)
    } else {
        random_ports()?
    };
    let now = now_ms();
    let session = Session {
        profile_id: profile.id.clone(),
        mode: settings.mode,
        socks_port,
        http_port,
        socks_user: random_string(12),
        socks_pass: random_string(24),
        started_at: now,
        connected_at: now,
        state: LinkState::Connected,
        health: None,
        exit: None,
        reconnects: 0,
        kill_switch: settings.kill_switch,
        traffic: Traffic::default(),
        outages: Vec::new(),
        outage_count: 0,
    };
    let metrics_port = random_port()?;
    let (probe_port, probe_user, probe_pass) = (random_port()?, random_string(12), random_string(24));

    let inbounds = config::Inbounds {
        socks_port,
        http_port,
        socks_user: session.socks_user.clone(),
        socks_pass: session.socks_pass.clone(),
        metrics_port,
        probe_port,
        probe_user: probe_user.clone(),
        probe_pass: probe_pass.clone(),
    };
    let assets = config::Assets {
        geoip: state.paths.core.join("geoip.dat").exists(),
        geosite: state.paths.core.join("geosite.dat").exists(),
    };
    let mut xray_cfg = config::build(profile, &inbounds, settings, &assets);
    let bridge = if profile.uses_bridge() {
        let server = server_ip.ok_or("Missing resolved sing-box server.")?;
        let reserved = [socks_port, http_port, metrics_port, probe_port];
        let port = (0..8).find_map(|_| random_port().ok().filter(|port| !reserved.contains(port)))
            .ok_or("Could not choose a private sing-box bridge port.")?;
        let credentials = LocalProxy { port, user: random_string(24), pass: random_string(24) };
        let config = crate::bridge::config(profile, server, &credentials, settings.mode == Mode::Tun && !settings.ipv6)?;
        xray_cfg["outbounds"][0] = crate::bridge::xray_outbound(&credentials);
        Some((config, port))
    } else {
        None
    };
    let tun_cfg = match (settings.mode, server_ip) {
        (Mode::Tun, Some(server_ip)) => Some(tun::build(&tun::TunInput {
            socks_port,
            socks_user: &session.socks_user,
            socks_pass: &session.socks_pass,
            server_ip,
            xray_exe: &state.paths.xray(),
            core_uid: platform::core_uid(),
            local_dns: platform::system_dns(),
            settings,
        })?),
        _ => None,
    };

    log(state, format!("[app] Connecting to {} ({:?} mode)", profile.name, settings.mode));
    // VPN mode has no HTTP inbound: nothing needs it, and it would be a password-less way in.
    let mut local_ports = vec![socks_port, probe_port, metrics_port];
    if settings.mode != Mode::Tun {
        local_ports.push(http_port);
    }
    let proxy = LocalProxy { port: probe_port, user: probe_user, pass: probe_pass };
    let metrics_client = probe::client(Some(&LocalProxy {
        port: metrics_port, user: proxy.user.clone(), pass: proxy.pass.clone(),
    })).ok();
    start_parts(state, settings, &xray_cfg, tun_cfg.as_ref(), &local_ports, &proxy, server_ip, bridge.as_ref())?;
    Ok(Link {
        session,
        profile: profile.clone(),
        profile_key: profile_key.to_owned(),
        settings: settings.clone(),
        test_url: settings.test_url.clone(),
        metrics_port,
        metrics_client,
        local_ports,
        bridge_port: bridge.map(|(_, port)| port),
        probe_proxy: proxy,
        server_address: original_address.to_string(),
        server_port: profile.port,
        server_ip,
    })
}

pub(crate) fn gated_config(config: &Value) -> Value {
    let mut cfg = config.clone();
    cfg["routing"]["rules"].as_array_mut().unwrap().insert(2, serde_json::json!({
        "type":"field", "inboundTag":["socks","http"], "outboundTag":"block"
    }));
    cfg
}

#[derive(Clone,Copy,Debug,PartialEq)]
enum AbsoluteStep { Barrier, Stop, ProbeOnly, Timezone, UserProxy, Tunnel, Activate }

fn absolute_steps(mut step: impl FnMut(AbsoluteStep) -> Result<(),String>) -> Result<(),String> {
    use AbsoluteStep::*;
    for action in [Barrier, Stop, ProbeOnly, Timezone, UserProxy, Tunnel, Activate] { step(action)?; }
    Ok(())
}

fn start_parts(state: &AppState, settings: &Settings, xray_cfg: &Value, tun_cfg: Option<&Value>, local_ports: &[u16], proxy: &LocalProxy, server_ip: Option<IpAddr>, bridge: Option<&(Value, u16)>) -> Result<(), String> {
    let verify_routes = || {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match firewall::verify_tun_routes(server_ip, settings.ipv6) {
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(100)),
                result => return result,
            }
        }
    };
    if settings.absolute_mode {
        return absolute_steps(|step| {
            match step {
                AbsoluteStep::Barrier => absolute_barrier(state, settings, false)?,
                AbsoluteStep::Stop => state.core.lock().unwrap().stop(),
                AbsoluteStep::ProbeOnly => {
                    crate::absolute::arm(state, settings)?;
                    crate::absolute::phase(state,"preparing",None);
                    state.core.lock().unwrap().start_xray(&state.paths.xray(),&state.paths.core,&gated_config(xray_cfg),local_ports)?;
                }
                AbsoluteStep::Timezone => {
                    check_startup(settings, proxy)?;
                    crate::absolute::prepare(state, proxy, settings)?;
                }
                AbsoluteStep::UserProxy => state.core.lock().unwrap().start_xray(&state.paths.xray(),&state.paths.core,xray_cfg,local_ports)?,
                AbsoluteStep::Tunnel => state.core.lock().unwrap().start_tun(&state.paths.sing_box(),&state.paths.work,tun_cfg.ok_or("Absolute needs a VPN adapter config")?)?,
                AbsoluteStep::Activate => {
                    verify_routes()?;
                    crate::absolute::verify_location(state, settings)?;
                    absolute_barrier(state, settings, true)?;
                    crate::absolute::phase(state, "active", None);
                }
            }
            Ok(())
        });
    }
    let mut core = state.core.lock().unwrap();
    if let Some((config, port)) = bridge {
        core.start_bridge(&state.paths.sing_box(), &state.paths.work, config, *port)?;
    }
    core.start_xray(&state.paths.xray(), &state.paths.core, xray_cfg, local_ports)?;
    if bridge.is_some() && settings.connect_timeout.is_none() {
        tauri::async_runtime::block_on(probe::wait_for_server(&settings.test_url, proxy, Duration::from_secs(20)))?;
    } else {
        check_startup(settings, proxy)?;
    }
    match (tun_cfg, settings.mode) {
        (Some(cfg), _) => core.start_tun(&state.paths.sing_box(), &state.paths.work, cfg)?,
        (None, Mode::System) => {
            let port = xray_cfg["inbounds"].as_array().unwrap().iter().find(|i| i["tag"] == "http").and_then(|i| i["port"].as_u64()).ok_or("HTTP inbound missing")? as u16;
            proxy::enable(port, &state.paths.proxy_marker)?;
        }
        _ => {}
    }
    drop(core);
    if cfg!(windows) && settings.mode == Mode::Tun {
        verify_routes()?;
        if settings.kill_switch {
            let mut rules = firewall_rules(state, settings);
            rules.tun_luid = Some(firewall::tun_luid()?);
            firewall::enable(&rules)?;
        }
    }
    Ok(())
}

fn check_startup(settings: &Settings, proxy: &LocalProxy) -> Result<(), String> {
    if let Some(seconds) = settings.connect_timeout {
        tauri::async_runtime::block_on(probe::wait_for_server(
            &settings.test_url, proxy, Duration::from_secs(seconds.into()),
        ))?;
    }
    Ok(())
}

/// Manual disconnect: everything back to how it was, kill switch included.
pub fn disconnect(state: &AppState) {
    let _guard = state.switching.lock().unwrap();
    let settings = state.store.lock().unwrap().settings.clone();
    if settings.absolute_mode {
        let barrier = absolute_barrier(state, &settings, false);
        teardown(state);
        match barrier {
            Ok(()) => crate::absolute::phase(state, "armed", None),
            Err(e) => {
                log(state, format!("[absolute] {e}"));
                crate::absolute::phase(state, "error", Some(e));
            }
        }
    } else {
        teardown(state);
        if crate::absolute::marker(state).exists() {
            if let Err(e) = absolute_barrier(state,&settings,false)
                .and_then(|_| crate::absolute::restore_owned(state)) {
                crate::absolute::phase(state,"error",Some(e.clone()));
                log(state,format!("[absolute] {e}"));
                state.blocked.store(firewall::is_active(),Ordering::SeqCst);
                return;
            }
        }
        match firewall::disable() {
            Ok(()) => crate::absolute::phase(state, "off", None),
            Err(e) => {
                log(state, format!("[app] Could not release the kill switch: {e}"));
                if state.absolute.lock().unwrap().phase != "off" {
                    crate::absolute::phase(state, "error", Some(e));
                }
            }
        }
    }
    state.blocked.store(firewall::is_active(), Ordering::SeqCst);
}

pub fn shutdown(state: &AppState) -> Result<(), String> {
    let _guard = state.switching.lock().unwrap();
    if state.link.lock().unwrap().is_none() && !firewall::is_active() && !crate::absolute::marker(state).exists() { return Ok(()); }
    let settings = state.store.lock().unwrap().settings.clone();
    if settings.absolute_mode { absolute_barrier(state, &settings, false)?; }
    teardown(state);
    if let Err(e) = crate::absolute::restore_owned(state) {
        crate::absolute::phase(state, "error", Some(e.clone()));
        state.blocked.store(firewall::is_active(),Ordering::SeqCst);
        return Err(e);
    }
    if let Err(e) = firewall::disable() {
        state.blocked.store(firewall::is_active(), Ordering::SeqCst);
        return Err(e);
    }
    crate::absolute::phase(state,"off",None);
    state.blocked.store(firewall::is_active(),Ordering::SeqCst);
    Ok(())
}

/// Stops the connection but leaves the kill switch alone.
pub(crate) fn teardown(state: &AppState) {
    state.generation.fetch_add(1, Ordering::SeqCst);
    restore_proxy(state);
    state.core.lock().unwrap().stop();
    end_link(state);
}

/// Clears the running link and adds what went through it to the usage log. Saving is best
/// effort: if it fails the record still stays in memory and goes out with the next save.
fn end_link(state: &AppState) {
    let Some(link) = state.link.lock().unwrap().take() else { return };
    let traffic = link.session.traffic;
    let mut store = state.store.lock().unwrap();
    let name = store.profiles.iter().find(|p| p.id == link.session.profile_id)
        .map_or_else(|| link.profile.name.clone(), |p| p.name.clone());
    let record = crate::usage::UsageRecord {
        profile_id: link.session.profile_id.clone(),
        name,
        started_at: link.session.connected_at,
        ended_at: now_ms(),
        up: traffic.up_total,
        down: traffic.down_total,
    };
    if crate::usage::add(&mut store.usage, record) && !store.locked {
        let _ = store.save(&state.paths.store);
    }
}

/// Applies a kill switch change right away. The settings caller holds `state.switching`.
pub fn apply_kill_switch(state: &AppState, settings: &Settings) -> Result<(), String> {
    let live = state.link.lock().unwrap().as_ref().map(|link| (link.session.mode, link.session.state));
    if settings.kill_switch && live.is_some() && !firewall::verified() {
        platform::elevate().map_err(|e| {
            if e == ADMIN_REQUIRED {
                "The kill switch needs administrator rights. Restart Phi2ray as administrator.".to_string()
            } else {
                e
            }
        })?;
        let mut rules = firewall_rules(state, settings);
        if cfg!(windows) && live == Some((Mode::Tun, LinkState::Connected)) {
            rules.tun_luid = Some(firewall::tun_luid()?);
        }
        firewall::enable(&rules)?;
        log(state, "[app] Kill switch on");
        // Only the cores' account gets past the kill switch, so an xray running as the user moves
        // there, using fresh private endpoints.
        #[cfg(not(windows))]
        if state.core.lock().unwrap().xray_is_local() {
            restart(state)?;
        }
    } else if !settings.kill_switch && firewall::is_active() {
        firewall::disable()?;
        state.blocked.store(false, Ordering::SeqCst);
        log(state, "[app] Kill switch off");
    }
    if let Some(link) = state.link.lock().unwrap().as_mut() {
        link.session.kill_switch = firewall::verified();
    }
    Ok(())
}

/// Runs a health check now and records the result.
pub fn check_now(state: &AppState) -> Result<Health, String> {
    let via = internal_proxy(state).ok_or("The connection is not ready.")?;
    let (url, started_at) = {
        let link = state.link.lock().unwrap();
        let link = link.as_ref().filter(|l| l.session.state == LinkState::Connected).ok_or("Not connected.")?;
        if link.probe_proxy.port != via.port { return Err("The connection changed. Try again.".into()); }
        (link.test_url.clone(), link.session.started_at)
    };
    let ms = probe::check(&url, &via);
    let health = Health { ok: ms.is_some(), ms, checked_at: now_ms() };
    let exit = ms.and_then(|_| probe::exit_info(&via));
    let remembered = if let Some(link) = state.link.lock().unwrap().as_mut()
        .filter(|link| link.session.started_at == started_at && link.probe_proxy.port == via.port) {
        link.session.health = Some(health.clone());
        let remembered = remember_server(state, link, exit.is_some() || (health.ok && is_https_probe(&url)));
        if exit.is_some() {
            link.session.exit = exit;
        }
        remembered
    } else { None };
    save_verified_entry(state, remembered);
    Ok(health)
}

/// Watches one connection (identified by `generation`) until it is replaced or stopped.
fn supervise(app: AppHandle, generation: u64) {
    let mut failures = 0u32;
    let mut backoff = Duration::from_secs(1);
    let mut next_check = Instant::now() + Duration::from_secs(2);
    let mut meter = TrafficMeter::default();
    let mut traffic_warned = false;
    let mut next_absolute_check = Instant::now() + Duration::from_secs(60);
    let mut next_firewall_check = Instant::now();
    // A failed check only counts as a drop once traffic has got through at least once.
    let mut ever_healthy = false;
    // Logged once per stretch in which only the test URL fails.
    let mut test_url_only = false;
    // When the current run of failed checks began.
    let mut failing_since = 0u64;
    // The session's reconnect count when a failed check opened an outage. Only that outage can be
    // taken back, and only while nothing was restarted since.
    let mut suspected: Option<u32> = None;
    // Restarts in a row that didn't bring traffic back.
    let mut fruitless_restarts = 0u32;

    loop {
        thread::sleep(Duration::from_secs(1));
        let state = app.state::<AppState>();
        let current = || state.generation.load(Ordering::SeqCst) == generation;
        if !current() {
            return;
        }

        if Instant::now() >= next_firewall_check {
            let Ok(_guard) = state.switching.try_lock() else { continue };
            if !current() { return; }
            next_firewall_check = Instant::now() + Duration::from_secs(5);
            let protection = state.link.lock().unwrap().as_ref().map(|link| (link.session.kill_switch,
                link.session.mode, link.server_ip, link.settings.ipv6, link.session.state == LinkState::Connected));
            if let Some((protected, mode, server_ip, ipv6, connected)) = protection {
                let verified = if protected { firewall::verify() } else { Ok(()) };
                let verified = verified.and_then(|()| {
                    if connected && mode == Mode::Tun { firewall::verify_tun_routes(server_ip, ipv6) } else { Ok(()) }
                });
                if let Err(error) = verified {
                    log(&state, format!("[app] Connection protection could not be verified: {error}"));
                    set_state(&state, LinkState::Reconnecting);
                    if let Err(error) = restart(&state) {
                        log(&state, format!("[app] Could not restore the protected connection: {error}"));
                    }
                    continue;
                }
            }
        }

        // 1. Are both cores still running and do local listeners still belong to Xray?
        let Some((ports, mode, bridge_port)) = state.link.lock().unwrap().as_ref()
            .map(|link| (link.local_ports.clone(), link.session.mode, link.bridge_port)) else { return; };
        let (xray_ok, tun_ok, bridge_ok) = {
            let mut core = state.core.lock().unwrap();
            (core.xray_ready(&ports), mode != Mode::Tun || core.tun_alive() == Some(true), core.bridge_ready(bridge_port))
        };
        if !xray_ok || !tun_ok || !bridge_ok {
            let Ok(_guard) = state.switching.try_lock() else { continue };
            if !current() {
                return;
            }
            let part = if !bridge_ok { "sing-box bridge" } else if !xray_ok { "Xray" } else { "VPN adapter" };
            log(&state, format!("[app] {part} stopped unexpectedly"));
            if !auto_reconnect(&state) {
                give_up(&state);
                return;
            }
            set_state(&state, LinkState::Reconnecting);
            match restart(&state) {
                Ok(()) => {
                    log(&state, format!("[app] {part} restarted"));
                    backoff = Duration::from_secs(1);
                    next_check = Instant::now() + Duration::from_secs(2);
                }
                Err(e) => {
                    log(&state, format!("[app] Restart failed, retrying in {}s: {e}", backoff.as_secs()));
                    drop(_guard);
                    thread::sleep(backoff);
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
            continue;
        }

        // 2. Traffic counters (a quick localhost request, so done every second).
        let Some((metrics_port, client)) = state.link.lock().unwrap().as_ref()
            .map(|link| (link.metrics_port, link.metrics_client.clone())) else { return };
        match client.as_ref().and_then(probe::xray_traffic) {
            Some(raw) => {
                let traffic = meter.sample(raw, Instant::now());
                if let Some(link) = state.link.lock().unwrap().as_mut() {
                    link.session.traffic = traffic;
                }
            }
            None if !traffic_warned => {
                traffic_warned = true;
                log(&state, format!("[app] Traffic counters unavailable on 127.0.0.1:{metrics_port}"));
            }
            None => {}
        }

        // 3. Does traffic actually get through? (Probing can take seconds, so no locks held.)
        if state.store.lock().unwrap().settings.absolute_mode && Instant::now() >= next_absolute_check {
            let settings = state.store.lock().unwrap().settings.clone();
            let proxy = state.link.lock().unwrap().as_ref().filter(|l| l.session.state == LinkState::Connected).map(|l| l.probe_proxy.clone());
            if let Some(proxy) = proxy {
                let verification = crate::absolute::verify(&state, &proxy, &settings);
                let Ok(_guard) = state.switching.try_lock() else { continue };
                if !current() { return; }
                match verification {
                    Ok(ip) => state.absolute.lock().unwrap().exit_ip = Some(ip),
                    Err(e) => {
                        log(&state, format!("[absolute] {e}"));
                        set_state(&state, LinkState::Reconnecting);
                        match restart(&state) {
                            // Checked soon, so the window gets the exit's address back.
                            Ok(()) => next_check = Instant::now() + Duration::from_secs(2),
                            Err(e) => log(&state, format!("[absolute] Revalidation failed: {e}")),
                        }
                    }
                }
            }
            next_absolute_check = Instant::now() + Duration::from_secs(60);
        }
        if Instant::now() < next_check {
            continue;
        }
        // Every restart, whoever asked for it, begins a session without exit info.
        let Some((via, url, needs_exit)) = state.link.lock().unwrap().as_ref()
            .map(|l| (l.probe_proxy.clone(), l.test_url.clone(), l.session.exit.is_none())) else { return };
        let ms = probe::check(&url, &via);
        let exit = if ms.is_some() && needs_exit { probe::exit_info(&via) } else { None };
        if !current() {
            return;
        }

        let healthy = ms.is_some();
        let remembered = {
            let mut link = state.link.lock().unwrap();
            let Some(link) = link.as_mut().filter(|link| current() && link.probe_proxy.port == via.port) else { return };
            link.session.health = Some(Health { ok: healthy, ms, checked_at: now_ms() });
            if healthy {
                link.session.state = LinkState::Connected;
                link.session.end_outage(now_ms());
                let remembered = remember_server(&state, link, exit.is_some() || is_https_probe(&url));
                if exit.is_some() {
                    link.session.exit = exit;
                }
                remembered
            } else { None }
        };
        save_verified_entry(&state, remembered);

        if healthy {
            ever_healthy = true;
            test_url_only = false;
            if fruitless_restarts > 0 {
                log(&state, "[app] Traffic is getting through again");
            }
            failures = 0;
            suspected = None;
            fruitless_restarts = 0;
            next_check = Instant::now() + HEALTHY_INTERVAL;
            continue;
        }
        failures += 1;
        next_check = Instant::now() + UNHEALTHY_INTERVAL;
        if failures == 1 {
            failing_since = now_ms();
            // Already known to be the test URL's own trouble: no drop unless the second target
            // stops answering too.
            if !test_url_only {
                log(&state, "[app] Health check failed");
                if ever_healthy {
                    if let Some(link) = state.link.lock().unwrap().as_mut() {
                        suspected = link.session.begin_outage(failing_since).then_some(link.session.reconnects);
                    }
                }
            }
        }
        if failures >= MAX_FAILURES << fruitless_restarts.min(3) && auto_reconnect(&state) {
            // A restart drops every open connection, so first ask a second, independent target
            // through the same private proxy. If it answers, the connection works and only the
            // test URL is failing: nothing to fix by restarting.
            if probe::second_opinion(&url, &via) {
                if !current() {
                    return;
                }
                if !test_url_only {
                    log(&state, "[app] The test URL doesn't answer, but traffic gets through. Xray keeps running.");
                    test_url_only = true;
                }
                if let Some(link) = state.link.lock().unwrap().as_mut() {
                    if suspected.take() == Some(link.session.reconnects) {
                        // Not a drop after all.
                        link.session.dismiss_outage();
                    } else {
                        link.session.end_outage(now_ms());
                    }
                }
                failures = 0;
                continue;
            }
            // The server or network hiccuped: a fresh xray drops stale connections.
            let Ok(_guard) = state.switching.try_lock() else { continue };
            if !current() {
                return;
            }
            test_url_only = false;
            suspected = None;
            if let Some(link) = state.link.lock().unwrap().as_mut() {
                link.session.begin_outage(failing_since);
            }
            set_state(&state, LinkState::Reconnecting);
            if fruitless_restarts == 0 {
                log(&state, format!("[app] No traffic for {failures} checks, restarting Xray"));
            } else {
                log(&state, format!("[app] Still no traffic: the server may be down or blocked. Restarting Xray again ({})", fruitless_restarts + 1));
            }
            if let Err(e) = restart(&state) {
                log(&state, format!("[app] Restart failed: {e}"));
            }
            failures = 0;
            fruitless_restarts += 1;
        }
    }
}

/// Withdraw dependent routes before replacing Xray and rotate private endpoints on recovery.
fn restart(state: &AppState) -> Result<(), String> {
    let (profile, mut settings, address, ip, reconnects, profile_key, outages, outage_count, connected_at, traffic) = {
        let link = state.link.lock().unwrap();
        let link = link.as_ref().ok_or("Not connected.")?;
        (link.profile.clone(), link.settings.clone(), link.server_address.clone(), link.server_ip,
            link.session.reconnects, link.profile_key.clone(), link.session.outages.clone(), link.session.outage_count,
            link.session.connected_at, link.session.traffic)
    };
    {
        let store = state.store.lock().unwrap();
        settings.kill_switch = settings.absolute_mode || store.settings.kill_switch;
        settings.connect_timeout = store.settings.connect_timeout;
    }
    let barrier = if settings.absolute_mode {
        absolute_barrier(state, &settings, false)
    } else if cfg!(windows) && settings.kill_switch {
        firewall::enable(&firewall_rules(state, &settings))
    } else {
        Ok(())
    };
    restore_proxy(state);
    state.core.lock().unwrap().stop();
    let result = (|| {
        barrier?;
        if settings.mode == Mode::Tun || settings.kill_switch { platform::elevate()?; }
        if !cfg!(windows) && settings.kill_switch { firewall::enable(&firewall_rules(state, &settings))?; }
        start(state, &profile, &settings, &address, ip, &profile_key)
    })();
    match result {
        Ok(mut link) => {
            link.session.reconnects = reconnects.saturating_add(1);
            // The same connection to the user: its drop history goes on.
            link.session.outages = outages;
            link.session.outage_count = outage_count;
            // Totals so far, until the next sample (the meter keeps them across xray restarts).
            link.session.traffic = Traffic { up_speed: 0, down_speed: 0, ..traffic };
            link.session.connected_at = connected_at;
            *state.link.lock().unwrap() = Some(link);
            Ok(())
        }
        Err(e) => {
            state.core.lock().unwrap().stop();
            restore_proxy(state);
            if settings.absolute_mode {
                let _ = absolute_barrier(state, &settings, false);
                crate::absolute::phase(state, "error", Some(e.clone()));
            }
            Err(e)
        }
    }
}

/// Auto-reconnect is off and a core died: stop, but keep blocking if the kill switch is on.
fn give_up(state: &AppState) {
    teardown(state);
    if firewall::is_active() {
        state.blocked.store(true, Ordering::SeqCst);
        log(state, "[app] Disconnected. The kill switch keeps blocking the internet until you reconnect or disconnect.");
    } else {
        log(state, "[app] Disconnected");
    }
}

fn auto_reconnect(state: &AppState) -> bool {
    let s = &state.store.lock().unwrap().settings;
    s.absolute_mode || s.auto_reconnect
}

/// Reconnecting always means the connection dropped, so it opens an outage too.
fn set_state(state: &AppState, link_state: LinkState) {
    if let Some(link) = state.link.lock().unwrap().as_mut() {
        link.session.state = link_state;
        if link_state == LinkState::Reconnecting {
            link.session.begin_outage(now_ms());
        }
    }
}

fn firewall_rules(state: &AppState, settings: &Settings) -> firewall::Rules {
    let mut apps = vec![state.paths.xray()];
    if !settings.absolute_mode && state.paths.sing_box().exists() {
        apps.push(state.paths.sing_box());
    }
    firewall::Rules { apps, allow_lan: settings.bypass_lan, strict: settings.absolute_mode,
        tun_luid: None, bootstrap_app: settings.absolute_mode.then(|| std::env::current_exe().ok()).flatten() }
}

pub(crate) fn absolute_barrier(state: &AppState, settings: &Settings, ready: bool) -> Result<(), String> {
    if !cfg!(windows) { return Err("Absolute mode is currently supported on Windows only.".into()); }
    let mut requested = settings.clone();
    requested.absolute_mode = true;
    let settings = crate::absolute::effective(&requested);
    let mut rules = firewall_rules(state, &settings);
    if ready { rules.tun_luid = Some(firewall::tun_luid()?); }
    firewall::enable(&rules)
}

/// Resolves the server, falling back to the last known address when DNS isn't reachable
/// (for example while the kill switch is blocking the open network).
pub(crate) fn resolve_server(state: &AppState, address: &str, port: u16) -> Result<IpAddr, String> {
    resolve_server_with_family(state, address, port, None)
}

pub(crate) fn resolve_profile_server(state: &AppState, profile: &Profile) -> Result<IpAddr, String> {
    let ipv4 = if profile.protocol == Protocol::Openvpn {
        match profile.stream.network.as_str() {
            "udp4" | "tcp4" => Some(true),
            "udp6" | "tcp6" => Some(false),
            _ => None,
        }
    } else {
        None
    };
    resolve_server_with_family(state, &profile.address, profile.port, ipv4)
}

fn resolve_server_with_family(state: &AppState, address: &str, port: u16, ipv4: Option<bool>) -> Result<IpAddr, String> {
    let correct_family = |ip: IpAddr| ipv4.is_none_or(|v4| ip.is_ipv4() == v4);
    if let Ok(ip) = address.parse::<IpAddr>() {
        return correct_family(ip).then_some(ip).ok_or_else(|| "The OpenVPN server address conflicts with its IP family.".into());
    }
    // A filtered domain can come back as a private or reserved address (Iranian DNS answers
    // 10.10.34.36, for example). That's never the real server, so it's neither used nor kept.
    let usable = |ip: IpAddr| correct_family(ip) && crate::netinfo::is_public(ip);
    let public = |ips: Vec<IpAddr>| -> Vec<IpAddr> { ips.into_iter().filter(|ip| usable(*ip)).collect() };
    // Encrypted DNS first (through the current connection when there is one), so the network's
    // own DNS neither sees the server's name nor gets to answer it.
    let strict = state.store.lock().unwrap().settings.absolute_mode;
    let via = internal_proxy(state);
    let doh = tauri::async_runtime::block_on(crate::dns::resolve_bootstrap(address, via.as_ref(), ipv4,
        if strict { crate::dns::Lookup::Strict } else { crate::dns::Lookup::Ordinary }));
    if strict {
        return doh.map_err(|details| {
            log(state, format!("[absolute] Encrypted DNS for {address}: {details}"));
            format!("Cannot resolve server {address} in Absolute mode. This network seems to block encrypted DNS. Turn Absolute off, connect once in normal mode, then turn it on while connected. Or set the server's Absolute entry IP from its menu. See Logs for details.")
        });
    }
    let doh = doh.ok();
    let mut answered = doh.is_some();
    let mut found: Vec<_> = doh.into_iter().collect();
    let now = now_ms() / 1000;
    if found.is_empty() {
        // Then a recently resolved DNS address, still without telling the network
        // which server this is. Only after that, the network's own DNS.
        let recent = {
            let store = state.store.lock().unwrap();
            store
                .resolved
                .get(address)
                .copied()
                .filter(|ip| usable(*ip) && store.resolved_at.get(address).is_some_and(|&t| now.saturating_sub(t) <= RESOLVED_RECENT_SECS))
        };
        if let Some(ip) = recent {
            log(state, "[app] Encrypted DNS didn't answer; using the server's recently resolved address (not yet authenticated)");
            return Ok(ip);
        }
        let system: Vec<IpAddr> = (address, port).to_socket_addrs().map(|a| a.map(|a| a.ip()).collect()).unwrap_or_default();
        answered |= !system.is_empty();
        found = public(system);
    }
    let mut store = state.store.lock().unwrap();
    match found.iter().find(|ip| ip.is_ipv4()).or(found.first()) {
        Some(&ip) => {
            let stale = store.resolved_at.get(address).is_none_or(|&t| now.saturating_sub(t) > RESOLVED_REFRESH_SECS);
            if store.resolved.get(address) != Some(&ip) || stale {
                store.resolved.insert(address.to_string(), ip);
                store.resolved_at.insert(address.to_string(), now);
                let _ = store.save(&state.paths.store);
            }
            Ok(ip)
        }
        // Last resort: the previous DNS answer, unless it's too old to trust (servers move).
        None => store
            .resolved
            .get(address)
            .copied()
            .filter(|ip| usable(*ip) && store.resolved_at.get(address).is_some_and(|&t| now.saturating_sub(t) <= RESOLVED_MAX_AGE_SECS))
            .ok_or_else(|| {
                if ipv4.is_some() {
                    format!("Cannot resolve a usable {} address for {address}.", if ipv4 == Some(true) { "IPv4" } else { "IPv6" })
                } else if answered {
                    format!("DNS gave a fake address for {address} (it's probably filtered). Try another DNS or connect once on a network where it works.")
                } else {
                    format!("Cannot resolve server {address}")
                }
            }),
    }
}

/// Points the profile at `ip` while keeping its domain for TLS SNI and the HTTP Host header,
/// so the server sees exactly the same handshake as before.
pub fn pin_address(p: &Profile, ip: IpAddr) -> Profile {
    let mut p = p.clone();
    if p.address.parse::<IpAddr>().is_ok() {
        return p;
    }
    let domain = std::mem::replace(&mut p.address, ip.to_string());
    let s = &mut p.stream;
    if s.security == "tls" && s.sni.is_empty() {
        // Same choice as config::stream makes unpinned: the Host header first, then the address.
        s.sni = if p.outbound_settings.is_some() || s.host.is_empty() { domain.clone() } else { s.host.clone() };
    }
    if matches!(s.network.as_str(), "ws" | "httpupgrade" | "xhttp") && s.host.is_empty() {
        // XHTTP uses SNI as the HTTP host when no explicit host was supplied.
        s.host = if s.network == "xhttp" && matches!(s.security.as_str(), "tls" | "reality") && !s.sni.is_empty() {
            s.sni.clone()
        } else { domain };
    }
    p
}

/// Puts back the user's own proxy settings; a failure is logged, never silently dropped.
fn restore_proxy(state: &AppState) {
    if let Err(e) = proxy::restore(&state.paths.proxy_marker) {
        log(state, format!("[app] {e}"));
    }
}

pub fn log(state: &AppState, line: impl Into<String>) {
    crate::xray::push_log(&state.logs, line.into());
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn ensure_free(port: u16) -> Result<(), String> {
    TcpListener::bind(("127.0.0.1", port))
        .map(drop)
        .map_err(|_| format!("Port {port} is already in use. Pick another port in Settings."))
}

fn random_port() -> Result<u16, String> {
    let l = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    l.local_addr().map(|a| a.port()).map_err(|e| e.to_string())
}

/// Two distinct random localhost ports, so local apps can't rely on a fixed, well-known port.
fn random_ports() -> Result<(u16, u16), String> {
    let a = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let b = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = |l: &TcpListener| l.local_addr().map(|a| a.port()).map_err(|e| e.to_string());
    Ok((port(&a)?, port(&b)?))
}

fn random_string(len: usize) -> String {
    rand::thread_rng().sample_iter(&Alphanumeric).take(len).map(char::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_never_opens_user_traffic_before_timezone_and_stops_on_failure() {
        use AbsoluteStep::*;
        for fail in [None,Some(Barrier),Some(Stop),Some(ProbeOnly),Some(Timezone),Some(UserProxy),Some(Tunnel),Some(Activate)] {
            let mut actions=vec![];
            let mut timezone_ready=false;
            let mut tunnel_ready=false;
            let result=absolute_steps(|step| {
                if matches!(step,UserProxy|Tunnel|Activate) { assert!(timezone_ready); }
                if step==Activate { assert!(tunnel_ready); }
                actions.push(step);
                if Some(step)==fail { return Err("simulated failure".into()); }
                if step==Timezone {timezone_ready=true;}
                if step==Tunnel {tunnel_ready=true;}
                Ok(())
            });
            assert_eq!(result.is_err(),fail.is_some());
            if let Some(fail)=fail {assert_eq!(actions.last(),Some(&fail));}
        }
    }

    #[test]
    fn absolute_probe_gate_precedes_every_user_route() {
        let profile=crate::parser::parse_link("trojan://password@example.invalid:443").unwrap();
        let settings=crate::absolute::effective(&Settings{absolute_mode:true,iran_direct:true,bypass_lan:true,..Settings::default()});
        let cfg=crate::config::build(&profile,&crate::config::tests::inbounds(),&settings,&crate::config::Assets{geoip:false,geosite:false});
        let gated=gated_config(&cfg);
        assert_eq!(gated["routing"]["rules"][0]["outboundTag"],"metrics");
        assert_eq!(gated["routing"]["rules"][1]["inboundTag"],serde_json::json!(["probe-in"]));
        assert_eq!(gated["routing"]["rules"][2]["outboundTag"],"block");
        assert_eq!(gated["routing"]["rules"][2]["inboundTag"],serde_json::json!(["socks","http"]));
        assert!(!cfg.to_string().contains("domain:ir"));
        assert!(cfg["inbounds"].as_array().unwrap().iter().all(|i| i["listen"]=="127.0.0.1"));
    }
    use crate::parser::parse_link;

    #[test]
    fn absolute_only_reuses_a_recent_verified_address_for_the_exact_profile() {
        let profile = parse_link("vless://example@origin.example:443?type=xhttp&security=none&host=front.example&encryption=mlkem768x25519plus.native.0rtt.example").unwrap();
        assert!(can_remember_server(&profile));
        let pinned = pin_address(&profile, "1.1.1.1".parse().unwrap());
        assert_eq!(pinned.stream.host, "front.example");
        let profile_key = crate::subscription::fingerprint(&profile);
        let now = Instant::now();
        let mut confirmed = ConfirmedServer { profile_key: profile_key.clone(), ip: "1.1.1.1".parse().unwrap(), checked: now };
        assert_eq!(confirmed.address_for(&profile_key, now), Some(confirmed.ip));
        let mut changed = profile.clone();
        changed.port += 1;
        assert!(confirmed.address_for(&crate::subscription::fingerprint(&changed), now).is_none());
        changed = profile.clone();
        changed.secret.push_str("-changed");
        assert!(confirmed.address_for(&crate::subscription::fingerprint(&changed), now).is_none());
        assert!(confirmed.address_for(&profile_key, now + CONFIRMED_SERVER_MAX_AGE + Duration::from_secs(1)).is_none());
        assert!(confirmed.address_for_age(&profile_key, now + PREPARED_SERVER_MAX_AGE + Duration::from_secs(1), PREPARED_SERVER_MAX_AGE).is_none());
        confirmed.ip = "10.0.0.1".parse().unwrap();
        assert!(confirmed.address_for(&profile_key, now).is_none());

        let mut plain = profile.clone();
        plain.method = "none".into();
        assert!(!can_remember_server(&plain));
        let mut tls = parse_link("trojan://example@origin.example:443?security=tls").unwrap();
        assert!(can_remember_server(&tls));
        tls.stream.allow_insecure = true;
        assert!(!can_remember_server(&tls));
        // Their shared key authenticates the server; without a cipher nothing does.
        let mut ss = parse_link("ss://YWVzLTI1Ni1nY206cGE6c3M@origin.example:8388").unwrap();
        assert!(can_remember_server(&ss));
        ss.method = "none".into();
        assert!(!can_remember_server(&ss));
        let mut separate = profile;
        separate.stream.options = Some(serde_json::json!({"xhttpSettings": {"extra": {"downloadSettings": {"security":"tls"}}}}));
        assert!(!can_remember_server(&separate));
    }

    #[test]
    fn absolute_saved_entry_expires_and_manual_entry_requires_public_ip() {
        let ip = "1.1.1.1".parse().unwrap();
        let entry = VerifiedEntry { profile_key: "original".into(), ip, checked_at: 1000 };
        assert_eq!(saved_entry_address(&entry, "original", 1001, SAVED_ENTRY_MAX_AGE_SECS), Some(ip));
        assert!(saved_entry_address(&entry, "changed", 1001, SAVED_ENTRY_MAX_AGE_SECS).is_none());
        assert!(saved_entry_address(&entry, "original", 999, SAVED_ENTRY_MAX_AGE_SECS).is_none());
        assert!(saved_entry_address(&entry, "original", 1001 + SAVED_ENTRY_MAX_AGE_SECS, SAVED_ENTRY_MAX_AGE_SECS).is_none());
        assert_eq!(recent_public_entry(ip, 1000, 1001, SAVED_ENTRY_MAX_AGE_SECS), Some(ip));
        assert!(recent_public_entry("10.10.34.36".parse().unwrap(), 1000, 1001, SAVED_ENTRY_MAX_AGE_SECS).is_none());
        assert_eq!(parse_absolute_entry_ip(" ").unwrap(), None);
        assert_eq!(parse_absolute_entry_ip(" 1.1.1.1 ").unwrap(), Some(ip));
        assert!(parse_absolute_entry_ip("127.0.0.1").is_err());
        assert!(parse_absolute_entry_ip("example.com").is_err());
        assert!(parse_absolute_entry_ip("1.1.1.1:443").is_err());
        let old: crate::parser::LibraryPreferences = serde_json::from_str(r#"{"starred":true}"#).unwrap();
        assert!(old.absolute_entry_ip.is_none() && old.verified_absolute_entry.is_none());
    }

    fn session() -> Session {
        Session {
            profile_id: "p".into(), mode: Mode::Tun, socks_port: 1, http_port: 2, socks_user: String::new(),
            socks_pass: String::new(), started_at: 0, connected_at: 0, state: LinkState::Connected, health: None, exit: None,
            reconnects: 0, kill_switch: true, traffic: Traffic::default(), outages: Vec::new(), outage_count: 0,
        }
    }

    #[test]
    fn a_drop_is_counted_once_until_traffic_comes_back() {
        let mut s = session();
        s.begin_outage(1_000);
        // Failed checks, a restart and Reconnecting during the same drop add nothing.
        s.begin_outage(2_000);
        s.begin_outage(3_000);
        assert_eq!((s.outage_count, s.outages.len()), (1, 1));
        s.end_outage(4_000);
        s.end_outage(9_000);
        assert_eq!(s.outages[0], Outage { started_at: 1_000, ended_at: Some(4_000) });
        s.begin_outage(5_000);
        assert_eq!(s.outage_count, 2);
        assert_eq!(s.outages[1].ended_at, None);
    }

    #[test]
    fn a_false_alarm_leaves_no_drop_behind() {
        let mut s = session();
        assert!(s.begin_outage(1_000));
        s.end_outage(2_000);
        assert!(s.begin_outage(3_000));
        assert!(!s.begin_outage(3_500));
        s.dismiss_outage();
        assert_eq!((s.outage_count, s.outages.as_slice()), (1, [Outage { started_at: 1_000, ended_at: Some(2_000) }].as_slice()));
        // A drop that is over is never taken back.
        s.dismiss_outage();
        assert_eq!((s.outage_count, s.outages.len()), (1, 1));
    }

    #[test]
    fn only_the_newest_drop_times_are_kept() {
        let mut s = session();
        for i in 0..(MAX_OUTAGES as u64 + 5) {
            s.begin_outage(i * 10);
            s.end_outage(i * 10 + 5);
        }
        assert_eq!(s.outage_count as usize, MAX_OUTAGES + 5);
        assert_eq!(s.outages.len(), MAX_OUTAGES);
        assert_eq!(s.outages[0].started_at, 50);
        // Serialized for the window with camelCase names.
        let view = serde_json::to_value(&s).unwrap();
        assert_eq!(view["outageCount"], MAX_OUTAGES + 5);
        assert!(view["outages"][0]["startedAt"].is_u64() && view.get("socksPass").is_none());
    }

    #[test]
    fn traffic_survives_counter_resets() {
        let mut m = TrafficMeter::default();
        let t0 = Instant::now();
        m.sample((0, 0), t0);
        let t = m.sample((1000, 4000), t0 + Duration::from_secs(2));
        assert_eq!((t.up_speed, t.down_speed, t.down_total), (500, 2000, 4000));
        // xray restarted: its counters start over, totals keep growing.
        let t = m.sample((100, 200), t0 + Duration::from_secs(3));
        assert_eq!((t.up_total, t.down_total), (1100, 4200));
    }

    #[test]
    fn pinning_keeps_the_domain_for_tls_and_host() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let p = pin_address(&parse_link("vless://id@cdn.example.com:443?type=ws&security=tls").unwrap(), ip);
        assert_eq!(p.address, "203.0.113.7");
        assert_eq!(p.stream.sni, "cdn.example.com");
        assert_eq!(p.stream.host, "cdn.example.com");

        // Explicit SNI/host win; IP addresses are left alone.
        let p = pin_address(&parse_link("vless://id@a.com:443?type=ws&security=tls&sni=s.com&host=h.com").unwrap(), ip);
        assert_eq!((p.stream.sni.as_str(), p.stream.host.as_str()), ("s.com", "h.com"));
        let p = pin_address(&parse_link("trojan://pw@198.51.100.1:443").unwrap(), ip);
        assert_eq!(p.address, "198.51.100.1");

        // A clean CDN address with a different Host: pinning must not change the SNI.
        let link = "vless://id@clean.com:443?type=ws&security=tls&host=worker.dev";
        let sni = |p: &Profile| {
            let inb = crate::config::tests::inbounds();
            crate::config::build(p, &inb, &Settings::default(), &crate::config::Assets { geoip: false, geosite: false })
                ["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"]
                .clone()
        };
        let plain = parse_link(link).unwrap();
        assert_eq!(sni(&plain), "worker.dev");
        assert_eq!(sni(&pin_address(&plain, ip)), sni(&plain));

        for security in ["tls", "reality"] {
            let p = parse_link(&format!("vless://id@origin.example:443?type=xhttp&security={security}&sni=cdn.example&pbk=key")).unwrap();
            let pinned = pin_address(&p, ip);
            assert_eq!(pinned.stream.host, "cdn.example");
            assert_eq!(pinned.stream.sni, "cdn.example");
        }
    }
}
