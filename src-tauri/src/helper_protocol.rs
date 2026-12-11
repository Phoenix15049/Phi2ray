//! What the app and `phi2ray-helper` (Linux only) say to each other, plus the checks that have to
//! be the same on both sides. The helper includes this same file, the way the console tool
//! includes `ipc.rs`. Nothing here changes the system, so its tests also run on Windows.
//!
//! The app runs as the user. `pkexec` starts the helper as root, with pipes to the app on its
//! stdin and stdout, so nothing else can reach it: there is no socket and no service. The app
//! writes `Request`s as JSON lines; the helper answers with `Message`s.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[path = "singbox_options.rs"]
pub mod singbox_options;

/// Bumped when a request or message changes in a way the other side can't read.
pub const VERSION: u32 = 4;
/// Largest request accepted: a config, with room to spare.
pub const MAX_REQUEST: u64 = 8 * 1024 * 1024;
/// The VPN adapter's name.
pub const TUN_NAME: &str = "Phi2ray";
/// The system account both cores run as. The kill switch lets exactly this account out, and
/// only root can start a program under it.
pub const CORE_USER: &str = "phi2ray-core";
/// Exists while the kill switch is on. `/run` is cleared on restart, exactly like the firewall
/// rules, and everyone can read it, so the app can see the state without asking for a password.
pub const KILL_SWITCH_FLAG: &str = "/run/phi2ray/kill-switch";

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Core {
    Xray,
    Tun,
    Bridge,
}

#[derive(Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    pub command: Command,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "name", rename_all = "kebab-case")]
pub enum Command {
    Hello { version: u32 },
    /// `ports` are xray's local ports: it counts as started once it alone listens on all of them.
    StartXray { config: String, ports: Vec<u16> },
    /// Checked with `check_tun_config` first, since sing-box keeps network rights.
    StartTun { config: String },
    StartBridge { config: String, port: u16, test: bool },
    Stop { core: Core },
    /// A throwaway xray for the delay test, listening on `port`.
    StartTest { config: String, port: u16 },
    StopTest { test: u64 },
    KillSwitch { on: bool, allow_lan: bool },
    VerifyKillSwitch,
    VerifyXrayListeners { ports: Vec<u16> },
    VerifyBridgeListener { port: u16 },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Message {
    Reply { id: u64, outcome: Outcome },
    Log { tag: String, line: String },
    /// A core stopped without being asked to.
    Exited { core: Core, status: String },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub enum Outcome {
    Done,
    Hello { core_uid: u32 },
    Test { test: u64 },
    PortTaken { port: u16 },
    Failed { error: String },
}

/// The kill switch as one nftables script, applied in a single transaction, so replacing the
/// rules never leaves a gap. Same rules as the Windows filters in `firewall.rs`: loopback, the
/// cores' account, the VPN adapter, DHCP and IPv6 link-local, and the local network if wanted.
/// `forward` is covered too, so containers and virtual machines can't go around it.
///
/// There's no `ct state` rule on the way out: a connection opened before the kill switch must not
/// keep going over the real network.
pub fn nft_rules(core_uid: u32, allow_lan: bool) -> String {
    const V4: &str = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255";
    const V6: &str = "fc00::/7";
    let lan = |direction: &str| {
        if allow_lan {
            format!("        ip {direction} {{ {V4} }} accept\n        ip6 {direction} {{ {V6} }} accept\n")
        } else {
            String::new()
        }
    };
    let (lan_out, lan_in) = (lan("daddr"), lan("saddr"));
    format!(
        r#"table inet phi2ray
delete table inet phi2ray
table inet phi2ray {{
    chain output {{
        type filter hook output priority -10; policy drop;
        oifname "lo" accept
        oifname "{TUN_NAME}" accept
        meta skuid {core_uid} accept
        meta nfproto ipv4 udp sport 68 udp dport 67 accept
        ip6 daddr {{ fe80::/10, ff02::1:2 }} udp sport 546 udp dport 547 accept
        ip6 hoplimit 255 icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept
{lan_out}    }}
    chain input {{
        type filter hook input priority -10; policy drop;
        iifname "lo" accept
        iifname "{TUN_NAME}" accept
        ct state established,related accept
        meta nfproto ipv4 udp sport 67 udp dport 68 accept
        ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept
        ip6 hoplimit 255 icmpv6 type {{ nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }} accept
{lan_in}    }}
    chain forward {{
        type filter hook forward priority -10; policy drop;
        oifname "{TUN_NAME}" accept
        iifname "{TUN_NAME}" accept
{lan_out}    }}
}}
"#
    )
}

/// Removes the kill switch, whether or not it's there, in one transaction.
pub const NFT_REMOVE: &str = "table inet phi2ray\ndelete table inet phi2ray\n";

pub fn endpoint_bridge_config(endpoint: Value, port: u16, user: &str, password: &str) -> Value {
    json!({
        "log": { "level": "warn" },
        "dns": {
            "servers": [{ "tag": "remote", "type": "https", "server": "1.1.1.1", "detour": "vpn" }],
            "final": "remote"
        },
        "inbounds": [{
            "type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": port,
            "users": [{ "username": user, "password": password }]
        }],
        "endpoints": [endpoint],
        "route": {
            "rules": [
                { "inbound": ["vpn"], "action": "reject" },
                { "inbound": ["local"], "action": "resolve", "server": "remote" }
            ],
            "final": "vpn", "default_domain_resolver": "remote"
        }
    })
}

pub fn singbox_bridge_config(outbounds: &[Value], port: u16, user: &str, password: &str) -> Value {
    json!({
        "log": { "level": "warn" },
        "dns": {
            "servers": [{ "tag": "remote", "type": "https", "server": "1.1.1.1", "detour": "hop-0" }],
            "final": "remote"
        },
        "inbounds": [{
            "type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": port,
            "users": [{ "username": user, "password": password }]
        }],
        "outbounds": outbounds,
        "route": { "final": "hop-0", "default_domain_resolver": "remote" }
    })
}

pub fn check_bridge(cfg: &Value, port: u16) -> Result<(), String> {
    if cfg.get("endpoints").is_some() {
        return check_endpoint_bridge(cfg, port);
    }
    let outbounds = cfg["outbounds"].as_array().ok_or("Missing sing-box bridge outbounds.")?;
    singbox_options::check_path(outbounds)?;
    let user = &cfg["inbounds"][0]["users"][0];
    let username = bridge_credential(&user["username"]).ok_or("Invalid sing-box bridge credentials.")?;
    let password = bridge_credential(&user["password"]).ok_or("Invalid sing-box bridge credentials.")?;
    if port < 1024 || *cfg != singbox_bridge_config(outbounds, port, username, password) {
        return Err("Invalid sing-box bridge configuration.".into());
    }
    for (i, outbound) in outbounds.iter().enumerate() {
        if outbound["tag"] != format!("hop-{i}") {
            return Err("Invalid sing-box bridge outbound tag.".into());
        }
        if i + 1 == outbounds.len() {
            if outbound.get("detour").is_some() ||
                !outbound["server"].as_str().is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok())
            {
                return Err("The outer sing-box server must be pinned to an IP.".into());
            }
        } else if outbound["detour"] != format!("hop-{}", i + 1) {
            return Err("Invalid sing-box bridge detour.".into());
        }
    }
    Ok(())
}

fn bridge_credential(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| (12..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// Accept only a userspace bridge with a local authenticated listener. No input can
/// add a listener, invoke a hook, read a file, select a system interface or change routing.
fn check_endpoint_bridge(cfg: &Value, port: u16) -> Result<(), String> {
    let fail = || "Invalid sing-box endpoint bridge configuration.".to_string();
    let user = &cfg["inbounds"][0]["users"][0];
    let Some(username) = bridge_credential(&user["username"]) else { return Err(fail()) };
    let Some(password) = bridge_credential(&user["password"]) else { return Err(fail()) };
    if port < 1024 {
        return Err(fail());
    }
    let endpoint = &cfg["endpoints"][0];
    if *cfg != endpoint_bridge_config(endpoint.clone(), port, username, password) {
        return Err(fail());
    }
    if endpoint["type"] == "openconnect" {
        return (singbox_options::check_openconnect(endpoint) && endpoint["server"].as_str()
            .is_some_and(|s| s.parse::<std::net::SocketAddr>().is_ok_and(|s| s.port() > 0)))
            .then_some(()).ok_or_else(fail);
    }
    let keys = |value: &Value, allowed: &[&str]| value.as_object().is_some_and(|obj| obj.keys().all(|key| allowed.contains(&key.as_str())));
    if !keys(endpoint, &["type", "tag", "server", "server_port", "mode", "network", "username", "password",
        "tls", "system", "route_no_pull", "allow_compression", "data_ciphers", "data_ciphers_fallback",
        "auth", "mss_fix", "mss_fix_disabled", "explicit_exit_notify", "ping_interval", "ping_restart",
        "ping_restart_disabled", "renegotiate_interval", "renegotiate_disabled", "mtu", "block_ipv6"])
        || endpoint["type"] != "openvpn-client" || endpoint["tag"] != "vpn" || endpoint["mode"] != "tls"
        || endpoint["system"] != false || endpoint["route_no_pull"] != true || endpoint["allow_compression"] != "no"
        || !matches!(endpoint["network"].as_str(), Some("tcp" | "tcp4" | "tcp6" | "udp" | "udp4" | "udp6"))
        || !endpoint["server"].as_str().is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok())
        || !endpoint["server_port"].as_u64().is_some_and(|p| (1..=65535).contains(&p))
    {
        return Err(fail());
    }
    let tls = &endpoint["tls"];
    if !keys(tls, &["server_name", "server_name_type", "certificate", "client_certificate", "client_key",
        "peer_fingerprint", "remote_certificate_tls", "certificate_profile", "version_min", "version_max", "control_wrap"])
        || tls["remote_certificate_tls"] != "server" || !matches!(tls["version_min"].as_str(), Some("1.2" | "1.3"))
        || !matches!(tls["certificate_profile"].as_str(), Some("preferred" | "legacy" | "suiteb"))
        || tls.get("control_wrap").is_some_and(|wrap| !keys(wrap, &["type", "key", "direction"]))
    {
        return Err(fail());
    }
    Ok(())
}

/// Accepts only the shape of config `tun.rs` builds. sing-box keeps network rights, and a config
/// can name files (logs, caches, certificates) and open control ports.
/// Whether a VPN config matches connections by program, the only thing sing-box needs
/// `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` for. Without such rules it runs without them.
pub fn needs_process_lookup(config: &Value) -> bool {
    config["route"]["rules"].as_array().is_some_and(|rules| {
        rules.iter().any(|rule| ["process_name", "process_path", "process_path_regex"].iter().any(|key| rule.get(key).is_some()))
    })
}

/// The local side of an xray config, which the helper starts as the cores' account (outside the
/// kill switch). Only the shape `config.rs` builds is accepted: listeners on this computer at the
/// announced ports, no log files, no API or metrics listener. The server outbound itself was
/// checked when the profile was imported and before it was started.
pub fn check_xray_config(config: &Value, ports: &[u16]) -> Result<(), String> {
    fn keys(what: &str, value: &Value, allowed: &[&str]) -> Result<(), String> {
        let map = value.as_object().ok_or_else(|| format!("{what} isn't an object"))?;
        match map.keys().find(|k| !allowed.contains(&k.as_str())) {
            Some(key) => Err(format!("{what} has an unexpected field: {key}")),
            None => Ok(()),
        }
    }
    keys("config", config, &["log", "stats", "policy", "metrics", "inbounds", "outbounds", "routing", "dns"])?;
    // Only WireGuard's resolver list: plain addresses, no hosts file entries or local servers.
    if let Some(dns) = config.get("dns") {
        keys("dns", dns, &["tag", "servers", "queryStrategy"])?;
        let servers = dns["servers"].as_array().filter(|list| (1..=32).contains(&list.len()));
        if dns["tag"] != "wg-dns"
            || !matches!(dns["queryStrategy"].as_str(), Some("UseIP" | "UseIPv4"))
            || !servers.is_some_and(|list| list.iter().all(|s| s.as_str().is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok())))
        {
            return Err("unexpected DNS settings".into());
        }
    }
    if let Some(log) = config.get("log") {
        keys("log", log, &["loglevel", "access"])?;
        if !log["loglevel"].is_string() || log.get("access").is_some_and(|access| access != "none") {
            return Err("unexpected log settings".into());
        }
    }
    if let Some(metrics) = config.get("metrics") {
        keys("metrics", metrics, &["tag"])?;
    }
    if let Some(stats) = config.get("stats") {
        keys("stats", stats, &[])?;
    }
    if let Some(policy) = config.get("policy") {
        keys("policy", policy, &["system"])?;
        keys("policy", &policy["system"], &["statsOutboundUplink", "statsOutboundDownlink"])?;
    }
    if let Some(routing) = config.get("routing") {
        keys("routing", routing, &["domainStrategy", "rules"])?;
    }
    let inbounds = config["inbounds"].as_array().filter(|list| !list.is_empty()).ok_or("expected local inbounds")?;
    for inbound in inbounds {
        keys("inbound", inbound, &["tag", "listen", "port", "protocol", "settings", "sniffing"])?;
        let port = inbound["port"].as_u64().and_then(|port| u16::try_from(port).ok());
        if inbound["listen"] != "127.0.0.1" || !port.is_some_and(|port| ports.contains(&port)) {
            return Err("inbounds must listen on this computer at the announced ports".into());
        }
        if !matches!(inbound["protocol"].as_str(), Some("http" | "socks")) {
            return Err("unexpected inbound protocol".into());
        }
    }
    if !config["outbounds"].as_array().is_some_and(|list| !list.is_empty()) {
        return Err("expected outbounds".into());
    }
    Ok(())
}

pub fn check_tun_config(config: &Value, core_uid: u32) -> Result<(), String> {
    fn keys(what: &str, value: &Value, allowed: &[&str]) -> Result<(), String> {
        let map = value.as_object().ok_or_else(|| format!("{what} isn't an object"))?;
        match map.keys().find(|k| !allowed.contains(&k.as_str())) {
            Some(key) => Err(format!("{what} has an unexpected field: {key}")),
            None => Ok(()),
        }
    }
    fn list<'a>(what: &str, value: &'a Value) -> Result<&'a Vec<Value>, String> {
        value.as_array().ok_or_else(|| format!("{what} isn't a list"))
    }

    keys("config", config, &["log", "dns", "inbounds", "outbounds", "route"])?;
    keys("log", &config["log"], &["level", "timestamp"])?;

    let dns = &config["dns"];
    keys("dns", dns, &["servers", "rules", "final", "strategy"])?;
    for server in list("dns servers", &dns["servers"])? {
        keys("dns server", server, &["type", "tag", "server", "server_port", "path", "detour", "domain_resolver"])?;
        if !matches!(server["type"].as_str(), Some("https" | "tls" | "tcp" | "udp" | "local")) {
            return Err("unexpected dns server type".into());
        }
    }
    for rule in list("dns rules", &dns["rules"])? {
        keys("dns rule", rule, &["domain_suffix", "server"])?;
    }

    let inbounds = list("inbounds", &config["inbounds"])?;
    let [tun] = inbounds.as_slice() else { return Err("expected one inbound".into()) };
    keys(
        "inbound",
        tun,
        &["type", "tag", "interface_name", "address", "mtu", "auto_route", "strict_route", "stack", "exclude_uid"],
    )?;
    if tun["type"] != "tun" || tun["interface_name"] != TUN_NAME {
        return Err("unexpected inbound".into());
    }
    if tun["exclude_uid"] != serde_json::json!([core_uid]) {
        return Err("the cores' account must stay outside the tunnel".into());
    }

    let outbounds = list("outbounds", &config["outbounds"])?;
    let [proxy, direct] = outbounds.as_slice() else { return Err("expected two outbounds".into()) };
    keys("proxy outbound", proxy, &["type", "tag", "server", "server_port", "version", "username", "password"])?;
    if proxy["type"] != "socks" || proxy["server"] != "127.0.0.1" {
        return Err("the proxy must be xray on this computer".into());
    }
    keys("direct outbound", direct, &["type", "tag"])?;
    if direct["type"] != "direct" {
        return Err("unexpected outbound".into());
    }

    let route = &config["route"];
    keys("route", route, &["rules", "final", "auto_detect_interface", "default_domain_resolver"])?;
    for rule in list("route rules", &route["rules"])? {
        keys(
            "route rule",
            rule,
            &[
                "action", "protocol", "port", "network", "outbound", "process_path_regex", "process_name", "domain_suffix",
                "ip_cidr", "ip_is_private",
            ],
        )?;
    }
    Ok(())
}

/// Sockets listening on this computer or on all addresses, as (port, inode), from the text of
/// `/proc/net/tcp` or `/proc/net/tcp6`.
pub fn parse_listeners(table: &str) -> Vec<(u16, u64)> {
    const LISTEN: &str = "0A";
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (address, state, inode) = (*fields.get(1)?, *fields.get(3)?, *fields.get(9)?);
            let (ip, port) = address.split_once(':')?;
            // Addresses are printed in the machine's byte order; 127.x.x.x has 7F as one end.
            let local = ip.chars().all(|c| c == '0')
                || (ip.len() == 8 && (ip.ends_with("7F") || ip.starts_with("7F")))
                || ip == "00000000000000000000000001000000"
                || ip == "00000000000000000000000000000001";
            (state == LISTEN && local).then_some((u16::from_str_radix(port, 16).ok()?, inode.parse().ok()?))
        })
        .collect()
}

/// For each of `ports`, the processes listening on it, or None when the table can't be read.
/// A socket whose owner can't be seen (another user's) counts as process 0, so it never passes
/// for the one expected.
pub fn listener_pids(ports: &[u16]) -> Option<Vec<Vec<u32>>> {
    let mut sockets = parse_listeners(&std::fs::read_to_string("/proc/net/tcp").ok()?);
    if let Ok(v6) = std::fs::read_to_string("/proc/net/tcp6") {
        sockets.extend(parse_listeners(&v6));
    }
    sockets.retain(|(port, _)| ports.contains(port));
    let mut owners: Vec<(u64, u32)> = Vec::new();
    if !sockets.is_empty() {
        for process in std::fs::read_dir("/proc").ok()?.flatten() {
            let Some(pid) = process.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
            let Ok(descriptors) = std::fs::read_dir(process.path().join("fd")) else { continue };
            for descriptor in descriptors.flatten() {
                let Ok(target) = std::fs::read_link(descriptor.path()) else { continue };
                let target = target.to_string_lossy();
                let inode = target.strip_prefix("socket:[").and_then(|t| t.strip_suffix(']')).and_then(|t| t.parse().ok());
                if let Some(inode) = inode {
                    if sockets.iter().any(|(_, i)| *i == inode) {
                        owners.push((inode, pid));
                    }
                }
            }
        }
    }
    Some(
        ports
            .iter()
            .map(|port| {
                sockets
                    .iter()
                    .filter(|(p, _)| p == port)
                    .map(|(_, inode)| owners.iter().find(|(i, _)| i == inode).map_or(0, |(_, pid)| *pid))
                    .collect()
            })
            .collect(),
    )
}

/// The privileged helper can inspect its own child's descriptors directly on every health check.
/// Compare every matching kernel listener, so an unrelated socket cannot satisfy the check.
pub fn owns_listeners(pid: u32, ports: &[u16]) -> bool {
    let result = (|| {
        let mut sockets = parse_listeners(&std::fs::read_to_string("/proc/net/tcp").ok()?);
        if let Ok(v6) = std::fs::read_to_string("/proc/net/tcp6") {
            sockets.extend(parse_listeners(&v6));
        }
        let owned: std::collections::HashSet<u64> = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?
            .flatten()
            .filter_map(|entry| std::fs::read_link(entry.path()).ok())
            .filter_map(|path| path.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok())
            .collect();
        Some(ports.iter().all(|&port| {
            let mut matches = sockets.iter().filter(|&&(p, _)| p == port).peekable();
            matches.peek().is_some() && matches.all(|&(_, inode)| owned.contains(&inode))
        }))
    })();
    result.unwrap_or(false)
}

/// Whether a process listens on all its ports, and nobody else does.
#[derive(Debug, PartialEq)]
pub enum Ports {
    Ready,
    Waiting,
    Taken(u16),
}

pub fn ports_state(pid: u32, ports: &[u16], owners: &[Vec<u32>]) -> Ports {
    if let Some((port, _)) = ports.iter().zip(owners).find(|(_, pids)| pids.iter().any(|&p| p != pid)) {
        return Ports::Taken(*port);
    }
    if owners.iter().all(|pids| !pids.is_empty()) {
        Ports::Ready
    } else {
        Ports::Waiting
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_kill_switch_only_lets_the_tunnel_and_the_cores_out() {
        let rules = nft_rules(990, false);
        assert_eq!(rules.matches("policy drop").count(), 3);
        assert!(rules.contains("meta skuid 990 accept"));
        assert!(rules.contains(r#"oifname "Phi2ray" accept"#));
        // Replaced in one go: an empty table first, so `delete` can't fail, then the new one.
        assert!(rules.starts_with("table inet phi2ray\ndelete table inet phi2ray\ntable inet phi2ray {"));
        assert!(!rules.contains("192.168.0.0/16"));
        // Connections opened before the kill switch must not keep going out.
        let output = &rules[rules.find("chain output").unwrap()..rules.find("chain input").unwrap()];
        assert!(!output.contains("ct state"));
    }

    #[test]
    fn the_local_network_is_optional_and_goes_both_ways() {
        let rules = nft_rules(990, true);
        assert!(rules.contains("ip daddr { 10.0.0.0/8"));
        assert!(rules.contains("ip saddr { 10.0.0.0/8"));
        assert!(rules.contains("ip6 daddr { fc00::/7 } accept"));
        if let Ok(path) = std::env::var("PHI2RAY_NFT_OUT") {
            // CI asks `nft --check` to read this.
            std::fs::write(path, rules).unwrap();
        }
    }

    fn config() -> Value {
        json!({
            "log": { "level": "warn" },
            "dns": { "servers": [{ "type": "local", "tag": "local" }], "rules": [], "final": "local" },
            "inbounds": [{ "type": "tun", "interface_name": TUN_NAME, "exclude_uid": [990] }],
            "outbounds": [
                { "type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": 9 },
                { "type": "direct", "tag": "direct" }
            ],
            "route": { "rules": [{ "ip_cidr": ["1.2.3.4/32"], "outbound": "direct" }], "final": "proxy" }
        })
    }

    #[test]
    fn a_config_can_only_do_what_the_app_builds() {
        check_tun_config(&config(), 990).unwrap();
        let refused = |edit: fn(&mut Value)| {
            let mut c = config();
            edit(&mut c);
            assert!(check_tun_config(&c, 990).is_err());
        };
        // Files and control ports.
        refused(|c| c["log"]["output"] = json!("/etc/cron.d/x"));
        refused(|c| c["experimental"] = json!({ "clash_api": { "external_controller": "0.0.0.0:9090" } }));
        refused(|c| c["route"]["rule_set"] = json!([{ "type": "local", "path": "/x" }]));
        refused(|c| c["dns"]["servers"][0]["tls"] = json!({ "certificate_path": "/x" }));
        // Other ways in or out.
        refused(|c| c["inbounds"][0]["type"] = json!("mixed"));
        refused(|c| c["inbounds"][0]["exclude_uid"] = json!([1000]));
        refused(|c| c["inbounds"].as_array_mut().unwrap().push(json!({ "type": "mixed" })));
        refused(|c| c["outbounds"][0]["server"] = json!("203.0.113.1"));
        refused(|c| c["outbounds"][1]["bind_interface"] = json!("eth0"));
    }

    #[test]
    fn listeners_come_from_the_kernels_table() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
           0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   990        0 1111 1 0\n\
           1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2222 1 0\n\
           2: 0100007F:1F91 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 3333 1 0\n\
           3: 6401A8C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4444 1 0\n";
        assert_eq!(parse_listeners(table), [(0x1F90, 1111), (0x50, 2222)]);
    }

    #[test]
    fn only_the_expected_process_may_hold_the_ports() {
        assert_eq!(ports_state(7, &[1, 2], &[vec![7], vec![7]]), Ports::Ready);
        assert_eq!(ports_state(7, &[1, 2], &[vec![7], vec![]]), Ports::Waiting);
        assert_eq!(ports_state(7, &[1, 2], &[vec![7], vec![8]]), Ports::Taken(2));
        // Someone we can't even see.
        assert_eq!(ports_state(7, &[1], &[vec![0]]), Ports::Taken(1));
    }
}
