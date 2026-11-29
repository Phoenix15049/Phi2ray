//! Extract a sing-box proxy path and run it in the app's private bridge.
use super::{new_id, LibraryPreferences, Profile, Protocol, Stream};
use crate::helper_protocol::singbox_options;
use crate::probe::LocalProxy;
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use std::{collections::HashSet, net::IpAddr};
use url::Url;

pub(super) fn is_config(root: &Value) -> bool {
    if let Some(outbounds) = root["outbounds"].as_array() {
        if outbounds.iter().any(|out| out["protocol"].is_string()) {
            return false;
        }
        return root.get("endpoints").is_some()
            || outbounds.iter().any(|out| out["type"].is_string());
    }
    root.get("endpoints").is_some() || (root.get("protocol").is_none() && root["type"].is_string())
}

pub(super) fn profile(root: &Value) -> Result<Profile, String> {
    if root["type"] == "openconnect"
        || root
            .get("endpoints")
            .is_some_and(|v| !v.as_array().is_some_and(Vec::is_empty))
    {
        return openconnect_profile(root);
    }
    let tag = |v: &Value| v["tag"].as_str().unwrap_or_default().to_owned();
    let mut path = if let Some(outbounds) = root.get("outbounds") {
        let nodes = outbounds
            .as_array()
            .filter(|a| !a.is_empty() && a.len() <= 16)
            .ok_or("Expected a bounded sing-box outbound list.")?;
        let proxies: Vec<_> = nodes
            .iter()
            .filter(|node| !matches!(node["type"].as_str(), Some("direct" | "block" | "dns")))
            .collect();
        let mut current =
            if let Some(final_tag) = root["route"]["final"].as_str().filter(|s| !s.is_empty()) {
                proxies
                    .iter()
                    .find(|node| node["tag"] == final_tag)
                    .copied()
            } else {
                nodes.first().filter(|first| proxies.contains(first))
            }
            .ok_or("Select a proxy in sing-box route.final.")?;
        let mut tags = HashSet::new();
        if proxies.iter().any(|node| !tags.insert(tag(node))) {
            return Err("Duplicate sing-box outbound tag.".into());
        }
        let mut path = Vec::new();
        let mut seen = HashSet::new();
        loop {
            if path.len() == 4 || !seen.insert(tag(current)) {
                return Err("The sing-box detour chain has a cycle or exceeds four hops.".into());
            }
            path.push(current.clone());
            let Some(detour) = current.get("detour") else {
                break;
            };
            let detour = detour
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or("Invalid sing-box detour tag.")?;
            current = proxies
                .iter()
                .find(|node| node["tag"] == detour)
                .copied()
                .ok_or("A sing-box detour must point to a proxy in the same configuration.")?;
        }
        if path.len() != proxies.len() {
            return Err("Import one sing-box outbound or a single linked chain.".into());
        }
        path
    } else {
        if root.get("detour").is_some() {
            return Err("Import the config containing the sing-box detour.".into());
        }
        let mut outbound = root.clone();
        if let Some(map) = outbound.as_object_mut() {
            map.remove("remarks");
        }
        vec![outbound]
    };
    let name = root["remarks"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| tag(&path[0]));
    singbox_options::check_path(&path)?;
    for (i, outbound) in path.iter_mut().enumerate() {
        outbound["tag"] = json!(format!("hop-{i}"));
        if outbound.get("detour").is_some() {
            outbound["detour"] = json!(format!("hop-{}", i + 1));
        }
    }
    let outer = path.last().unwrap();
    let address = outer["server"].as_str().unwrap().to_owned();
    let port = outer["server_port"].as_u64().unwrap() as u16;
    let network = if path.len() == 1 {
        outer["type"].as_str().unwrap()
    } else {
        "chain"
    };
    // Per-hop security is retained in the original JSON. The profile describes the physical hop.
    let security = match outer["type"].as_str().unwrap() {
        "ssh" => "ssh",
        "snell" | "shadowsocks" => "aead",
        _ if outer.get("tls").is_some() => "tls",
        _ => "none",
    };
    let sni = outer["tls"]["server_name"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let stream = Stream {
        network: network.into(),
        security: security.into(),
        sni,
        ..Default::default()
    };
    Ok(Profile {
        id: new_id(),
        name: if name.is_empty() {
            format!("{address}:{port}")
        } else {
            name
        },
        protocol: Protocol::Singbox,
        address,
        port,
        secret: String::new(),
        method: String::new(),
        flow: String::new(),
        alter_id: 0,
        group_id: String::new(),
        stream,
        outbound_settings: Some(json!({ "outbounds": path })),
        mux: None,
        library: LibraryPreferences::default(),
    })
}

fn openconnect_profile(root: &Value) -> Result<Profile, String> {
    let name = root["remarks"].as_str().unwrap_or_default();
    let mut endpoint = if root["type"] == "openconnect" {
        let mut endpoint = root
            .as_object()
            .ok_or("Expected an OpenConnect endpoint.")?
            .clone();
        endpoint.remove("remarks");
        Value::Object(endpoint)
    } else {
        if root.get("outbounds").is_some_and(|v| {
            !v.as_array().is_some_and(|a| {
                a.iter()
                    .all(|o| matches!(o["type"].as_str(), Some("direct" | "block" | "dns")))
            })
        }) {
            return Err("Import a single OpenConnect endpoint without other proxies.".into());
        }
        let [endpoint] = root["endpoints"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
        else {
            return Err("Import a single OpenConnect endpoint.".into());
        };
        if endpoint["type"] != "openconnect" {
            return Err("This sing-box endpoint type is unsupported.".into());
        }
        if root["route"]["final"]
            .as_str()
            .is_some_and(|tag| !tag.is_empty() && endpoint["tag"] != tag)
        {
            return Err("The OpenConnect endpoint must be the selected proxy.".into());
        }
        endpoint.clone()
    };
    if endpoint.get("system").is_some_and(|v| v != false) {
        return Err("OpenConnect must use a userspace endpoint.".into());
    }
    let server = endpoint["server"]
        .as_str()
        .ok_or("Missing OpenConnect server.")?;
    let authority = server.strip_prefix("https://").unwrap_or(server);
    let ipv6 = authority.parse::<std::net::Ipv6Addr>().ok();
    let authority = ipv6.map_or_else(|| authority.to_owned(), |ip| format!("[{ip}]"));
    if authority.contains(['/', '\\', '?', '#', '@']) || authority.chars().any(char::is_whitespace)
    {
        return Err(
            "OpenConnect requires one HTTPS server without a path or credentials in the URL."
                .into(),
        );
    }
    let url =
        Url::parse(&format!("https://{authority}")).map_err(|_| "Invalid OpenConnect server.")?;
    let address = super::strip_brackets(url.host_str().ok_or("Missing OpenConnect hostname.")?);
    let port = url.port().unwrap_or(443);
    if port == 0 || !singbox_options::host(&address) {
        return Err("Invalid OpenConnect server or port.".into());
    }
    let title = if name.is_empty() {
        endpoint["tag"].as_str().unwrap_or_default().to_owned()
    } else {
        name.to_owned()
    };
    endpoint["server"] = json!(if address.contains(':') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    });
    endpoint["tag"] = json!("vpn");
    endpoint["system"] = json!(false);
    endpoint["compression_disabled"] = json!(true);
    endpoint["external_auth_disabled"] = json!(true);
    if !endpoint.get("tls").is_none_or(Value::is_object) {
        return Err("Invalid OpenConnect TLS settings.".into());
    }
    if endpoint["tls"].get("server_name").is_none() {
        endpoint["tls"]["server_name"] = json!(address);
    }
    if !singbox_options::check_openconnect(&endpoint) {
        return Err("OpenConnect requires verified TLS and password or cookie authentication without files or hooks.".into());
    }
    Ok(Profile {
        id: new_id(),
        name: if title.is_empty() {
            format!("OpenConnect {address}:{port}")
        } else {
            title
        },
        protocol: Protocol::Singbox,
        address,
        port,
        secret: String::new(),
        method: String::new(),
        flow: String::new(),
        alter_id: 0,
        group_id: String::new(),
        stream: Stream {
            network: "openconnect".into(),
            security: "tls".into(),
            ..Default::default()
        },
        outbound_settings: Some(json!({ "endpoints": [endpoint] })),
        mux: None,
        library: LibraryPreferences::default(),
    })
}

pub(crate) fn bridge(
    profile: &Profile,
    ip: IpAddr,
    proxy: &LocalProxy,
    ipv4_only: bool,
) -> Result<Value, String> {
    let settings = profile
        .outbound_settings
        .as_ref()
        .ok_or("Missing sing-box profile settings.")?;
    if let Some(endpoints) = settings.get("endpoints") {
        let mut endpoint = endpoints[0].clone();
        endpoint["server"] = json!(std::net::SocketAddr::new(ip, profile.port).to_string());
        if ipv4_only {
            endpoint["ipv6_disabled"] = json!(true);
        }
        let cfg = crate::helper_protocol::endpoint_bridge_config(
            endpoint,
            proxy.port,
            &proxy.user,
            &proxy.pass,
        );
        crate::helper_protocol::check_bridge(&cfg, proxy.port)?;
        return Ok(cfg);
    }
    let mut path = settings["outbounds"]
        .as_array()
        .ok_or("Missing sing-box profile outbounds.")?
        .clone();
    let outer = path.last_mut().ok_or("Missing sing-box server.")?;
    let original = outer["server"]
        .as_str()
        .ok_or("Missing sing-box server address.")?;
    if let Some(tls) = outer.get("tls") {
        if tls.get("server_name").is_none() {
            let identity = original.to_owned();
            outer["tls"]["server_name"] = json!(identity);
        }
    }
    outer["server"] = json!(ip.to_string());
    let cfg =
        crate::helper_protocol::singbox_bridge_config(&path, proxy.port, &proxy.user, &proxy.pass);
    crate::helper_protocol::check_bridge(&cfg, proxy.port)?;
    Ok(cfg)
}

pub(super) fn parse_link(link: &str, kind: &str) -> Result<Profile, String> {
    let url = Url::parse(link).map_err(|_| "Invalid sing-box share link.")?;
    if !matches!(url.path(), "" | "/") {
        return Err("Unsupported path in a sing-box share link.".into());
    }
    let host = url.host_str().ok_or("Missing sing-box server address.")?;
    let decode = |value: &str| {
        percent_decode_str(value)
            .decode_utf8()
            .map(|s| s.into_owned())
            .map_err(|_| "Invalid sing-box share link encoding.")
    };
    let user = decode(url.username())?;
    let password = url.password().map(decode).transpose()?;
    let mut outbound = json!({
        "type": kind,
        "server": super::strip_brackets(host),
        "server_port": url.port().unwrap_or(if kind == "ssh" { 22 } else { 443 })
    });
    let mut tls = json!({"enabled": true});
    match kind {
        "tuic" => {
            outbound["uuid"] = json!(user);
            outbound["password"] = json!(password.unwrap_or_default());
        }
        "naive" => {
            outbound["username"] = json!(user);
            outbound["password"] = json!(password.unwrap_or_default());
            outbound["quic"] = json!(url.scheme() == "naive+quic");
        }
        "ssh" => {
            outbound["user"] = json!(user);
            outbound["password"] = json!(password.unwrap_or_default());
        }
        "hysteria2" => {
            outbound["password"] =
                json!(password.map_or_else(|| user.clone(), |p| format!("{user}:{p}")))
        }
        "anytls" => {
            if password.is_some() {
                return Err("Percent-encode colons in the AnyTLS password.".into());
            }
            outbound["password"] = json!(user);
        }
        "hysteria" if password.is_none() && user.is_empty() => {}
        _ => return Err("Unsupported sign-in fields in a sing-box share link.".into()),
    }
    let mut obfs = None;
    let mut obfs_password = None;
    let mut keys = HashSet::new();
    for entry in url
        .query()
        .unwrap_or_default()
        .split('&')
        .filter(|s| !s.is_empty())
    {
        let (key, value) = entry
            .split_once('=')
            .ok_or("Invalid sing-box share link option.")?;
        let (key, value) = (decode(key)?, decode(value)?);
        if !keys.insert(key.clone()) {
            return Err("Duplicate sing-box share link option.".into());
        }
        match (kind, key.as_str()) {
            ("ssh", "host_key") => outbound["host_key"] = json!([value]),
            ("hysteria", "protocol") if value == "udp" => {}
            ("hysteria", "auth") => outbound["auth_str"] = json!(value),
            ("hysteria", "obfsParam") => outbound["obfs"] = json!(value),
            ("hysteria", "upmbps") => {
                outbound["up_mbps"] = json!(value
                    .parse::<u32>()
                    .map_err(|_| "Invalid Hysteria upload rate.")?)
            }
            ("hysteria", "downmbps") => {
                outbound["down_mbps"] = json!(value
                    .parse::<u32>()
                    .map_err(|_| "Invalid Hysteria download rate.")?)
            }
            ("tuic", "congestion_control" | "udp_relay_mode") => outbound[key] = json!(value),
            ("hysteria2", "obfs") => obfs = Some(value),
            ("hysteria2", "obfs-password") => obfs_password = Some(value),
            ("ssh", _) => return Err("Unsupported SSH share link option.".into()),
            (_, "sni") | ("hysteria", "peer") if tls.get("server_name").is_none() => {
                tls["server_name"] = json!(value)
            }
            (_, "alpn") => tls["alpn"] = json!(value.split(',').collect::<Vec<_>>()),
            (_, "insecure" | "allowInsecure") if matches!(value.as_str(), "0" | "false") => {}
            _ => return Err("Unsupported sing-box share link option.".into()),
        }
    }
    match (obfs.as_deref(), obfs_password) {
        (Some("salamander"), Some(password)) => {
            outbound["obfs"] = json!({"type": "salamander", "password": password})
        }
        (Some("none" | "") | None, None) => {}
        _ => return Err("Unsupported or incomplete Hysteria 2 obfuscation.".into()),
    }
    if kind != "ssh" {
        outbound["tls"] = tls;
    }
    if let Some(name) = url.fragment().map(decode).transpose()? {
        outbound["remarks"] = json!(name);
    }
    profile(&outbound)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy() -> LocalProxy {
        LocalProxy {
            port: 23456,
            user: "exampleBridgeUser".into(),
            pass: "exampleBridgePassword".into(),
        }
    }

    #[test]
    fn share_links_round_trip_through_saved_json_and_pin_the_dial() {
        for (link, expected) in [
            ("tuic://123e4567-e89b-42d3-a456-426614174000:pass@server.example?alpn=h3&congestion_control=bbr", "tuic"),
            ("anytls://a%3Ab@server.example", "anytls"),
            ("hysteria://server.example:8443?auth=pass&upmbps=20&downmbps=80&protocol=udp", "hysteria"),
            ("hy2://pass@server.example?obfs=salamander&obfs-password=key", "hysteria2"),
            ("naive+https://user:pass@server.example", "naive"),
            ("ssh://user:pass@server.example?host_key=ssh-ed25519%20AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "ssh"),
        ] {
            let p = super::super::parse_link(link).unwrap();
            assert_eq!(p.protocol, Protocol::Singbox);
            assert_eq!(p.stream.network, expected);
            let validated = p.validated().unwrap();
            assert_eq!(validated.outbound_settings, p.outbound_settings);
            let cfg = bridge(&validated, "192.0.2.10".parse().unwrap(), &proxy(), false).unwrap();
            assert_eq!(cfg["outbounds"][0]["server"], "192.0.2.10");
            if expected != "ssh" { assert_eq!(cfg["outbounds"][0]["tls"]["server_name"], "server.example"); }
            assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
            assert_eq!(cfg["dns"]["servers"][0]["detour"], "hop-0");
        }
        assert!(super::super::parse_link("ssh://user:pass@server.example").is_err());
        assert!(super::super::parse_link("anytls://a@server.example?insecure=1").is_err());
    }

    #[test]
    fn valid_chain_cannot_add_a_listener_or_detour_to_the_network() {
        let mut imported = json!({
            "inbounds": [{"type": "tun", "auto_route": true}],
            "route": {"final": "exit"},
            "outbounds": [
                {"tag": "direct", "type": "direct"},
                {"tag": "cloak", "type": "shadowtls", "detour": null, "server": "server.example",
                    "server_port": 443, "password": "cloak", "version": 3,
                    "tls": {"enabled": true, "server_name": "tls.example"}},
                {"tag": "exit", "type": "shadowsocks", "server": "192.0.2.10", "server_port": 9000,
                    "method": "aes-128-gcm", "password": "password", "detour": "cloak"}
            ]
        });
        assert!(profile(&imported).is_err());
        imported["outbounds"][1]
            .as_object_mut()
            .unwrap()
            .remove("detour");
        let p = profile(&imported).unwrap().validated().unwrap();
        let mut cfg = bridge(&p, "192.0.2.8".parse().unwrap(), &proxy(), false).unwrap();
        assert_eq!(cfg["outbounds"][0]["type"], "shadowsocks");
        assert_eq!(cfg["outbounds"][1]["type"], "shadowtls");
        assert_eq!(cfg["outbounds"][0]["detour"], "hop-1");
        assert_eq!(cfg["outbounds"][1]["server"], "192.0.2.8");
        cfg["outbounds"][1]["tls"]["certificate_path"] = json!("unsafe");
        assert!(crate::helper_protocol::check_bridge(&cfg, proxy().port).is_err());
        imported["outbounds"][1]["detour"] = json!("exit");
        assert!(profile(&imported).is_err());
        imported["outbounds"][2]["detour"] = json!("direct");
        assert!(profile(&imported).is_err());
    }

    #[test]
    fn openconnect_uses_the_pinned_ip_and_keeps_certificate_identity() {
        let mut input = json!({"type": "openconnect", "server": "https://vpn.example:8443",
            "username": "someone", "password": "test"});
        let p = profile(&input).unwrap().validated().unwrap();
        let cfg = bridge(&p, "192.0.2.10".parse().unwrap(), &proxy(), true).unwrap();
        let endpoint = &cfg["endpoints"][0];
        assert_eq!(endpoint["server"], "192.0.2.10:8443");
        assert_eq!(endpoint["tls"]["server_name"], "vpn.example");
        assert_eq!(endpoint["system"], false);
        assert_eq!(endpoint["ipv6_disabled"], true);
        input["system"] = json!(true);
        assert!(profile(&input).is_err());
        input["system"] = json!(false);
        input["tls"]["certificate_authority_path"] = json!("unsafe");
        assert!(profile(&input).is_err());
    }
}
