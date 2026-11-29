//! Translates an inline OpenVPN client profile to sing-box without forwarding file paths,
//! scripts, proxy chains, or platform networking directives.

use std::{collections::HashMap, net::IpAddr};

use serde_json::{json, Value};

use super::{new_id, LibraryPreferences, Profile, Protocol, Stream};

const MAX_CONFIG: usize = 128 * 1024;
const INLINE: &[&str] = &["auth-user-pass", "ca", "cert", "key", "peer-fingerprint", "tls-auth", "tls-crypt", "tls-crypt-v2"];

pub(crate) fn looks_like_config(text: &str) -> bool {
    let mut client = false;
    let mut remote = false;
    for line in text.lines().take(512) {
        let mut words = line.split_ascii_whitespace();
        match words.next() {
            Some("client" | "tls-client") => client = true,
            Some("dev") if words.next().is_some_and(|dev| dev.starts_with("tun") || dev.starts_with("tap")) => client = true,
            Some("remote") if words.next().is_some() => remote = true,
            _ => {}
        }
        if client && remote { return true; }
    }
    false
}

pub(crate) fn parse_config(text: &str, name: &str) -> Result<Profile, String> {
    let config = endpoint(text, None)?;
    let address = config["server"].as_str().unwrap().to_owned();
    let port = config["server_port"].as_u64().unwrap() as u16;
    let name = if name.trim().is_empty() { format!("OpenVPN {address}:{port}") } else { name.to_owned() };
    Ok(Profile {
        id: new_id(), name, protocol: Protocol::Openvpn, address, port,
        secret: String::new(), method: String::new(), flow: String::new(), alter_id: 0, group_id: String::new(),
        stream: Stream {
            network: config["network"].as_str().unwrap().to_owned(),
            security: "tls".into(), ..Stream::default()
        },
        outbound_settings: Some(json!({"config": text})), mux: None,
        library: LibraryPreferences::default(),
    })
}

pub(crate) fn endpoint(text: &str, pinned_ip: Option<IpAddr>) -> Result<Value, String> {
    if text.len() > MAX_CONFIG {
        return Err("OpenVPN profiles must be at most 128 KiB.".into());
    }
    if text.chars().any(|c| c.is_ascii_control() && !matches!(c, '\r' | '\n' | '\t')) {
        return Err("OpenVPN profile contains invalid control characters.".into());
    }
    let mut result = json!({
        "type": "openvpn-client", "tag": "vpn", "mode": "tls", "system": false,
        "route_no_pull": true, "allow_compression": "no",
        "tls": {"remote_certificate_tls": "server", "certificate_profile": "preferred", "version_min": "1.2"}
    });
    let mut materials = HashMap::<&str, String>::new();
    let mut declarations = Vec::new();
    let mut declared_fingerprints = Vec::new();
    let mut lines = text.trim_start_matches('\u{feff}').lines().enumerate();
    let mut remote: Option<(String, Option<u16>, Option<&'static str>)> = None;
    let mut port = 1194;
    let mut proto = "udp";
    let mut client = false;
    let mut auth_requested = false;
    let mut wrap_direction = None;
    let mut legacy_cipher = None;
    while let Some((index, line)) = lines.next() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) { continue; }
        if let Some(tag) = line.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            if !INLINE.contains(&tag) || materials.contains_key(tag) {
                return Err(format!("OpenVPN line {} has an unsupported or duplicate inline block.", index + 1));
            }
            let mut content = String::new();
            let close = format!("</{tag}>");
            let mut complete = false;
            for (_, raw) in lines.by_ref() {
                if raw.trim() == close { complete = true; break; }
                content.push_str(raw);
                content.push('\n');
            }
            if !complete || content.trim().is_empty() {
                return Err(format!("OpenVPN line {} has an empty or unclosed inline block.", index + 1));
            }
            materials.insert(tag, content);
            continue;
        }
        let invalid = || format!("OpenVPN line {} has an unsupported or invalid option.", index + 1);
        let tokens = split_options(line).ok_or_else(invalid)?;
        let words: Vec<&str> = tokens.iter().map(String::as_str).collect();
        match words.as_slice() {
            ["client" | "tls-client"] => client = true,
            ["dev", kind] if *kind == "tun" || kind.strip_prefix("tun").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) => {}
            ["dev-type", "tun"] => {}
            ["remote", host, rest @ ..] if remote.is_none() && rest.len() <= 2 => {
                let address = parse_host(host).ok_or_else(invalid)?;
                let remote_port = rest.first().map(|s| parse_port(s).ok_or_else(invalid)).transpose()?;
                let network = rest.get(1).map(|s| parse_network(s).ok_or_else(invalid)).transpose()?;
                remote = Some((address, remote_port, network));
            }
            ["proto", transport] => proto = parse_network(transport).ok_or_else(invalid)?,
            ["port" | "rport", value] => port = parse_port(value).ok_or_else(invalid)?,
            ["remote-cert-tls" | "ns-cert-type", "server"] => {}
            ["verify-x509-name", name, kind @ ..] if !name.is_empty() && kind.len() <= 1 => {
                let kind = kind.first().copied().unwrap_or("subject");
                if !matches!(kind, "name" | "name-prefix" | "subject") { return Err(invalid()); }
                result["tls"]["server_name"] = json!(name);
                result["tls"]["server_name_type"] = json!(kind);
            }
            ["tls-version-min", version @ ("1.2" | "1.3")] => result["tls"]["version_min"] = json!(version),
            ["tls-version-max", version @ ("1.2" | "1.3")] => result["tls"]["version_max"] = json!(version),
            ["tls-cert-profile", profile @ ("legacy" | "preferred" | "suiteb")] => result["tls"]["certificate_profile"] = json!(profile),
            ["peer-fingerprint", "[inline]"] => declarations.push("peer-fingerprint".to_owned()),
            ["peer-fingerprint", fingerprint] => {
                declared_fingerprints.push(fingerprint_value(fingerprint).ok_or_else(invalid)?);
            }
            ["auth-user-pass"] | ["auth-user-pass", "[inline]"] => auth_requested = true,
            [tag @ ("ca" | "cert" | "key" | "tls-auth" | "tls-crypt" | "tls-crypt-v2"), "[inline]"] => {
                declarations.push((*tag).to_owned());
            }
            ["tls-auth", "[inline]", direction] | ["key-direction", direction] => {
                wrap_direction = Some(match *direction { "0" => "server", "1" => "client", _ => return Err(invalid()) });
                if words[0] == "tls-auth" { declarations.push("tls-auth".to_owned()); }
            }
            ["data-ciphers" | "ncp-ciphers", ciphers] => {
                let values: Vec<&str> = ciphers.split(':').collect();
                if values.len() > 16 || values.iter().any(|cipher| !supported_cipher(cipher)) {
                    return Err("OpenVPN data-ciphers must use supported encrypted ciphers.".into());
                }
                result["data_ciphers"] = json!(values);
            }
            ["data-ciphers-fallback", cipher] if supported_cipher(cipher) => result["data_ciphers_fallback"] = json!(cipher),
            ["cipher", cipher] if supported_cipher(cipher) => legacy_cipher = Some((*cipher).to_owned()),
            ["auth", digest @ ("SHA1" | "SHA224" | "SHA256" | "SHA384" | "SHA512")] => result["auth"] = json!(digest),
            ["tun-mtu", value] => {
                let mtu = value.parse::<u16>().ok().filter(|n| (1280..=9000).contains(n)).ok_or_else(invalid)?;
                result["mtu"] = json!(mtu);
            }
            ["ping" | "ping-restart" | "reneg-sec", value] => {
                let seconds = value.parse::<u32>().ok().filter(|n| *n <= 86400).ok_or_else(invalid)?;
                let field = match words[0] { "ping" => "ping_interval", "ping-restart" => "ping_restart", _ => "renegotiate_interval" };
                if seconds > 0 { result[field] = json!(format!("{seconds}s")); }
                if seconds == 0 && words[0] == "reneg-sec" { result["renegotiate_disabled"] = json!(true); }
                if seconds == 0 && words[0] == "ping-restart" { result["ping_restart_disabled"] = json!(true); }
            }
            ["explicit-exit-notify", times @ ..] if times.len() <= 1 => {
                let count = times.first().copied().unwrap_or("1").parse::<u8>().ok().filter(|n| *n <= 5).ok_or_else(invalid)?;
                result["explicit_exit_notify"] = json!(count);
            }
            // The app owns routing, DNS, logs and retries.
            ["nobind" | "persist-key" | "persist-tun" | "fast-io" | "pull" | "route-nopull" | "auth-nocache" | "block-outside-dns"] => {}
            ["verb" | "mute" | "resolv-retry" | "route-delay" | "redirect-gateway" | "redirect-private", ..] => {}
            _ => return Err(invalid()),
        }
    }

    let Some((address, remote_port, network)) = remote.filter(|_| client) else {
        return Err("OpenVPN needs a TLS client profile with exactly one remote server.".into());
    };
    if declarations.iter().any(|tag| !materials.contains_key(tag.as_str())) {
        return Err("OpenVPN material marked inline is missing from the profile.".into());
    }
    if let Some(ca) = materials.get("ca") {
        result["tls"]["certificate"] = json!([ca]);
    }
    if let Some(fingerprints) = materials.get("peer-fingerprint") {
        for line in fingerprints.lines().filter(|line| !line.trim().is_empty()) {
            declared_fingerprints.push(fingerprint_value(line.trim()).ok_or("OpenVPN contains an invalid SHA-256 peer fingerprint.")?);
        }
    }
    if declared_fingerprints.len() > 16 { return Err("OpenVPN allows up to 16 peer fingerprints.".into()); }
    if !declared_fingerprints.is_empty() {
        result["tls"]["peer_fingerprint"] = json!(declared_fingerprints);
    } else if !materials.contains_key("ca") {
        return Err("OpenVPN requires an inline CA certificate or a SHA-256 peer fingerprint.".into());
    }
    match (materials.get("cert"), materials.get("key")) {
        (Some(cert), Some(key)) => {
            result["tls"]["client_certificate"] = json!([cert]);
            result["tls"]["client_key"] = json!([key]);
        }
        (None, None) => {}
        _ => return Err("OpenVPN requires both inline client certificate and private key.".into()),
    }
    if let Some(credentials) = materials.get("auth-user-pass") {
        let lines: Vec<_> = credentials.lines().collect();
        let [user, pass] = lines.as_slice() else {
            return Err("OpenVPN inline credentials require one username and one password.".into());
        };
        if user.is_empty() || pass.is_empty() {
            return Err("OpenVPN inline username and password must be nonempty.".into());
        }
        result["username"] = json!(user);
        result["password"] = json!(pass);
    } else if auth_requested {
        return Err("OpenVPN requires inline credentials when auth-user-pass is set.".into());
    }
    for (tag, kind) in [("tls-auth", "tls_auth"), ("tls-crypt", "tls_crypt"), ("tls-crypt-v2", "tls_crypt_v2")] {
        if let Some(key) = materials.get(tag) {
            if !result["tls"]["control_wrap"].is_null() {
                return Err("OpenVPN allows only one inline control-channel key.".into());
            }
            if tag != "tls-auth" && wrap_direction.is_some() {
                return Err("OpenVPN key-direction applies to tls-auth only.".into());
            }
            result["tls"]["control_wrap"] = json!({"type": kind, "key": [key]});
            if let Some(direction) = wrap_direction {
                result["tls"]["control_wrap"]["direction"] = json!(direction);
            }
        }
    }
    if wrap_direction.is_some() && !materials.contains_key("tls-auth") {
        return Err("OpenVPN key-direction requires an inline tls-auth key.".into());
    }
    if let Some(cipher) = legacy_cipher {
        if result["data_ciphers"].is_null() { result["data_ciphers"] = json!([cipher]); }
        if result["data_ciphers_fallback"].is_null() { result["data_ciphers_fallback"] = json!(cipher); }
    }
    result["server"] = json!(pinned_ip.map(|ip| ip.to_string()).unwrap_or(address));
    result["server_port"] = json!(remote_port.unwrap_or(port));
    result["network"] = json!(network.unwrap_or(proto));
    Ok(result)
}

fn parse_host(value: &str) -> Option<String> {
    let value = value.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(value);
    if let Ok(ip) = value.parse::<IpAddr>() { return Some(ip.to_string()); }
    if value.len() > 254 || !value.is_ascii() { return None; }
    let fqdn = value.strip_suffix('.').unwrap_or(value);
    fqdn.split('.').all(|label| !label.is_empty() && label.len() <= 63
        && !label.starts_with('-') && !label.ends_with('-')
        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')).then(|| value.to_ascii_lowercase())
}

fn parse_port(value: &str) -> Option<u16> {
    value.parse().ok().filter(|port| *port != 0)
}

fn parse_network(value: &str) -> Option<&'static str> {
    match value {
        "udp" => Some("udp"), "udp4" => Some("udp4"), "udp6" => Some("udp6"),
        "tcp" | "tcp-client" => Some("tcp"),
        "tcp4" | "tcp4-client" => Some("tcp4"),
        "tcp6" | "tcp6-client" => Some("tcp6"),
        _ => None,
    }
}

fn supported_cipher(value: &str) -> bool {
    matches!(value, "AES-128-GCM" | "AES-192-GCM" | "AES-256-GCM" | "CHACHA20-POLY1305" |
        "AES-128-CBC" | "AES-192-CBC" | "AES-256-CBC")
}

fn fingerprint_value(input: &str) -> Option<String> {
    let value = input.replace(':', "");
    (value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())).then(|| value.to_ascii_lowercase())
}

fn split_options(line: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut active = false;
    let mut quote = None;
    let mut escape = false;
    for ch in line.chars() {
        if escape {
            word.push(ch);
            escape = false;
        } else if ch == '\\' && quote != Some('\'') {
            active = true;
            escape = true;
        } else if let Some(delimiter) = quote {
            if delimiter == ch { quote = None; } else { word.push(ch); }
        } else if matches!(ch, '\'' | '"') {
            active = true;
            quote = Some(ch);
        } else if ch.is_ascii_whitespace() {
            if active { tokens.push(std::mem::take(&mut word)); active = false; }
        } else if !active && matches!(ch, '#' | ';') {
            break;
        } else {
            active = true;
            word.push(ch);
        }
    }
    if quote.is_some() || escape { return None; }
    if active { tokens.push(word); }
    Some(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(extra: &str) -> String {
        format!("client\ndev tun\nremote vpn.example.test 1194 tcp-client\npeer-fingerprint {}\n{extra}", "AB".repeat(32))
    }

    #[test]
    fn converts_pinned_client_settings_and_ignores_operating_system_routes() {
        let text = sample("redirect-gateway def1\nverify-x509-name \"VPN example\" name\n<auth-user-pass>\nuser\npass\n</auth-user-pass>");
        assert!(looks_like_config(&text));
        let profile = parse_config(&text, "Example").unwrap();
        assert_eq!(profile.address, "vpn.example.test");
        assert_eq!(profile.stream.network, "tcp");
        assert_eq!(profile.name, "Example");
        let cfg = endpoint(&text, Some("192.0.2.1".parse().unwrap())).unwrap();
        assert_eq!(cfg["server"], "192.0.2.1");
        assert_eq!(cfg["tls"]["server_name"], "VPN example");
        assert_eq!(cfg["tls"]["remote_certificate_tls"], "server");
        assert_eq!(cfg["route_no_pull"], true);
        assert_eq!(cfg["system"], false);
        assert!(cfg.get("redirect_gateway").is_none());
        assert_eq!(cfg["username"], "user");
    }

    #[test]
    fn rejects_file_references_hooks_tap_and_unverified_tls() {
        for extra in ["ca local.pem", "auth-user-pass secret.txt", "up script", "dev tap",
            "remote-cert-tls none", "tls-version-min 1.0", "cipher none", "<key>\nprivate"] {
            let err = endpoint(&sample(extra), None).unwrap_err();
            assert!(!err.contains("secret") && !err.contains("private"), "{err}");
        }
        assert!(endpoint("client\ndev tun\nremote example.test", None).is_err());
    }
}
