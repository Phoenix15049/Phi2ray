//! Allowlisted sing-box outbound options, shared across the app and privileged helper.
use serde_json::Value;
use std::net::IpAddr;

pub fn keys(value: &Value, allowed: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|map| map.keys().all(|key| allowed.contains(&key.as_str())))
}

fn token(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|s| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control))
}

pub fn host(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
        || (!s.is_empty()
            && s.len() <= 253
            && s.trim_end_matches('.').split('.').all(|part| {
                !part.is_empty()
                    && part.len() <= 63
                    && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    && !part.starts_with('-')
                    && !part.ends_with('-')
            }))
}

fn tls(value: &Value) -> bool {
    keys(
        value,
        &[
            "enabled",
            "server_name",
            "insecure",
            "alpn",
            "certificate",
            "min_version",
        ],
    ) && value["enabled"] == true
        && value.get("insecure").is_none_or(|v| v == false)
        && value
            .get("server_name")
            .is_none_or(|v| v.as_str().is_some_and(host))
        && value.get("alpn").is_none_or(|v| {
            v.as_array()
                .is_some_and(|a| a.len() <= 8 && a.iter().all(token))
        })
        && value.get("certificate").is_none_or(inline_pem)
        && value
            .get("min_version")
            .is_none_or(|v| matches!(v.as_str(), Some("1.2" | "1.3")))
}

fn inline_pem(value: &Value) -> bool {
    let block = |v: &Value| {
        v.as_str()
            .is_some_and(|s| s.len() <= 16_384 && s.starts_with("-----BEGIN "))
    };
    block(value)
        || value
            .as_array()
            .is_some_and(|a| !a.is_empty() && a.len() <= 8 && a.iter().all(block))
}

fn uuid(value: &Value) -> bool {
    value.as_str().is_some_and(|id| {
        id.len() == 36
            && id.bytes().enumerate().all(|(index, b)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
    })
}

pub fn validate(out: &Value) -> Result<(), &'static str> {
    let kind = out["type"]
        .as_str()
        .ok_or("Missing sing-box outbound type.")?;
    let allowed: &[&str] = match kind {
        "tuic" => &[
            "uuid",
            "password",
            "tls",
            "congestion_control",
            "udp_relay_mode",
            "network",
        ],
        "hysteria" => &[
            "up",
            "down",
            "up_mbps",
            "down_mbps",
            "auth",
            "auth_str",
            "obfs",
            "tls",
            "network",
        ],
        "hysteria2" => &["up_mbps", "down_mbps", "password", "obfs", "tls", "network"],
        "anytls" => &["password", "tls"],
        "naive" => &["username", "password", "tls", "quic"],
        "ssh" => &[
            "user",
            "password",
            "private_key",
            "private_key_passphrase",
            "host_key",
        ],
        "snell" => &[
            "psk",
            "version",
            "userkey",
            "network",
            "reuse",
            "obfs_mode",
            "obfs_host",
            "mode",
        ],
        "shadowtls" => &["version", "password", "tls"],
        "shadowsocks" => &["method", "password", "network"],
        "socks" => &["version", "username", "password", "network"],
        "http" => &["username", "password", "tls"],
        "trojan" => &["password", "tls"],
        "vless" => &["uuid", "flow", "packet_encoding", "tls", "network"],
        "vmess" => &[
            "uuid",
            "alter_id",
            "security",
            "packet_encoding",
            "tls",
            "network",
        ],
        _ => return Err("Unsupported sing-box outbound type."),
    };
    if !out.as_object().is_some_and(|map| {
        map.keys().all(|key| {
            matches!(
                key.as_str(),
                "type" | "tag" | "server" | "server_port" | "detour"
            ) || allowed.contains(&key.as_str())
        })
    }) {
        return Err("Unsupported sing-box outbound option.");
    }
    if !out["server"].as_str().is_some_and(host)
        || !out["server_port"]
            .as_u64()
            .is_some_and(|n| (1..=65535).contains(&n))
    {
        return Err("A sing-box outbound needs one server and a valid port.");
    }
    let has_tls = out.get("tls").is_some_and(tls);
    if (matches!(
        kind,
        "tuic"
            | "hysteria"
            | "hysteria2"
            | "anytls"
            | "naive"
            | "shadowtls"
            | "trojan"
            | "vless"
            | "vmess"
    ) || out.get("tls").is_some())
        && !has_tls
    {
        return Err(
            "This sing-box outbound requires verified TLS. Use a trusted certificate or inline CA.",
        );
    }
    if kind == "naive" && out["tls"].get("certificate").is_some() {
        return Err("Use a NaïveProxy server with a certificate trusted by the system.");
    }
    for key in [
        "username",
        "user",
        "password",
        "private_key_passphrase",
        "psk",
        "userkey",
    ] {
        if out.get(key).is_some_and(|v| v != "" && !token(v)) {
            return Err("Invalid sing-box credentials.");
        }
    }
    if out
        .get("network")
        .is_some_and(|v| !matches!(v.as_str(), Some("tcp" | "udp")))
    {
        return Err("Invalid sing-box outbound network.");
    }
    if out
        .get("packet_encoding")
        .is_some_and(|v| !matches!(v.as_str(), Some("" | "packetaddr" | "xudp")))
    {
        return Err("Invalid sing-box packet encoding.");
    }
    let bandwidth = |side: &str, mbps: &str| {
        out.get(side).is_some_and(token)
            ^ out
                .get(mbps)
                .is_some_and(|v| v.as_u64().is_some_and(|n| (1..=100_000).contains(&n)))
    };
    let valid = match kind {
        "tuic" => {
            uuid(&out["uuid"])
                && out
                    .get("congestion_control")
                    .is_none_or(|v| matches!(v.as_str(), Some("cubic" | "new_reno" | "bbr")))
                && out
                    .get("udp_relay_mode")
                    .is_none_or(|v| matches!(v.as_str(), Some("native" | "quic")))
        }
        "hysteria" => {
            bandwidth("up", "up_mbps")
                && bandwidth("down", "down_mbps")
                && out.get("auth").is_none_or(token)
                && out.get("auth_str").is_none_or(token)
                && !(out.get("auth").is_some() && out.get("auth_str").is_some())
                && out.get("obfs").is_none_or(token)
        }
        "hysteria2" => {
            token(&out["password"])
                && ["up_mbps", "down_mbps"].iter().all(|key| {
                    out.get(key)
                        .is_none_or(|v| v.as_u64().is_some_and(|n| n <= 100_000))
                })
                && out.get("obfs").is_none_or(|v| {
                    keys(v, &["type", "password"])
                        && v["type"] == "salamander"
                        && token(&v["password"])
                })
        }
        "anytls" => token(&out["password"]),
        "naive" => {
            token(&out["username"])
                && token(&out["password"])
                && out.get("quic").is_none_or(Value::is_boolean)
        }
        "ssh" => {
            token(&out["user"])
                && out.get("private_key").is_none_or(inline_pem)
                && (token(&out["password"]) || inline_pem(&out["private_key"]))
                && out["host_key"]
                    .as_array()
                    .is_some_and(|a| !a.is_empty() && a.len() <= 8 && a.iter().all(token))
        }
        "snell" => {
            token(&out["psk"])
                && matches!(out["version"].as_u64(), Some(4 | 6))
                && out.get("reuse").is_none_or(Value::is_boolean)
                && if out["version"] == 4 {
                    out.get("mode").is_none()
                        && out
                            .get("obfs_mode")
                            .is_none_or(|v| matches!(v.as_str(), Some("none" | "http")))
                        && out
                            .get("obfs_host")
                            .is_none_or(|v| v.as_str().is_some_and(host))
                } else {
                    out["psk"]
                        .as_str()
                        .is_some_and(|s| (12..=255).contains(&s.len()))
                        && out.get("obfs_host").is_none()
                        && out.get("obfs_mode").is_none()
                        && out
                            .get("mode")
                            .is_none_or(|v| matches!(v.as_str(), Some("default" | "unshaped")))
                }
        }
        "shadowtls" => out["version"] == 3 && token(&out["password"]),
        "shadowsocks" => {
            token(&out["password"])
                && matches!(
                    out["method"].as_str(),
                    Some(
                        "aes-128-gcm"
                            | "aes-192-gcm"
                            | "aes-256-gcm"
                            | "chacha20-ietf-poly1305"
                            | "xchacha20-ietf-poly1305"
                            | "2022-blake3-aes-128-gcm"
                            | "2022-blake3-aes-256-gcm"
                            | "2022-blake3-chacha20-poly1305"
                    )
                )
        }
        "socks" => out.get("version").is_none_or(|v| v == "5"),
        "http" => true,
        "trojan" => token(&out["password"]),
        "vless" => {
            uuid(&out["uuid"])
                && out
                    .get("flow")
                    .is_none_or(|v| matches!(v.as_str(), Some("" | "xtls-rprx-vision")))
        }
        "vmess" => {
            uuid(&out["uuid"])
                && out.get("alter_id").is_none_or(|v| v == 0)
                && out.get("security").is_none_or(|v| {
                    matches!(
                        v.as_str(),
                        Some("auto" | "aes-128-gcm" | "chacha20-poly1305")
                    )
                })
        }
        _ => unreachable!(),
    };
    if valid {
        Ok(())
    } else {
        Err("Invalid sing-box options. SSH requires a pinned host key, and ShadowTLS requires version 3.")
    }
}

pub fn check_openconnect(endpoint: &Value) -> bool {
    if !keys(
        endpoint,
        &[
            "type",
            "tag",
            "server",
            "system",
            "flavor",
            "username",
            "password",
            "cookie",
            "auth_group",
            "no_udp",
            "ipv6_disabled",
            "tls",
            "external_auth_disabled",
            "compression_disabled",
        ],
    ) || endpoint["type"] != "openconnect"
        || endpoint["tag"] != "vpn"
        || endpoint["system"] != false
        || endpoint["external_auth_disabled"] != true
        || endpoint["compression_disabled"] != true
        || endpoint.get("flavor").is_some_and(|v| {
            !matches!(
                v.as_str(),
                Some("anyconnect" | "gp" | "fortinet" | "f5" | "pulse" | "nc")
            )
        })
        || ["no_udp", "ipv6_disabled"]
            .iter()
            .any(|key| endpoint.get(key).is_some_and(|v| !v.is_boolean()))
        || ["username", "password", "auth_group", "cookie"]
            .iter()
            .any(|key| endpoint.get(key).is_some_and(|v| !token(v)))
        || !(token(&endpoint["cookie"])
            || (token(&endpoint["username"]) && token(&endpoint["password"])))
    {
        return false;
    }
    let tls = &endpoint["tls"];
    keys(tls, &["server_name", "insecure", "certificate_authority"])
        && tls["server_name"].as_str().is_some_and(host)
        && tls.get("insecure").is_none_or(|v| v == false)
        && tls.get("certificate_authority").is_none_or(inline_pem)
}

/// The array is ordered from the exit proxy to the one that actually dials the network.
pub fn check_path(path: &[Value]) -> Result<(), &'static str> {
    if path.is_empty() || path.len() > 4 {
        return Err("A sing-box profile needs one to four chained outbounds.");
    }
    for (i, outbound) in path.iter().enumerate() {
        validate(outbound)?;
        if i + 1 < path.len()
            && !outbound["server"]
                .as_str()
                .is_some_and(|s| s.parse::<IpAddr>().is_ok())
        {
            return Err("Use literal IP addresses for inner sing-box hops and TLS server_name for their hostnames.");
        }
        if outbound["type"] == "shadowtls"
            && (i == 0 || path[i - 1]["type"] != "shadowsocks" || i + 1 != path.len())
        {
            return Err("ShadowTLS 3 must be the outer hop of a Shadowsocks outbound.");
        }
    }
    Ok(())
}
