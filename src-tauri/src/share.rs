//! The share link of a saved server, for copying or as a QR code.
//!
//! A link can say less than a configuration. So every link made here is read back the way an
//! import would, and is only handed out when that gives the same connection. Otherwise the user
//! is pointed to the JSON export, instead of getting a link that quietly lost an option.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde_json::{json, Value};

use crate::config::for_export;
use crate::parser::{parse_link, Profile, Protocol};

/// Everything but the characters that never need escaping in a URL.
const ESCAPE: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');

const NO_LINK: &str = "This server uses options a share link can't carry. Copy its configuration JSON instead.";

pub fn link(profile: &Profile) -> Result<String, String> {
    let profile = profile.validated()?;
    let link = build(&profile).ok_or(NO_LINK)?;
    let read_back = parse_link(&link).and_then(|p| p.validated()).map_err(|_| NO_LINK)?;
    if comparable(&profile) != comparable(&read_back) || read_back.name != profile.name.trim() {
        return Err(NO_LINK.into());
    }
    Ok(link)
}

fn escape(value: &str) -> String {
    utf8_percent_encode(value, ESCAPE).to_string()
}

fn text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) => items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(","),
        _ => String::new(),
    }
}

/// `key=value` pairs, without the empty ones.
fn query(pairs: &[(&str, String)]) -> String {
    let pairs: Vec<String> =
        pairs.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{k}={}", escape(v))).collect();
    if pairs.is_empty() { String::new() } else { format!("?{}", pairs.join("&")) }
}

fn build(p: &Profile) -> Option<String> {
    let host = if p.address.contains(':') { format!("[{}]", p.address) } else { p.address.clone() };
    let server = format!("{host}:{}", p.port);
    let name = escape(p.name.trim());
    if p.protocol == Protocol::Singbox {
        return singbox(p, &server, &name);
    }
    let export = for_export(p);
    let settings = &export["outbounds"][0]["settings"];
    let stream = &export["outbounds"][0]["streamSettings"];
    match p.protocol {
        Protocol::Vless | Protocol::Trojan => {
            let mut pairs = Vec::new();
            if p.protocol == Protocol::Vless {
                pairs.push(("encryption", text(&settings["encryption"])));
            }
            pairs.push(("flow", text(&settings["flow"])));
            pairs.extend(options(stream));
            let scheme = if p.protocol == Protocol::Vless { "vless" } else { "trojan" };
            Some(format!("{scheme}://{}@{server}{}#{name}", escape(&p.secret), query(&pairs)))
        }
        Protocol::Vmess => {
            let options: std::collections::HashMap<_, _> = options(stream).into_iter().collect();
            let get = |key: &str| options.get(key).cloned().unwrap_or_default();
            let grpc = p.stream.network == "grpc";
            let mut v = json!({
                "v": "2", "ps": p.name.trim(), "add": p.address, "port": p.port.to_string(), "id": p.secret,
                "aid": p.alter_id.to_string(), "scy": crate::parser::or(&p.method, "auto"), "net": get("type"),
                "type": if grpc { crate::parser::or(&get("mode"), "gun") } else { crate::parser::or(&get("headerType"), "none") },
                "host": get("host"), "path": if grpc { get("serviceName") } else { get("path") },
                "tls": if get("security") == "none" { String::new() } else { get("security") },
                "sni": get("sni"), "alpn": get("alpn"), "fp": get("fp"),
            });
            // Not part of the original format; only written when the server needs them.
            for key in ["pcs", "vcn", "ech", "extra", "seed"] {
                if !get(key).is_empty() { v[key] = json!(get(key)); }
            }
            Some(format!("vmess://{}", STANDARD.encode(v.to_string())))
        }
        Protocol::Shadowsocks => {
            // The 2022 ciphers are written plainly, the older ones in base64 (SIP002, SIP022).
            let user = if p.method.starts_with("2022-") {
                format!("{}:{}", escape(&p.method), escape(&p.secret))
            } else {
                URL_SAFE_NO_PAD.encode(format!("{}:{}", p.method, p.secret))
            };
            Some(format!("ss://{user}@{server}#{name}"))
        }
        Protocol::Socks | Protocol::Http => {
            let scheme = match (&p.protocol, p.stream.security.as_str()) {
                (Protocol::Socks, _) => "socks5",
                (_, "tls") => "https-proxy",
                _ => "http-proxy",
            };
            let (user, pass) = (text(&settings["user"]), text(&settings["pass"]));
            let login = if user.is_empty() { String::new() } else { format!("{}:{}@", escape(&user), escape(&pass)) };
            Some(format!("{scheme}://{login}{server}#{name}"))
        }
        Protocol::Hysteria => {
            let tls = &stream["tlsSettings"];
            let pairs = query(&[
                ("sni", text(&tls["serverName"])),
                ("alpn", text(&tls["alpn"])),
                ("pinSHA256", text(&tls["pinnedPeerCertSha256"])),
            ]);
            Some(format!("hysteria2://{}@{server}{pairs}#{name}", escape(&p.secret)))
        }
        Protocol::Masque | Protocol::Wireguard | Protocol::Openvpn | Protocol::Singbox => None,
    }
}

/// Transport and security as the usual link parameters.
fn options(stream: &Value) -> Vec<(&'static str, String)> {
    let network = text(&stream["network"]);
    let security = text(&stream["security"]);
    let mut out = Vec::new();
    match network.as_str() {
        "ws" | "httpupgrade" | "xhttp" => {
            let transport = &stream[format!("{network}Settings")];
            out.push(("path", text(&transport["path"])));
            let host = text(&transport["host"]);
            out.push(("host", if host.is_empty() { text(&transport["headers"]["Host"]) } else { host }));
            if network == "xhttp" {
                out.push(("mode", text(&transport["mode"])));
                if transport["extra"].is_object() {
                    out.push(("extra", transport["extra"].to_string()));
                }
            }
        }
        "grpc" => {
            let grpc = &stream["grpcSettings"];
            out.push(("serviceName", text(&grpc["serviceName"])));
            out.push(("mode", if grpc["multiMode"] == true { "multi" } else { "gun" }.into()));
            out.push(("host", text(&grpc["authority"])));
            // The name other clients use for the same thing.
            out.push(("authority", text(&grpc["authority"])));
        }
        "kcp" => {
            out.push(("headerType", text(&stream["kcpSettings"]["header"]["type"])));
            out.push(("seed", text(&stream["kcpSettings"]["seed"])));
        }
        _ => {
            let header = &stream["tcpSettings"]["header"];
            if header["type"] == "http" {
                out.push(("headerType", "http".into()));
                out.push(("path", text(&header["request"]["path"])));
                out.push(("host", text(&header["request"]["headers"]["Host"])));
            }
        }
    }
    match security.as_str() {
        "tls" => {
            let tls = &stream["tlsSettings"];
            for (key, field) in [("sni", "serverName"), ("fp", "fingerprint"), ("alpn", "alpn"),
                ("pcs", "pinnedPeerCertSha256"), ("vcn", "verifyPeerCertByName"), ("ech", "echConfigList")] {
                out.push((key, text(&tls[field])));
            }
        }
        "reality" => {
            let reality = &stream["realitySettings"];
            for (key, field) in [("sni", "serverName"), ("fp", "fingerprint"), ("pbk", "publicKey"),
                ("sid", "shortId"), ("spx", "spiderX"), ("pqv", "mldsa65Verify")] {
                out.push((key, text(&reality[field])));
            }
        }
        _ => {}
    }
    out.push(("type", network));
    out.push(("security", security));
    out
}

fn singbox(p: &Profile, server: &str, name: &str) -> Option<String> {
    let outbounds = p.outbound_settings.as_ref()?["outbounds"].as_array()?;
    let [out] = outbounds.as_slice() else { return None };
    let get = |key: &str| text(&out[key]);
    let kind = out["type"].as_str()?;
    let (scheme, login) = match kind {
        "tuic" => ("tuic", format!("{}:{}", escape(&get("uuid")), escape(&get("password")))),
        "anytls" => ("anytls", escape(&get("password"))),
        "hysteria2" => ("hysteria2", escape(&get("password"))),
        "hysteria" => ("hysteria", String::new()),
        "naive" => (
            if out["quic"] == true { "naive+quic" } else { "naive+https" },
            format!("{}:{}", escape(&get("username")), escape(&get("password"))),
        ),
        "ssh" => ("ssh", format!("{}:{}", escape(&get("user")), escape(&get("password")))),
        _ => return None,
    };
    let mut pairs = Vec::new();
    match kind {
        "tuic" => pairs.extend([("congestion_control", get("congestion_control")), ("udp_relay_mode", get("udp_relay_mode"))]),
        "hysteria" => pairs.extend([("protocol", "udp".into()), ("auth", get("auth_str")), ("obfsParam", get("obfs")),
            ("upmbps", get("up_mbps")), ("downmbps", get("down_mbps"))]),
        "hysteria2" if out["obfs"].is_object() => {
            pairs.extend([("obfs", text(&out["obfs"]["type"])), ("obfs-password", text(&out["obfs"]["password"]))])
        }
        "ssh" => pairs.push(("host_key", text(&out["host_key"]))),
        _ => {}
    }
    pairs.extend([("sni", text(&out["tls"]["server_name"])), ("alpn", text(&out["tls"]["alpn"]))]);
    let at = if login.is_empty() { "" } else { "@" };
    Some(format!("{scheme}://{login}{at}{server}{}#{name}", query(&pairs)))
}

/// A profile's connection, without differences that don't mean anything: the core reads a missing
/// value as empty, false or zero, and a few fields have a default or are never sent anywhere.
fn comparable(p: &Profile) -> Value {
    if p.protocol == Protocol::Singbox {
        return p.outbound_settings.clone().unwrap_or_default();
    }
    let mut out = for_export(p)["outbounds"][0].take();
    if out["mux"]["enabled"] != true {
        out["mux"] = Value::Null;
    }
    if let Some(settings) = out["settings"].as_object_mut() {
        settings.remove("level");
        settings.remove("email");
        if p.protocol == Protocol::Vless { settings.remove("security"); }
    }
    let stream = &mut out["streamSettings"];
    for key in ["wsSettings", "httpupgradeSettings", "xhttpSettings"] {
        let transport = &mut stream[key];
        if transport["path"] == "/" { transport["path"] = Value::Null; }
        if transport["mode"] == "auto" { transport["mode"] = Value::Null; }
        let header = transport["headers"]["Host"].take();
        if transport["host"].as_str().unwrap_or_default().is_empty() { transport["host"] = header; }
    }
    if stream["realitySettings"]["spiderX"] == "/" { stream["realitySettings"]["spiderX"] = Value::Null; }
    for key in ["tcpSettings", "kcpSettings"] {
        if stream[key]["header"]["type"] == "none" { stream[key]["header"]["type"] = Value::Null; }
    }
    compact(&mut out);
    out
}

/// Drops empty values, inside out. Returns whether nothing is left.
fn compact(value: &mut Value) -> bool {
    match value {
        Value::Object(map) => {
            map.retain(|_, v| !compact(v));
            map.is_empty()
        }
        // Positions in a list matter, so only the list as a whole can be empty.
        Value::Array(items) => {
            for item in items.iter_mut() { compact(item); }
            items.is_empty()
        }
        Value::Null | Value::Bool(false) => true,
        Value::String(s) => s.is_empty(),
        Value::Number(n) => n.as_u64() == Some(0),
        Value::Bool(true) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "11111111-2222-3333-4444-555555555555";

    #[test]
    fn links_survive_the_round_trip() {
        let vmess = |extra: Value| {
            let mut v = json!({"v": "2", "ps": "نام & #1", "add": "a.example", "port": 443, "id": ID, "aid": "0", "scy": "auto"});
            for (k, value) in extra.as_object().unwrap() { v[k] = value.clone(); }
            format!("vmess://{}", STANDARD.encode(v.to_string()))
        };
        let pin = "ab".repeat(32);
        let links = [
            format!("vless://{ID}@a.example:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=b.example&fp=chrome&pbk=KEY&sid=01ab&spx=%2F&type=tcp#Reality%20%F0%9F%87%A9%F0%9F%87%AA"),
            format!("vless://{ID}@[2001:db8::1]:8443?security=tls&type=ws&host=cdn.example&path=%2Fa%3Fed%3D2048&alpn=h2%2Chttp%2F1.1#WS"),
            format!("vless://{ID}@a.example:443?security=tls&type=xhttp&host=c.example&path=%2Fx&mode=stream-up&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D#X"),
            format!("vless://{ID}@a.example:443?security=tls&type=grpc&serviceName=svc&mode=multi&host=auth.example&sni=b.example#G"),
            format!("vless://{ID}@a.example:80?type=tcp&headerType=http&host=a.example%2Cb.example&path=%2Fp#H"),
            format!("vless://{ID}@a.example:443?security=tls&type=httpupgrade&path=%2Fu&sni=b.example&pcs={pin}#U"),
            format!("vless://{ID}@a.example:2000?type=kcp&headerType=wechat-video&seed=s%2Bd#K"),
            "trojan://p%40ss%3Aw%2F%2B@a.example:443?type=ws&path=%2Ft#T".into(),
            vmess(json!({"net": "ws", "host": "h.example", "path": "/v", "tls": "tls", "sni": "s.example"})),
            vmess(json!({"net": "grpc", "path": "svc", "type": "gun", "tls": "tls"})),
            vmess(json!({"net": "tcp", "type": "http", "host": "h.example", "path": "/"})),
            "ss://YWVzLTI1Ni1nY206cGE6c3M@a.example:8388#SS".into(),
            "ss://2022-blake3-aes-128-gcm:MDEyMzQ1Njc4OWFiY2RlZg%3D%3D@a.example:8388#S22".into(),
            "socks5://us%3Aer:p%40ss@a.example:1080#Socks".into(),
            "https-proxy://user:pass@a.example:8443#Http".into(),
            format!("hy2://user:p%2Bq@a.example:8443?sni=cert.example&pinSHA256={pin}#Hy"),
            format!("tuic://{ID}:pass@a.example:443?alpn=h3&congestion_control=bbr#Tuic"),
            "anytls://a%3Ab@a.example#Any".into(),
            "hysteria://a.example:8443?auth=pass&upmbps=20&downmbps=80&protocol=udp#Hy1".into(),
            "hy2://pass@a.example?obfs=salamander&obfs-password=k%26y#Obfs".into(),
            "naive+https://user:pass@a.example#Naive".into(),
            format!("ssh://user:pass@a.example?host_key=ssh-ed25519%20{}#Ssh", "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        ];
        for source in links {
            let original = parse_link(&source).unwrap_or_else(|e| panic!("{source}: {e}"));
            let made = link(&original).unwrap_or_else(|e| panic!("{source}: {e}\n{:?}", build(&original.validated().unwrap())));
            let again = parse_link(&made).unwrap();
            assert_eq!(again.name, original.name);
            assert_eq!((again.address, again.port), (original.address, original.port), "{made}");
        }
    }

    #[test]
    fn servers_from_json_get_a_link_only_when_nothing_is_lost() {
        let profile = |edit: &dyn Fn(&mut Value)| {
            let mut config = json!({"remarks": "J", "outbounds": [{"tag": "proxy", "protocol": "vless",
                "settings": {"vnext": [{"address": "a.example", "port": 443, "users": [{"id": ID, "encryption": "none", "level": 8, "security": "auto"}]}]},
                "mux": {"enabled": false, "concurrency": -1},
                "streamSettings": {"network": "ws", "security": "tls", "tlsSettings": {"serverName": "s.example", "allowInsecure": false},
                    "wsSettings": {"path": "/p", "headers": {"Host": "h.example"}}}}]});
            edit(&mut config["outbounds"][0]);
            crate::parser::parse_many(&config.to_string()).profiles.remove(0)
        };
        let made = link(&profile(&|_| {})).unwrap();
        assert!(made.contains("host=h.example") && made.contains("sni=s.example"), "{made}");
        assert!(link(&profile(&|o| o["mux"]["enabled"] = json!(true))).is_err());
        assert!(link(&profile(&|o| o["streamSettings"]["wsSettings"]["headers"]["X-Key"] = json!("v"))).is_err());
        assert!(link(&profile(&|o| o["streamSettings"]["sockopt"] = json!({"tcpFastOpen": true}))).is_err());
        let wireguard = crate::parser::parse_many(&crate::parser::wireguard::tests::fixture()).profiles.remove(0);
        assert_eq!(link(&wireguard).unwrap_err(), NO_LINK);
    }
}
