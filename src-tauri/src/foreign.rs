//! Subscription formats of other clients: Clash / Mihomo YAML (`proxies:`) and SIP008 JSON.
//!
//! Every entry is rewritten as the standard share link (or WireGuard file) for its protocol and
//! then goes through the same parser as a pasted link, so nothing here can switch off a check:
//! unverified TLS, unknown options and unsupported transports are refused exactly as they are
//! for links. Rules, groups, DNS and other provider settings in these files are ignored.

use std::collections::BTreeMap;

use base64::Engine;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde_json::{json, Map, Value};

use super::{fail, parse_link, push, wireguard, Parsed, MAX_PROFILES};

/// Characters left alone in link parts: unreserved ones (RFC 3986).
const PART: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');
/// Nesting deeper than any real proxy entry.
const MAX_DEPTH: usize = 16;

fn enc(value: &str) -> String {
    utf8_percent_encode(value, PART).to_string()
}

// ---------- Detection ----------

/// A Clash / Mihomo document: a top-level `proxies:` key.
pub(super) fn looks_like_clash(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim_end();
        line == "proxies:" || line.starts_with("proxies: ") || line.starts_with("proxies:\t")
    })
}

/// A SIP008 document: `{"version": 1, "servers": [...]}`.
pub(super) fn is_sip008(value: &Value) -> bool {
    value.get("servers").is_some_and(Value::is_array) && value.get("version").is_some_and(Value::is_u64)
        && value.get("outbounds").is_none()
}

// ---------- SIP008 ----------

pub(super) fn collect_sip008(value: &Value, out: &mut Parsed) {
    for (index, server) in value["servers"].as_array().into_iter().flatten().enumerate() {
        if out.profiles.len() >= MAX_PROFILES {
            out.skipped += 1;
            continue;
        }
        let what = format!("SIP008 server {}", index + 1);
        let text = |key: &str| server[key].as_str().unwrap_or_default().to_string();
        if server.get("plugin").and_then(Value::as_str).is_some_and(|p| !p.is_empty()) {
            fail(out, format!("{what}: Shadowsocks plugins are unsupported"));
            continue;
        }
        let Some(port) = server["server_port"].as_u64().and_then(|p| u16::try_from(p).ok()) else {
            fail(out, format!("{what}: missing port"));
            continue;
        };
        let userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!("{}:{}", text("method"), text("password")));
        let link = format!("ss://{userinfo}@{}:{port}#{}", host(&text("server")), enc(&text("remarks")));
        match parse_link(&link) {
            Ok(profile) => push(out, profile),
            Err(error) => fail(out, format!("{what}: {error}")),
        }
    }
}

// ---------- Clash / Mihomo ----------

pub(super) fn collect_clash(text: &str, out: &mut Parsed) {
    let proxies = match proxies(text) {
        Ok(list) => list,
        Err(error) => return fail(out, format!("Clash: {error}")),
    };
    for (index, proxy) in proxies.iter().enumerate() {
        if out.profiles.len() >= MAX_PROFILES {
            out.skipped += 1;
            continue;
        }
        let kind = proxy["type"].as_str().unwrap_or("?").to_ascii_lowercase();
        let what = format!("Clash proxy {} ({})", index + 1, kind.chars().take(16).collect::<String>());
        match clash_profile(proxy, &kind) {
            Ok(profile) => push(out, profile),
            Err(error) => fail(out, format!("{what}: {}", error.chars().take(100).collect::<String>())),
        }
    }
}

fn clash_profile(p: &Value, kind: &str) -> Result<super::Profile, String> {
    let s = |key: &str| scalar(&p[key]);
    let server = s("server");
    if server.is_empty() {
        return Err("missing server".into());
    }
    let port = p["port"].as_u64().or_else(|| s("port").parse().ok()).and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p != 0);
    if p.get("ports").is_some() && port.is_none() {
        return Err("port hopping is unsupported; use one port".into());
    }
    let port = port.ok_or("missing port")?;
    if p.get("dialer-proxy").is_some() || p.get("plugin").and_then(Value::as_str).is_some_and(|v| !v.is_empty()) {
        return Err("proxy chains and plugins are unsupported".into());
    }
    let name = enc(&s("name"));
    let tls = truthy(&p["tls"]);
    let insecure = truthy(&p["skip-cert-verify"]);
    let sni = first(&[s("sni"), s("servername"), s("peer")]);
    let alpn = list(&p["alpn"]).join(",");
    let fingerprint = s("client-fingerprint");
    let address = host(&server);
    let link = match kind {
        "vless" | "trojan" => {
            let secret = if kind == "vless" { s("uuid") } else { s("password") };
            let mut q = Query::default();
            transport(p, &mut q)?;
            let reality = &p["reality-opts"];
            if reality.is_object() {
                q.add("security", "reality");
                q.add("pbk", &scalar(&reality["public-key"]));
                q.add("sid", &scalar(&reality["short-id"]));
            } else if tls || kind == "trojan" {
                q.add("security", "tls");
            } else {
                q.add("security", "none");
            }
            q.add("sni", &sni);
            q.add("fp", &fingerprint);
            q.add("alpn", &alpn);
            q.add("flow", &s("flow"));
            if kind == "vless" { q.add("encryption", &first(&[s("encryption"), "none".into()])); }
            if insecure { q.add("allowInsecure", "1"); }
            format!("{kind}://{}@{address}:{port}?{}#{name}", enc(&secret), q.finish())
        }
        "vmess" => {
            let mut q = Query::default();
            transport(p, &mut q)?;
            let get = |key: &str| q.0.get(key).cloned().unwrap_or_default();
            let network = first(&[get("type"), "tcp".into()]);
            let path = if network == "grpc" { get("serviceName") } else { get("path") };
            if insecure {
                return Err("this Xray core requires a trusted certificate; skip-cert-verify is unsupported".into());
            }
            let body = json!({
                "v": "2", "ps": s("name"), "add": server, "port": port, "id": s("uuid"),
                "aid": p["alterId"].as_u64().unwrap_or(0), "scy": first(&[s("cipher"), "auto".into()]),
                "net": network, "type": get("headerType"), "host": get("host"), "path": path,
                "tls": if tls { "tls" } else { "" }, "sni": sni, "alpn": alpn, "fp": fingerprint,
            });
            format!("vmess://{}", base64::engine::general_purpose::STANDARD.encode(body.to_string()))
        }
        "ss" => {
            if p.get("plugin-opts").is_some() {
                return Err("Shadowsocks plugins are unsupported".into());
            }
            let userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(format!("{}:{}", s("cipher"), s("password")));
            format!("ss://{userinfo}@{address}:{port}#{name}")
        }
        "hysteria2" | "hy2" => {
            let mut q = Query::default();
            q.add("sni", &sni);
            if insecure { q.add("insecure", "1"); }
            q.add("pinSHA256", &s("fingerprint"));
            let obfs = s("obfs");
            if !obfs.is_empty() {
                q.add("obfs", &obfs);
                q.add("obfs-password", &s("obfs-password"));
            }
            if !alpn.is_empty() { q.add("alpn", &alpn); }
            format!("hysteria2://{}@{address}:{port}?{}#{name}", enc(&s("password")), q.finish())
        }
        "tuic" => {
            let mut q = Query::default();
            q.add("sni", &sni);
            q.add("alpn", &alpn);
            q.add("congestion_control", &s("congestion-controller"));
            q.add("udp_relay_mode", &s("udp-relay-mode"));
            if insecure { q.add("insecure", "1"); }
            if s("uuid").is_empty() { return Err("TUIC v4 tokens are unsupported; use TUIC v5".into()); }
            format!("tuic://{}:{}@{address}:{port}?{}#{name}", enc(&s("uuid")), enc(&s("password")), q.finish())
        }
        "anytls" => {
            let mut q = Query::default();
            q.add("sni", &sni);
            q.add("alpn", &alpn);
            if insecure { q.add("insecure", "1"); }
            format!("anytls://{}@{address}:{port}?{}#{name}", enc(&s("password")), q.finish())
        }
        "socks5" | "http" => {
            let scheme = match (kind, tls) {
                ("http", false) => "http-proxy",
                ("http", true) => "https-proxy",
                (_, false) => "socks5",
                _ => return Err("SOCKS5 over TLS is unsupported".into()),
            };
            let (user, pass) = (s("username"), s("password"));
            let auth = if user.is_empty() { String::new() } else { format!("{}:{}@", enc(&user), enc(&pass)) };
            format!("{scheme}://{auth}{address}:{port}#{name}")
        }
        "ssh" => {
            if !s("private-key").is_empty() {
                return Err("SSH private keys from Clash files are unsupported; use sing-box JSON".into());
            }
            let keys = list(&p["host-key"]);
            let [host_key] = keys.as_slice() else { return Err("SSH needs exactly one pinned host-key".into()) };
            format!("ssh://{}:{}@{address}:{port}?host_key={}#{name}", enc(&s("username")), enc(&s("password")), enc(host_key))
        }
        "wireguard" => return wireguard_profile(p, &server, port),
        "ssr" | "snell" | "mieru" | "trusttunnel" | "masque" | "sudoku" | "direct" | "dns" => {
            return Err("this protocol is unsupported by the bundled cores".into());
        }
        _ => return Err("unsupported proxy type".into()),
    };
    parse_link(&link)
}

/// ws, grpc, xhttp and plain TCP (with optional HTTP header) options as share-link fields.
fn transport(p: &Value, q: &mut Query) -> Result<(), String> {
    let network = scalar(&p["network"]).to_ascii_lowercase();
    match network.as_str() {
        "" | "tcp" => q.add("type", "tcp"),
        "ws" => {
            q.add("type", "ws");
            let ws = &p["ws-opts"];
            let path = scalar(&ws["path"]);
            q.add("path", &path);
            q.add("host", &header_host(&ws["headers"]));
            if ws.get("max-early-data").is_some() || ws.get("v2ray-http-upgrade").is_some_and(truthy) {
                return Err("WebSocket early data and HTTPUpgrade options in Clash files are unsupported".into());
            }
        }
        "grpc" => {
            q.add("type", "grpc");
            q.add("serviceName", &scalar(&p["grpc-opts"]["grpc-service-name"]));
        }
        "xhttp" => {
            q.add("type", "xhttp");
            let x = &p["xhttp-opts"];
            q.add("path", &scalar(&x["path"]));
            q.add("host", &scalar(&x["host"]));
            q.add("mode", &scalar(&x["mode"]));
        }
        "http" => {
            q.add("type", "tcp");
            q.add("headerType", "http");
            let opts = &p["http-opts"];
            q.add("path", &list(&opts["path"]).join(","));
            q.add("host", &header_host(&opts["headers"]));
        }
        "h2" => return Err("HTTP/2 transport is no longer supported by Xray; use XHTTP".into()),
        _ => return Err("unsupported transport".into()),
    }
    Ok(())
}

fn header_host(headers: &Value) -> String {
    headers.as_object().and_then(|h| h.iter().find(|(k, _)| k.eq_ignore_ascii_case("host")))
        .map(|(_, v)| list(v).join(",")).unwrap_or_default()
}

/// A Clash WireGuard entry as the wg-quick file the WireGuard importer reads.
fn wireguard_profile(p: &Value, server: &str, port: u16) -> Result<super::Profile, String> {
    let s = |key: &str| scalar(&p[key]);
    if p.get("peers").is_some() || p.get("amnezia-wg-option").is_some() {
        return Err("only single-peer WireGuard without AmneziaWG options is supported".into());
    }
    let mut addresses = Vec::new();
    for (key, bits) in [("ip", 32), ("ipv6", 128)] {
        let ip = s(key);
        if !ip.is_empty() { addresses.push(if ip.contains('/') { ip } else { format!("{ip}/{bits}") }); }
    }
    let mut conf = format!("[Interface]\nPrivateKey = {}\nAddress = {}\n", s("private-key"), addresses.join(", "));
    let dns = list(&p["dns"]);
    if !dns.is_empty() { conf.push_str(&format!("DNS = {}\n", dns.join(", "))); }
    if let Some(mtu) = p["mtu"].as_u64() { conf.push_str(&format!("MTU = {mtu}\n")); }
    let allowed = list(&p["allowed-ips"]);
    conf.push_str(&format!(
        "\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\nEndpoint = {}:{port}\n",
        s("public-key"),
        if allowed.is_empty() { "0.0.0.0/0, ::/0".into() } else { allowed.join(", ") },
        host(server),
    ));
    let psk = first(&[s("pre-shared-key"), s("preshared-key")]);
    if !psk.is_empty() { conf.push_str(&format!("PresharedKey = {psk}\n")); }
    if let Some(keepalive) = p["persistent-keepalive"].as_u64() { conf.push_str(&format!("PersistentKeepalive = {keepalive}\n")); }
    if p.get("reserved").is_some() {
        return Err("WireGuard reserved bytes are unsupported".into());
    }
    let mut profile = wireguard::parse_config(&conf)?;
    let name = s("name");
    if !name.is_empty() { profile.name = name; }
    Ok(profile)
}

/// Query fields in a fixed order, skipping empty values.
#[derive(Default)]
struct Query(BTreeMap<String, String>);

impl Query {
    fn add(&mut self, key: &str, value: &str) {
        if !value.is_empty() { self.0.insert(key.into(), value.into()); }
    }
    fn finish(&self) -> String {
        self.0.iter().map(|(k, v)| format!("{k}={}", enc(v))).collect::<Vec<_>>().join("&")
    }
}

fn host(server: &str) -> String {
    if server.contains(':') && !server.starts_with('[') { format!("[{server}]") } else { server.to_string() }
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn truthy(value: &Value) -> bool {
    value.as_bool().unwrap_or_else(|| matches!(scalar(value).to_ascii_lowercase().as_str(), "true" | "1"))
}

fn list(value: &Value) -> Vec<String> {
    match value {
        Value::Array(items) => items.iter().map(scalar).filter(|s| !s.is_empty()).collect(),
        other => super::split_list(&scalar(other)),
    }
}

fn first(values: &[String]) -> String {
    values.iter().find(|v| !v.is_empty()).cloned().unwrap_or_default()
}

// ---------- A small YAML reader ----------
//
// Enough YAML for Clash proxy lists: block mappings and sequences, flow `{}` and `[]`, quoted
// and plain scalars, `|` and `>` blocks and comments. Anchors, aliases, merge keys, tags and
// multi-document files are refused rather than guessed at, so a file can't expand itself.

/// The items of the top-level `proxies:` list.
fn proxies(text: &str) -> Result<Vec<Value>, String> {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.iter().position(|l| l.trim_end() == "proxies:" || l.starts_with("proxies:"))
        .ok_or("no proxies list")?;
    let inline = lines[start]["proxies:".len()..].trim();
    if !inline.is_empty() && !inline.starts_with('#') {
        let value = flow(inline, 0)?;
        return value.as_array().cloned().ok_or_else(|| "proxies must be a list".into());
    }
    // The list ends at the next top-level key.
    let end = lines[start + 1..].iter().position(|l| {
        let t = l.trim_start();
        !t.is_empty() && !t.starts_with('#') && l.len() == t.len() && !t.starts_with('-')
    }).map_or(lines.len(), |n| start + 1 + n);
    let body: Vec<Line> = lines[start + 1..end].iter().filter_map(|l| Line::new(l)).collect::<Result<_, _>>()?;
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let mut at = 0;
    let value = block(&body, &mut at, body[0].indent, 0)?;
    value.as_array().cloned().ok_or_else(|| "proxies must be a list".into())
}

struct Line<'a> {
    indent: usize,
    text: &'a str,
}

impl<'a> Line<'a> {
    /// None for blank and comment lines.
    fn new(raw: &'a str) -> Option<Result<Self, String>> {
        let trimmed = raw.trim_end();
        let text = trimmed.trim_start_matches(' ');
        if text.is_empty() || text.starts_with('#') {
            return None;
        }
        if text.starts_with('\t') {
            return Some(Err("tabs can't indent YAML".into()));
        }
        if text == "---" || text == "..." {
            return Some(Err("multiple YAML documents are unsupported".into()));
        }
        Some(Ok(Line { indent: trimmed.len() - text.len(), text }))
    }
}

/// A block node starting at `lines[*at]`, whose lines are indented exactly `indent`.
fn block(lines: &[Line], at: &mut usize, indent: usize, depth: usize) -> Result<Value, String> {
    if depth > MAX_DEPTH {
        return Err("nested too deeply".into());
    }
    let is_item = |line: &Line| line.text == "-" || line.text.starts_with("- ");
    if is_item(&lines[*at]) {
        let mut items = Vec::new();
        while *at < lines.len() && lines[*at].indent == indent && is_item(&lines[*at]) {
            let rest = lines[*at].text[1..].trim_start();
            let column = indent + (lines[*at].text.len() - rest.len());
            if rest.is_empty() {
                *at += 1;
                items.push(nested(lines, at, indent, depth)?);
            } else if key_split(rest).is_some() && !rest.starts_with(['{', '[', '"', '\'']) {
                // "- key: value" starts a mapping whose keys line up with `key`.
                items.push(mapping(lines, at, column, Some(rest), depth + 1)?);
            } else {
                *at += 1;
                items.push(scalar_or_flow(rest, lines, at, indent, depth)?);
            }
        }
        return Ok(Value::Array(items));
    }
    mapping(lines, at, indent, None, depth + 1)
}

/// What follows a key or dash with nothing after it: a more indented block (or a list at the
/// same indent after a key), or null.
fn nested(lines: &[Line], at: &mut usize, indent: usize, depth: usize) -> Result<Value, String> {
    match lines.get(*at) {
        Some(next) if next.indent > indent => block(lines, at, next.indent, depth + 1),
        Some(next) if next.indent == indent && (next.text == "-" || next.text.starts_with("- ")) => {
            block(lines, at, indent, depth + 1)
        }
        _ => Ok(Value::Null),
    }
}

/// Keys at `indent`. `first` is the "key: value" text that came after a list dash.
fn mapping(lines: &[Line], at: &mut usize, indent: usize, first: Option<&str>, depth: usize) -> Result<Value, String> {
    if depth > MAX_DEPTH {
        return Err("nested too deeply".into());
    }
    let mut map = Map::new();
    let mut pending = first;
    loop {
        let text = match pending.take() {
            Some(text) => text,
            None => match lines.get(*at) {
                Some(line) if line.indent == indent && !line.text.starts_with("- ") && line.text != "-" => line.text,
                _ => break,
            },
        };
        *at += 1;
        let (key, rest) = key_split(text).ok_or("expected key: value")?;
        let key = unquote(key)?;
        if key == "<<" || key.starts_with(['&', '*', '!']) {
            return Err("YAML anchors, aliases and tags are unsupported".into());
        }
        let value = if rest.is_empty() {
            nested(lines, at, indent, depth)?
        } else {
            scalar_or_flow(rest, lines, at, indent, depth)?
        };
        if map.insert(key, value).is_some() {
            return Err("a key appears twice".into());
        }
        if map.len() > 256 {
            return Err("too many keys".into());
        }
    }
    Ok(Value::Object(map))
}

/// Splits "key: value" at the first ": " (or a trailing ':') outside quotes.
fn key_split(text: &str) -> Option<(&str, &str)> {
    let mut quote = None;
    for (i, c) in text.char_indices() {
        match (quote, c) {
            (None, '"' | '\'') if i == 0 => quote = Some(c),
            (Some(q), c) if c == q => quote = None,
            (None, '#') if i > 0 && text[..i].ends_with(' ') => return None,
            (None, ':') => {
                let after = &text[i + 1..];
                if after.is_empty() || after.starts_with([' ', '\t']) {
                    return Some((text[..i].trim(), strip_comment(after.trim())));
                }
            }
            _ => {}
        }
    }
    None
}

fn strip_comment(text: &str) -> &str {
    if let Some(quote) = text.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        // Up to the closing quote; a comment may follow it.
        let mut chars = text.char_indices().skip(1).peekable();
        while let Some((i, c)) = chars.next() {
            if c == '\\' && quote == '"' {
                chars.next();
            } else if c == quote {
                if quote == '\'' && chars.peek().is_some_and(|&(_, n)| n == '\'') {
                    chars.next();
                    continue;
                }
                let rest = text[i + 1..].trim_start();
                return if rest.is_empty() || rest.starts_with('#') { &text[..=i] } else { text };
            }
        }
        return text;
    }
    if text.starts_with(['{', '[']) {
        return text;
    }
    match text.find(" #") {
        Some(i) => text[..i].trim_end(),
        None if text.starts_with('#') => "",
        None => text,
    }
}

fn scalar_or_flow(text: &str, lines: &[Line], at: &mut usize, indent: usize, depth: usize) -> Result<Value, String> {
    let text = strip_comment(text);
    if text.starts_with(['&', '*', '!']) {
        return Err("YAML anchors, aliases and tags are unsupported".into());
    }
    if text.starts_with(['|', '>']) {
        return block_scalar(text, lines, at, indent);
    }
    if text.starts_with(['{', '[']) {
        // A flow collection may continue on more indented lines.
        let mut joined = text.to_string();
        while flow(&joined, depth).is_err() && lines.get(*at).is_some_and(|l| l.indent > indent) {
            joined.push(' ');
            joined.push_str(lines[*at].text);
            *at += 1;
        }
        return flow(&joined, depth);
    }
    plain(text)
}

/// `|` keeps line breaks, `>` folds them into spaces; `-` drops the final break.
fn block_scalar(header: &str, lines: &[Line], at: &mut usize, indent: usize) -> Result<Value, String> {
    let mut parts = Vec::new();
    while let Some(line) = lines.get(*at).filter(|l| l.indent > indent) {
        parts.push(line.text);
        *at += 1;
    }
    let mut text = if header.starts_with('|') { parts.join("\n") } else { parts.join(" ") };
    if !header.contains('-') {
        text.push('\n');
    }
    Ok(Value::String(text))
}

fn plain(text: &str) -> Result<Value, String> {
    if text.starts_with(['"', '\'']) {
        return unquote(text).map(Value::String);
    }
    Ok(match text {
        "" | "~" | "null" | "Null" | "NULL" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        _ => match text.parse::<i64>() {
            Ok(n) if !text.starts_with('0') || text == "0" => json!(n),
            _ => Value::String(text.to_string()),
        },
    })
}

fn unquote(text: &str) -> Result<String, String> {
    let text = text.trim();
    if let Some(inner) = text.strip_prefix('\'').and_then(|t| t.strip_suffix('\'')) {
        return Ok(inner.replace("''", "'"));
    }
    if text.starts_with('"') {
        return serde_json::from_str::<String>(text).map_err(|_| "unsupported escape in a quoted string".into());
    }
    Ok(text.to_string())
}

/// A flow collection or scalar: `{a: 1, b: [x, y]}`.
fn flow(text: &str, depth: usize) -> Result<Value, String> {
    let mut reader = Flow { chars: text.trim().chars().collect(), at: 0 };
    let value = reader.value(depth)?;
    reader.space();
    if reader.at != reader.chars.len() {
        return Err("unexpected text after a flow collection".into());
    }
    Ok(value)
}

struct Flow {
    chars: Vec<char>,
    at: usize,
}

impl Flow {
    fn space(&mut self) {
        while self.chars.get(self.at).is_some_and(|c| c.is_whitespace()) { self.at += 1; }
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("nested too deeply".into());
        }
        self.space();
        match self.chars.get(self.at) {
            Some('{') => {
                self.at += 1;
                let mut map = Map::new();
                loop {
                    self.space();
                    if self.chars.get(self.at) == Some(&'}') { self.at += 1; break; }
                    let key = match self.value(depth + 1)? {
                        Value::String(s) => s,
                        Value::Null => return Err("empty key".into()),
                        other => other.to_string(),
                    };
                    if key == "<<" { return Err("YAML merge keys are unsupported".into()); }
                    self.space();
                    let value = if self.chars.get(self.at) == Some(&':') {
                        self.at += 1;
                        self.value(depth + 1)?
                    } else {
                        Value::Null
                    };
                    if map.insert(key, value).is_some() { return Err("a key appears twice".into()); }
                    self.space();
                    match self.chars.get(self.at) {
                        Some(',') => self.at += 1,
                        Some('}') => { self.at += 1; break; }
                        _ => return Err("expected , or }".into()),
                    }
                }
                Ok(Value::Object(map))
            }
            Some('[') => {
                self.at += 1;
                let mut items = Vec::new();
                loop {
                    self.space();
                    if self.chars.get(self.at) == Some(&']') { self.at += 1; break; }
                    items.push(self.value(depth + 1)?);
                    self.space();
                    match self.chars.get(self.at) {
                        Some(',') => self.at += 1,
                        Some(']') => { self.at += 1; break; }
                        _ => return Err("expected , or ]".into()),
                    }
                }
                Ok(Value::Array(items))
            }
            Some(&q) if q == '"' || q == '\'' => {
                let start = self.at;
                self.at += 1;
                while let Some(&c) = self.chars.get(self.at) {
                    self.at += 1;
                    if c == '\\' && q == '"' { self.at += 1; continue; }
                    if c == q {
                        if q == '\'' && self.chars.get(self.at) == Some(&'\'') { self.at += 1; continue; }
                        let text: String = self.chars[start..self.at].iter().collect();
                        return unquote(&text).map(Value::String);
                    }
                }
                Err("unterminated string".into())
            }
            Some('&' | '*' | '!') => Err("YAML anchors, aliases and tags are unsupported".into()),
            _ => {
                let start = self.at;
                while let Some(&c) = self.chars.get(self.at) {
                    let ends_key = c == ':' && self.chars.get(self.at + 1).is_none_or(|n| n.is_whitespace() || matches!(n, ',' | '}'));
                    if matches!(c, ',' | '}' | ']') || ends_key { break; }
                    self.at += 1;
                }
                let text: String = self.chars[start..self.at].iter().collect();
                plain(text.trim())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::{parse_many, Protocol};

    const CLASH: &str = r#"
port: 7890
mode: rule
proxies:
  - name: "Germany VLESS"
    type: vless
    server: de.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: ws
    tls: true
    servername: cdn.example.com
    client-fingerprint: chrome
    ws-opts:
      path: /ws?ed=2048
      headers:
        Host: cdn.example.com
  - {name: Reality, type: vless, server: 203.0.113.9, port: 443, uuid: 11111111-2222-3333-4444-555555555555, flow: xtls-rprx-vision, tls: true, servername: www.example.com, reality-opts: {public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, short-id: 0123}, client-fingerprint: chrome}
  - name: 'SS #1'   # comment
    type: ss
    server: ss.example.com
    port: 8388
    cipher: chacha20-ietf-poly1305
    password: "p@ss: word"
  - name: Trojan gRPC
    type: trojan
    server: tr.example.com
    port: 443
    password: secret
    network: grpc
    sni: tr.example.com
    grpc-opts:
      grpc-service-name: tunnel
  - name: VMess
    type: vmess
    server: vm.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    alterId: 0
    cipher: auto
    tls: true
    network: ws
    ws-opts: {path: /v, headers: {Host: vm.example.com}}
  - name: Hy2
    type: hysteria2
    server: hy.example.com
    port: 8443
    password: hy-pass
    sni: hy.example.com
  - name: TUIC
    type: tuic
    server: tu.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    password: tu-pass
    alpn: [h3]
    congestion-controller: bbr
  - name: Socks
    type: socks5
    server: 198.51.100.4
    port: 1080
    username: u
    password: p
  - name: WG
    type: wireguard
    server: wg.example.com
    port: 51820
    ip: 10.0.0.2
    private-key: 4F5nSSp2Ql7C1ii0lF5iGzLF1l2gvKLuJ2Qj2nJvO2M=
    public-key: 4F5nSSp2Ql7C1ii0lF5iGzLF1l2gvKLuJ2Qj2nJvO2M=
    mtu: 1280
  - name: Old SSR
    type: ssr
    server: x.example.com
    port: 1
  - name: Unverified
    type: trojan
    server: bad.example.com
    port: 443
    password: x
    skip-cert-verify: true
proxy-groups:
  - name: Auto
    type: url-test
    proxies: [Germany VLESS]
rules:
  - MATCH,Auto
"#;

    #[test]
    fn imports_a_clash_subscription() {
        let parsed = parse_many(CLASH);
        let names: Vec<_> = parsed.profiles.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["Germany VLESS", "Reality", "SS #1", "Trojan gRPC", "VMess", "Hy2", "TUIC", "Socks", "WG"], "{:?}", parsed.errors);
        let p = &parsed.profiles;
        assert_eq!((p[0].protocol.clone(), p[0].stream.network.as_str(), p[0].stream.host.as_str()), (Protocol::Vless, "ws", "cdn.example.com"));
        assert_eq!((p[0].stream.path.as_str(), p[0].stream.sni.as_str(), p[0].stream.security.as_str()), ("/ws?ed=2048", "cdn.example.com", "tls"));
        assert_eq!((p[1].stream.security.as_str(), p[1].flow.as_str(), p[1].stream.short_id.as_str()), ("reality", "xtls-rprx-vision", "0123"));
        assert_eq!((p[2].secret.as_str(), p[2].method.as_str()), ("p@ss: word", "chacha20-ietf-poly1305"));
        assert_eq!(p[3].stream.service_name, "tunnel");
        assert_eq!((p[4].protocol.clone(), p[4].stream.path.as_str()), (Protocol::Vmess, "/v"));
        assert_eq!(p[8].protocol, Protocol::Wireguard);
        // Unsupported or unsafe entries are explained, numbered, without their names.
        assert_eq!(parsed.errors.len(), 2, "{:?}", parsed.errors);
        assert!(parsed.errors[0].starts_with("Clash proxy 10 (ssr)"));
        assert!(parsed.errors[1].contains("allowInsecure") && !parsed.errors[1].contains("Unverified"));
    }

    #[test]
    fn refuses_yaml_that_could_expand_or_be_misread() {
        for text in [
            "proxies:\n  - &a {name: x, type: ss}\n  - *a\n",
            "proxies:\n  - name: x\n    <<: *base\n",
            "proxies:\n\t- name: x\n",
            "proxies:\n  - name: x\n    name: y\n",
        ] {
            let parsed = parse_many(text);
            assert!(parsed.profiles.is_empty() && !parsed.errors.is_empty(), "{text}");
        }
        let deep = format!("proxies: {}{}", "[".repeat(40), "]".repeat(40));
        assert!(parse_many(&deep).profiles.is_empty());
    }

    #[test]
    fn a_wrapped_clash_file_shares_a_batch_with_links() {
        let batch = format!(
            "{}\ntrojan://pw@a.example.com:443?security=tls#Link",
            json!({ "format": "clash", "config": CLASH })
        );
        let parsed = parse_many(&batch);
        assert_eq!(parsed.profiles.len(), 10, "{:?}", parsed.errors);
        assert_eq!(parsed.profiles.last().unwrap().name, "Link");
    }

    #[test]
    fn imports_sip008() {
        let text = r#"{"version":1,"servers":[
            {"id":"1","remarks":"Tokyo","server":"jp.example.com","server_port":8388,"password":"pw","method":"aes-256-gcm"},
            {"remarks":"Plugin","server":"x.example.com","server_port":1,"password":"p","method":"aes-256-gcm","plugin":"obfs-local"}]}"#;
        let parsed = parse_many(text);
        assert_eq!(parsed.profiles.len(), 1);
        assert_eq!((parsed.profiles[0].name.as_str(), parsed.profiles[0].protocol.clone()), ("Tokyo", Protocol::Shadowsocks));
        assert!(parsed.errors[0].contains("plugins"));
    }

    #[test]
    fn reads_yaml_scalars_and_blocks() {
        let text = "proxies:\n- name: a\n  key: |\n    line one\n    line two\n  n: 0123\n  t: True\n  q: 'it''s'\n";
        let list = proxies(text).unwrap();
        assert_eq!(list[0]["key"], "line one\nline two\n");
        assert_eq!(list[0]["n"], "0123");
        assert_eq!(list[0]["t"], true);
        assert_eq!(list[0]["q"], "it's");
    }
}
