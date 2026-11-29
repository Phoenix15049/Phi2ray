//! NPVO1 open exports. Encrypted NPVS files are handled separately.
use super::{
    custom, fail, push, LibraryPreferences, Parsed, Profile, Protocol, Stream, MAX_PROFILES,
};
use serde_json::Value;
use std::collections::HashMap;

pub(crate) fn payload(text: &str) -> Option<&str> {
    text.strip_prefix("NPVO1\n")
        .or_else(|| text.strip_prefix("NPVO1\r\n"))
}

pub(super) fn collect(root: Value, out: &mut Parsed) {
    let Some(configs) = root["configs"]
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= MAX_PROFILES)
    else {
        fail(out, "NPVO1: expected a list of 1 to 2000 configs.".into());
        return;
    };
    if unexpected(&root, &["configs", "version"]) {
        fail(out, "NPVO1: unsupported export metadata.".into());
        return;
    }
    for (index, config) in configs.iter().enumerate() {
        if out.profiles.len() >= MAX_PROFILES {
            out.skipped += configs.len() - index;
            break;
        }
        match profile(config.clone()) {
            Ok(profile) => push(out, profile),
            Err(error) => fail(out, format!("NPVO1 profile {}: {error}", index + 1)),
        }
    }
}

fn empty(value: &Value) -> bool {
    value.is_null() || value == "" || value == false
}

fn unexpected(value: &Value, allowed: &[&str]) -> bool {
    value.as_object().is_none_or(|m| {
        m.iter()
            .any(|(key, value)| !allowed.contains(&key.as_str()) && !empty(value))
    })
}

fn decode_fields(value: &mut Value, depth: u8) -> Result<(), &'static str> {
    if depth > 16 {
        return Err("configuration nesting limit exceeded.");
    }
    match value {
        Value::String(s) => {
            if let Some(token) = s.strip_prefix("npvs1:") {
                let unpadded = token.trim_end_matches('=');
                let pad = token.len() - unpadded.len();
                if unpadded.is_empty()
                    || token.len() > 131_072
                    || pad > 2
                    || (pad > 0 && token.len() % 4 != 0)
                    || !unpadded.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')
                    })
                {
                    return Err("invalid encoded field.");
                }
                let bytes = super::b64_decode(token).map_err(|_| "invalid encoded field.")?;
                *s = String::from_utf8(bytes).map_err(|_| "invalid encoded UTF-8 field.")?;
            }
        }
        Value::Array(list) => {
            for item in list {
                decode_fields(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                decode_fields(item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(""),
        Some(Value::String(s)) => Ok(s),
        _ => Err("expected a text field."),
    }
}

fn number(value: &Value) -> Option<u16> {
    value
        .as_u64()
        .and_then(|n| n.try_into().ok())
        .or_else(|| value.as_str()?.parse().ok())
}

fn profile(mut config: Value) -> Result<Profile, String> {
    decode_fields(&mut config, 0)?;
    if unexpected(
        &config,
        &["type", "name", "address", "v2rayProfile", "lockConfig"],
    ) || config.get("type").is_some_and(|v| v != "V2RAY")
    {
        return Err("unsupported NPV profile wrapper.".into());
    }
    if let Some(lock) = config.get("lockConfig").filter(|v| !v.is_null()) {
        if unexpected(lock, &["version", "message", "customServerMessage"]) {
            return Err("this NPV profile has creator restrictions.".into());
        }
    }
    let vp = &config["v2rayProfile"];
    let name = super::or(text(vp, "remarks")?, text(&config, "name")?);
    if unexpected(
        vp,
        &[
            "configType",
            "configVersion",
            "subscriptionId",
            "addedTime",
            "remarks",
            "server",
            "serverPort",
            "password",
            "method",
            "alterId",
            "aid",
            "network",
            "headerType",
            "host",
            "path",
            "security",
            "sni",
            "alpn",
            "fingerPrint",
            "fingerprint",
            "insecure",
            "tlsAllowInsecure",
            "allowInsecure",
            "flow",
            "publicKey",
            "shortId",
            "spiderX",
            "mode",
            "serviceName",
            "authority",
            "xhttpMode",
            "xhttpExtra",
            "pinnedPeerCertSha256",
            "verifyPeerCertByName",
            "persistJson",
            "v2rayJson",
        ],
    ) {
        return Err("unsupported NPV profile options.".into());
    }
    let embedded = text(vp, "v2rayJson")?;
    if !embedded.trim().is_empty() {
        let json: Value =
            serde_json::from_str(embedded).map_err(|_| "invalid embedded Xray JSON.")?;
        let mut profile = custom::profile(&json)?;
        if !name.is_empty() {
            profile.name = name;
        }
        return Ok(profile);
    }
    let protocol = match number(&vp["configType"]) {
        Some(1) => Protocol::Vmess,
        Some(3) => Protocol::Shadowsocks,
        Some(5) => Protocol::Vless,
        Some(6) => Protocol::Trojan,
        _ => return Err("unsupported NPV protocol.".into()),
    };
    let address = super::strip_brackets(text(vp, "server")?);
    if !crate::helper_protocol::singbox_options::host(&address) {
        return Err("invalid server address.".into());
    }
    let port = number(&vp["serverPort"])
        .filter(|p| *p > 0)
        .ok_or("invalid server port.")?;
    let secret = text(vp, "password")?.to_owned();
    if secret.is_empty() || secret.chars().any(char::is_control) {
        return Err("missing or invalid protocol credentials.".into());
    }
    let get = |key| text(vp, key);
    let network = super::normalize_network(get("network")?);
    if !matches!(
        network.as_str(),
        "tcp" | "ws" | "httpupgrade" | "grpc" | "xhttp"
    ) {
        return Err("unsupported NPV transport.".into());
    }
    let mode = get("mode")?;
    let xhttp = get("xhttpMode")?;
    if !mode.is_empty() && !xhttp.is_empty() && mode != xhttp {
        return Err("conflicting NPV transport modes.".into());
    }
    let mode = super::or(mode, xhttp);
    if !match network.as_str() {
        "xhttp" => matches!(
            mode.as_str(),
            "" | "auto" | "packet-up" | "stream-up" | "stream-one"
        ),
        "grpc" => matches!(mode.as_str(), "" | "gun" | "multi"),
        _ => mode.is_empty(),
    } {
        return Err("unsupported NPV transport mode.".into());
    }
    let security = super::or(get("security")?, "none");
    let header_type = get("headerType")?;
    if !matches!(header_type, "" | "none") && (network != "tcp" || header_type != "http") {
        return Err("unsupported NPV transport header.".into());
    }
    let allow_insecure = ["insecure", "tlsAllowInsecure", "allowInsecure"]
        .into_iter()
        .try_fold(None, |previous, key| -> Result<Option<bool>, String> {
            let value = match vp.get(key) {
                None | Some(Value::Null) => return Ok(previous),
                Some(Value::Bool(b)) => *b,
                Some(Value::String(s)) if matches!(s.as_str(), "" | "0" | "false") => false,
                Some(Value::String(s)) if matches!(s.as_str(), "1" | "true") => true,
                _ => return Err("invalid NPV TLS verification flag.".into()),
            };
            if previous.is_some_and(|p| p != value) {
                return Err("conflicting NPV TLS verification flags.".into());
            }
            Ok(Some(value))
        })?
        .unwrap_or(false);
    let (host, path, service_name) = if network == "grpc" {
        (
            super::or(get("authority")?, get("host")?),
            String::new(),
            super::or(get("serviceName")?, get("path")?),
        )
    } else {
        if !get("authority")?.is_empty() || !get("serviceName")?.is_empty() {
            return Err("gRPC options on a non-gRPC NPV profile.".into());
        }
        (
            get("host")?.to_owned(),
            get("path")?.to_owned(),
            String::new(),
        )
    };
    let mut options = HashMap::new();
    for key in ["pinnedPeerCertSha256", "verifyPeerCertByName"] {
        let value = get(key)?;
        if !value.is_empty() {
            options.insert(key.to_owned(), value.to_owned());
        }
    }
    if let Some(extra) = vp.get("xhttpExtra").filter(|v| !empty(v)) {
        options.insert(
            "extra".into(),
            extra
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| extra.to_string()),
        );
    }
    let mut stream = Stream {
        network,
        security,
        sni: get("sni")?.to_owned(),
        fingerprint: super::or(get("fingerPrint")?, get("fingerprint")?),
        alpn: super::split_list(get("alpn")?),
        allow_insecure,
        public_key: get("publicKey")?.to_owned(),
        short_id: get("shortId")?.to_owned(),
        spider_x: get("spiderX")?.to_owned(),
        host,
        path,
        service_name,
        mode,
        header_type: header_type.to_owned(),
        ..Stream::default()
    };
    if stream.security != "tls"
        && (stream.allow_insecure
            || options.contains_key("pinnedPeerCertSha256")
            || options.contains_key("verifyPeerCertByName"))
    {
        return Err("TLS verification options without TLS security.".into());
    }
    if stream.security != "reality"
        && [&stream.public_key, &stream.short_id, &stream.spider_x]
            .into_iter()
            .any(|s| !s.is_empty())
    {
        return Err("REALITY options without REALITY security.".into());
    }
    custom::link_options(&mut stream, &options)?;
    Profile {
        id: super::new_id(),
        name: super::or(&name, &format!("{address}:{port}")),
        protocol,
        address,
        port,
        secret,
        method: get("method")?.to_owned(),
        flow: get("flow")?.to_owned(),
        alter_id: number(&vp["alterId"])
            .or_else(|| number(&vp["aid"]))
            .unwrap_or(0),
        group_id: String::new(),
        stream,
        outbound_settings: None,
        mux: None,
        library: LibraryPreferences::default(),
    }
    .validated()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use serde_json::json;

    pub(crate) fn open_example() -> String {
        let encode = |s: &str| format!("npvs1:{}", URL_SAFE_NO_PAD.encode(s));
        format!(
            "NPVO1\r\n{}",
            json!({ "configs": [{
                "type": "V2RAY",
                "lockConfig": {"version": 1, "isLocked": false, "onlyMobileNetwork": false, "expiryDate": ""},
                "v2rayProfile": {
                    "configType": 5, "remarks": encode("NPV example"), "server": encode("node.example"),
                    "serverPort": "443", "password": encode("123e4567-e89b-42d3-a456-426614174000"),
                    "security": "tls", "network": "xhttp", "sni": "tls.example", "host": "cdn.example",
                    "path": encode("/hello+world"), "xhttpMode": "stream-up",
                    "xhttpExtra": encode(r#"{"xPaddingBytes":"100-200"}"#)
                }
            }]})
        )
    }

    #[test]
    fn mixed_open_exports_reuse_the_validated_profile_path() {
        let result = super::super::parse_many(&format!(
            "\u{feff}{}\ntrojan://pass@other.example:443",
            open_example()
        ));
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(result.profiles.len(), 2);
        let profile = &result.profiles[0];
        assert_eq!(
            (&*profile.name, &*profile.address, profile.port),
            ("NPV example", "node.example", 443)
        );
        assert_eq!(
            (
                &*profile.stream.host,
                &*profile.stream.path,
                &*profile.stream.mode
            ),
            ("cdn.example", "/hello+world", "stream-up")
        );
        assert_eq!(
            profile.stream.options.as_ref().unwrap()["xhttpSettings"]["extra"]["xPaddingBytes"],
            "100-200"
        );
        assert!(profile.validated().is_ok());
        let encoded = URL_SAFE_NO_PAD.encode(open_example());
        assert_eq!(super::super::parse_many(&encoded).profiles.len(), 1);
    }

    #[test]
    fn open_envelopes_do_not_discard_creator_restrictions_or_bad_fields() {
        let file = open_example();
        let raw = payload(&file).unwrap();
        let mut document: Value = serde_json::from_str(raw).unwrap();
        document["configs"][0]["lockConfig"]["isLocked"] = json!(true);
        let locked = super::super::parse_many(&format!("NPVO1\n{document}"));
        assert!(locked.profiles.is_empty());
        assert!(locked.errors[0].contains("creator restrictions"));
        document["configs"][0]["lockConfig"]["isLocked"] = json!(false);
        document["configs"][0]["v2rayProfile"]["server"] = json!("npvs1:YW=Jj");
        let malformed = super::super::parse_many(&format!("NPVO1\n{document}"));
        assert!(malformed.profiles.is_empty());
        assert!(malformed.errors[0].contains("invalid encoded field"));
    }

    #[test]
    fn embedded_json_uses_existing_xray_validation() {
        let mut cfg = json!({"protocol": "trojan", "settings": {"address": "example.test", "port":443, "password":"sample"}});
        let file = |x: &Value| {
            format!(
                "NPVO1\n{}",
                json!({"configs": [{
                    "name":"custom export", "v2rayProfile":{"v2rayJson":x.to_string()}
                }]})
            )
        };
        let result = super::super::parse_many(&file(&cfg));
        assert_eq!(result.profiles[0].name, "custom export");
        cfg["streamSettings"] =
            json!({"security":"tls","tlsSettings":{"certificateFile":"external.pem"}});
        assert!(super::super::parse_many(&file(&cfg)).profiles.is_empty());
    }
}
