use super::{custom, strip_brackets, Profile};
use percent_encoding::percent_decode_str;
use serde_json::{json, Value};
use url::Url;

pub(super) fn parse_link(link: &str) -> Result<Profile, String> {
    let url = Url::parse(link).map_err(|_| "Invalid Hysteria 2 link; use one UDP port.")?;
    if !matches!(url.path(), "" | "/") {
        return Err("Hysteria 2 link must use a single server, with no path.".into());
    }
    let decode = |value: &str| percent_decode_str(value).decode_utf8().map(|s| s.into_owned())
        .map_err(|_| "Invalid Hysteria 2 link encoding.");
    let host = url.host_str().ok_or("Missing Hysteria 2 host.")?;
    let address = url::Host::parse(host).map_err(|_| "Invalid Hysteria 2 host.")?.to_string();
    let mut auth = decode(url.username())?;
    if let Some(password) = url.password() {
        auth.push(':');
        auth.push_str(&decode(password)?);
    }
    let mut tls = json!({});
    let mut seen = std::collections::HashSet::new();
    for entry in url.query().unwrap_or_default().split('&').filter(|s| !s.is_empty()) {
        let (key, value) = entry.split_once('=').ok_or("Invalid Hysteria 2 option.")?;
        let (key, value) = (decode(key)?, decode(value)?);
        if !seen.insert(key.clone()) { return Err("Duplicate Hysteria 2 option.".into()); }
        match key.as_str() {
            "sni" => tls["serverName"] = json!(value),
            "pinSHA256" => tls["pinnedPeerCertSha256"] = json!(value),
            "insecure" if matches!(value.as_str(), "0" | "1") => tls["allowInsecure"] = json!(value == "1"),
            "alpn" if value == "h3" => tls["alpn"] = json!(["h3"]),
            "obfs" if matches!(value.as_str(), "" | "none") => {}
            _ => return Err("Unsupported Hysteria 2 link option. Use direct QUIC with verified TLS.".into()),
        }
    }
    custom::profile(&json!({
        "remarks": url.fragment().map(decode).transpose()?,
        "protocol": "hysteria",
        "settings": { "version": 2, "address": strip_brackets(&address), "port": url.port().unwrap_or(443) },
        "streamSettings": {
            "network": "hysteria",
            "security": "tls",
            "hysteriaSettings": { "version": 2, "auth": auth },
            "tlsSettings": tls
        }
    }))
}

/// Only the client-side QUIC and verified TLS subset is safe to pass to the bundled core.
pub(super) fn validate(settings: &Value, stream: &Value) -> Result<String, String> {
    let only = |value: &Value, keys: &[&str]| {
        value.as_object().is_some_and(|m| m.keys().all(|key| keys.contains(&key.as_str())))
    };
    if !only(settings, &["version", "address", "port"]) || settings["version"] != 2 {
        return Err("Hysteria 2 requires one version-2 outbound endpoint.".into());
    }
    if settings["address"].as_str().is_none_or(|host| {
        url::Host::parse(host).is_err() && host.parse::<std::net::IpAddr>().is_err()
    }) {
        return Err("Invalid Hysteria 2 host.".into());
    }
    if stream["network"] != "hysteria" || stream["security"] != "tls"
        || !only(stream, &["network", "security", "hysteriaSettings", "tlsSettings"])
    {
        return Err("Hysteria 2 requires its QUIC transport and verified TLS.".into());
    }
    let hy = &stream["hysteriaSettings"];
    if !only(hy, &["version", "auth", "udpIdleTimeout"]) || hy["version"] != 2 {
        return Err("Unsupported Hysteria 2 transport options.".into());
    }
    if hy.get("udpIdleTimeout").is_some_and(|v| v.as_u64().is_none_or(|n| n != 0 && !(2..=600).contains(&n))) {
        return Err("Invalid Hysteria 2 UDP timeout.".into());
    }
    let auth = hy.get("auth").map(|v| v.as_str().ok_or("Invalid Hysteria 2 credentials."))
        .transpose()?.unwrap_or_default();
    if auth.chars().any(char::is_control) {
        return Err("Invalid Hysteria 2 credentials.".into());
    }
    if let Some(tls) = stream.get("tlsSettings") {
        if !only(tls, &["serverName", "alpn", "pinnedPeerCertSha256", "allowInsecure"])
            || tls.get("allowInsecure").is_some_and(|v| v != false)
            || tls.get("alpn").is_some_and(|v| v != &json!(["h3"]))
            || tls.get("serverName").is_some_and(|v| v.as_str().is_none_or(|s| {
                !s.is_empty() && (s.chars().any(char::is_whitespace) || url::Host::parse(s).is_err())
            }))
        {
            return Err("Unsupported Hysteria 2 TLS options.".into());
        }
        if let Some(pin) = tls.get("pinnedPeerCertSha256") {
            let valid = pin.as_str().is_some_and(|pins| {
                pins.split(',').all(|pin| hex::decode(pin.trim().replace(':', "")).is_ok_and(|bytes| bytes.len() == 32))
            });
            if !valid { return Err("Invalid Hysteria 2 SHA-256 certificate pin.".into()); }
        }
    }
    Ok(auth.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_and_exports_a_single_udp_endpoint() {
        let p = parse_link(&format!("hy2://user:p%2Bq@test.invalid?sni=cert.invalid&insecure=1&pinSHA256={}#Example", "ab".repeat(32))).unwrap();
        assert_eq!((p.port, p.name.as_str()), (443, "Example"));
        assert_eq!(p.secret, "user:p+q");
        assert_eq!(p.insecure(), None);
        let export = crate::config::for_export(&p);
        let stream = &export["outbounds"][0]["streamSettings"];
        assert_eq!(stream["hysteriaSettings"]["auth"], "user:p+q");
        assert_eq!(stream["tlsSettings"]["serverName"], "cert.invalid");
        assert!(stream["tlsSettings"].get("allowInsecure").is_none());
        assert!(p.validated().is_ok());
    }

    #[test]
    fn rejects_unverified_tls_and_unhandled_transport_options() {
        for tail in ["?insecure=1", "?insecure=1&pinSHA256=bad", "?obfs=salamander", "?ech=opaque"] {
            assert!(parse_link(&format!("hysteria2://demo@test.invalid{tail}")).is_err());
        }
        assert!(parse_link("hy2://demo@test.invalid:443,444").is_err());
        let p = parse_link("hy2://demo@test.invalid").unwrap();
        let mut export = crate::config::for_export(&p);
        export["outbounds"][0]["streamSettings"]["hysteriaSettings"]["masquerade"] = json!({});
        assert!(custom::profile(&export).is_err());
    }
}
