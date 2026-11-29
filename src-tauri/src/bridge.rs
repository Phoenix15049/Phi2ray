//! A userspace sing-box proxy joined to the Xray data path by a private SOCKS listener.
use std::net::IpAddr;

use serde_json::{json, Value};

use crate::parser::{self, Profile, Protocol};
use crate::probe::LocalProxy;

pub fn config(
    profile: &Profile,
    server: IpAddr,
    proxy: &LocalProxy,
    ipv4_only: bool,
) -> Result<Value, String> {
    if profile.protocol == Protocol::Singbox {
        return parser::singbox::bridge(profile, server, proxy, ipv4_only);
    }
    let text = profile
        .outbound_settings
        .as_ref()
        .and_then(|value| value["config"].as_str())
        .ok_or("Missing OpenVPN profile text.")?;
    let mut endpoint = parser::openvpn::endpoint(text, Some(server))?;
    if ipv4_only {
        endpoint["block_ipv6"] = json!(true);
    }
    let config = crate::helper_protocol::endpoint_bridge_config(
        endpoint,
        proxy.port,
        &proxy.user,
        &proxy.pass,
    );
    crate::helper_protocol::check_bridge(&config, proxy.port)?;
    Ok(config)
}

pub fn xray_outbound(proxy: &LocalProxy) -> Value {
    json!({ "tag": "proxy", "protocol": "socks", "settings": {
        "address": "127.0.0.1", "port": proxy.port, "user": proxy.user, "pass": proxy.pass
    }})
}
