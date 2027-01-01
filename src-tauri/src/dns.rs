//! Tests DNS-over-HTTPS servers with a real lookup, so the settings page can show
//! which one answers fastest. A TCP "ping" would be meaningless here: in VPN mode the
//! tunnel accepts every TCP handshake locally in about a millisecond.

use std::time::{Duration, Instant};

use base64::Engine;

const TIMEOUT: Duration = Duration::from_secs(6);
const MAX_DNS_BODY: usize = 65_535;
/// Looked up during the test.
const TEST_NAME: &str = "www.google.com";

/// Milliseconds for one lookup over an already-open connection (what browsing feels like),
/// or an error message for servers that can't be tested.
pub async fn ping(address: &str, proxy: Option<&crate::probe::LocalProxy>) -> Result<Option<u32>, String> {
    let url = url::Url::parse(address.trim()).map_err(|_| "Only DNS-over-HTTPS servers can be tested.".to_string())?;
    if url.scheme() != "https" {
        return Err("Only DNS-over-HTTPS servers can be tested.".into());
    }

    let mut client = reqwest::Client::builder().timeout(TIMEOUT).redirect(reqwest::redirect::Policy::none());
    client = match proxy {
        Some(p) => client.proxy(p.for_reqwest()?),
        None => client.no_proxy(),
    };
    let client = client.build().map_err(|e| e.to_string())?;

    let packet = query_packet(TEST_NAME);
    let query = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&packet);
    let mut request_url = url.clone();
    request_url.query_pairs_mut().append_pair("dns", &query);

    // The first lookup also opens the TLS connection; the second shows the steady-state latency.
    let mut best = None;
    for _ in 0..2 {
        let start = Instant::now();
        let ok = match client.get(request_url.clone()).header("accept", "application/dns-message").send().await {
            Ok(resp) => crate::probe::bounded_body(resp, MAX_DNS_BODY).await
                .is_some_and(|b| matches_question(&b, &packet) && is_answer(&b)),
            _ => false,
        };
        if !ok {
            return Ok(None);
        }
        best = Some(start.elapsed().as_millis() as u32);
    }
    Ok(best)
}

/// Encrypted resolvers reached by IP, so finding them needs no DNS of its own. Three operators,
/// so one being blocked or down doesn't send the lookup to the network's DNS.
const BOOTSTRAP_DOH: [&str; 3] = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", "https://9.9.9.9/dns-query"];
/// Official backup IPs, with the resolver's hostname for TLS. Never use system DNS
/// to resolve the hostname of a bootstrap resolver.
pub(crate) const BOOTSTRAP_BACKUPS: [(&str, &str, &str, std::net::Ipv4Addr); 2] = [
    ("Cloudflare backup", "https://one.one.one.one/dns-query", "one.one.one.one", std::net::Ipv4Addr::new(1, 0, 0, 1)),
    ("Google backup", "https://dns.google/dns-query", "dns.google", std::net::Ipv4Addr::new(8, 8, 4, 4)),
];
/// Asked only when none of the above answered: some networks block the best-known resolvers.
/// Not asked every time, since each one learns the server's name.
pub(crate) const BOOTSTRAP_LAST: [(&str, &str, &str, std::net::Ipv4Addr); 2] = [
    ("Quad9 backup", "https://dns.quad9.net/dns-query", "dns.quad9.net", std::net::Ipv4Addr::new(149, 112, 112, 112)),
    ("AdGuard", "https://unfiltered.adguard-dns.com/dns-query", "unfiltered.adguard-dns.com", std::net::Ipv4Addr::new(94, 140, 14, 140)),
];
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_millis(1500);
/// Absolute cannot fall back to the system resolver, so a slow TLS handshake gets more time.
const ABSOLUTE_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(4);
const ABSOLUTE_RETRY_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, PartialEq)]
pub enum Lookup {
    Ordinary,
    /// Absolute: nothing but these resolvers can be asked.
    Strict,
    /// Absolute, after `Strict` failed and nothing was remembered: more resolvers and more time.
    StrictRetry,
}

fn bootstrap_name(name: &str) -> Option<&str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    (!name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))).then_some(name)
}

/// Read only the DNS Client cache. No packet is sent, even if Windows has no entry.
#[cfg(windows)]
pub(crate) fn cached_public_address(name: &str) -> Option<std::net::IpAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::null_mut;
    use windows_sys::Win32::NetworkManagement::Dns::*;

    let name: Vec<u16> = bootstrap_name(name)?.encode_utf16().chain([0]).collect();
    let options = DNS_QUERY_NO_WIRE_QUERY | DNS_QUERY_TREAT_AS_FQDN | DNS_QUERY_NO_MULTICAST
        | DNS_QUERY_NO_NETBT | DNS_QUERY_NO_HOSTS_FILE | DNS_QUERY_NO_LOCAL_NAME;
    for kind in [DNS_TYPE_A, DNS_TYPE_AAAA] {
        let mut records = null_mut();
        // DnsQuery_W returns a list owned by dnsapi; the record's union follows its type tag.
        let ip = unsafe {
            let status = DnsQuery_W(name.as_ptr(), kind, options, null_mut(), &mut records, null_mut());
            let mut found = None;
            if status == 0 {
                let mut record = records;
                while let Some(item) = record.as_ref() {
                    if item.wType == kind && item.dwTtl > 0 && (item.Flags.DW & 3) == DNSREC_ANSWER {
                        let ip = if kind == DNS_TYPE_A {
                            IpAddr::V4(Ipv4Addr::from(item.Data.A.IpAddress.to_ne_bytes()))
                        } else {
                            IpAddr::V6(Ipv6Addr::from(item.Data.AAAA.Ip6Address.IP6Byte))
                        };
                        if crate::netinfo::is_public(ip) {
                            found = Some(ip);
                            break;
                        }
                    }
                    record = item.pNext;
                }
            }
            if !records.is_null() { DnsFree(records.cast(), DnsFreeRecordList); }
            found
        };
        if ip.is_some() { return ip; }
    }
    None
}

/// Resolve a public address by DoH. A private answer from one resolver must not win the race.
pub async fn resolve_bootstrap(name: &str, proxy: Option<&crate::probe::LocalProxy>, ipv4: Option<bool>, lookup: Lookup) -> Result<std::net::IpAddr, String> {
    let strict = lookup != Lookup::Ordinary;
    let name = bootstrap_name(name).ok_or("invalid DNS hostname")?;
    let limit = match lookup {
        Lookup::Ordinary => BOOTSTRAP_TIMEOUT,
        Lookup::Strict => ABSOLUTE_BOOTSTRAP_TIMEOUT,
        Lookup::StrictRetry => ABSOLUTE_RETRY_TIMEOUT,
    };
    let mut backups = Vec::new();
    if strict && proxy.is_none() { backups.extend(BOOTSTRAP_BACKUPS); }
    if lookup == Lookup::StrictRetry && proxy.is_none() { backups.extend(BOOTSTRAP_LAST); }
    let mut client = reqwest::Client::builder().no_proxy().timeout(limit).redirect(reqwest::redirect::Policy::none());
    if strict {
        // Validate against local and bundled roots without Schannel's out-of-band certificate retrieval.
        client = client.use_rustls_tls();
    }
    for &(_, _, host, ip) in &backups {
        client = client.resolve(host, std::net::SocketAddr::from((ip, 443)));
    }
    client = match proxy.map(|p| p.for_reqwest()) {
        Some(Ok(p)) => client.proxy(p),
        Some(Err(_)) => return Err("invalid local probe proxy".into()),
        None => client,
    };
    let client = client.build().map_err(|_| "unable to initialise the HTTPS client")?;
    let kinds: &[u16] = match ipv4 {
        Some(true) => &[1],
        Some(false) => &[28],
        None => &[1, 28],
    };
    let mut requests = tokio::task::JoinSet::new();
    for &kind in kinds {
        let packet = query_packet_for(name, kind);
        let query = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&packet);
        let primary = ["Cloudflare", "Google", "Quad9"].into_iter().zip(BOOTSTRAP_DOH);
        let backup = backups.iter().map(|&(label, url, _, _)| (label, url));
        for (provider, server) in primary.chain(backup) {
            let (client, url, packet) = (client.clone(), format!("{server}?dns={query}"), packet.clone());
            requests.spawn(async move {
                let result = async {
                    let resp = client.get(url).header("accept", "application/dns-message").send().await
                        .map_err(|e| bootstrap_https_error(&e).to_owned())?;
                    if !resp.status().is_success() { return Err(format!("HTTP {}", resp.status().as_u16())); }
                    let response = crate::probe::bounded_body(resp, MAX_DNS_BODY).await.ok_or("unreadable DNS response")?;
                    public_bootstrap_answer(&response, &packet, kind).map_err(str::to_owned)
                }.await;
                result.map_err(|e| format!("{provider} {}: {e}", if kind == 1 { "A" } else { "AAAA" }))
            });
        }
    }
    let mut alternate = None;
    let mut errors = Vec::new();
    let preferred = tokio::time::timeout(limit + Duration::from_millis(100), async {
        while let Some(result) = requests.join_next().await {
            match result {
                Ok(Ok(ip)) if ipv4.is_some() || ip.is_ipv4() => return Some(ip),
                Ok(Ok(ip)) => { alternate.get_or_insert(ip); }
                Ok(Err(e)) => errors.push(e),
                Err(_) => errors.push("DNS request interrupted".into()),
            }
        }
        None
    })
    .await;
    if preferred.is_err() { errors.push("DNS bootstrap timed out".into()); }
    preferred.ok().flatten().or(alternate).ok_or_else(|| {
        errors.sort_unstable();
        errors.join("; ")
    })
}

fn bootstrap_https_error(error: &reqwest::Error) -> &'static str {
    use std::error::Error;
    let mut source = error.source();
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            if let Some(message) = match io.kind() {
                std::io::ErrorKind::PermissionDenied => Some("HTTPS socket access denied"),
                std::io::ErrorKind::ConnectionReset => Some("HTTPS connection reset"),
                std::io::ErrorKind::ConnectionRefused => Some("HTTPS connection refused"),
                std::io::ErrorKind::NetworkUnreachable => Some("HTTPS network unreachable"),
                std::io::ErrorKind::HostUnreachable => Some("HTTPS host unreachable"),
                std::io::ErrorKind::InvalidData => Some("TLS validation or handshake failed"),
                _ => None,
            } { return message; }
        }
        source = cause.source();
    }
    if error.is_timeout() { "HTTPS request timed out" } else { "HTTPS connection or TLS failed" }
}

fn public_bootstrap_answer(response: &[u8], question: &[u8], kind: u16) -> Result<std::net::IpAddr, &'static str> {
    if !matches_question(response, question) { return Err("DNS question mismatch"); }
    match response[3] & 15 {
        0 => {}
        2 => return Err("DNS SERVFAIL"),
        3 => return Err("DNS NXDOMAIN"),
        5 => return Err("DNS refused"),
        _ => return Err("DNS error response"),
    }
    let records = address_records(response, kind).ok_or("malformed or truncated DNS response")?;
    let error = if records.is_empty() { "no address record" } else { "no public address" };
    records.into_iter().find(|ip| crate::netinfo::is_public(*ip)).ok_or(error)
}

/// Asks whether `name` (an address on a DNS blocklist, like `4.3.2.1.bl.example.org`) is listed.
/// Goes through `client`, so through the server. None when the list gave no usable answer.
pub async fn blocklisted(client: &reqwest::Client, name: &str) -> Option<bool> {
    let packet = query_packet(name);
    let query = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&packet);
    let url = format!("{}?dns={query}", BOOTSTRAP_DOH[0]);
    let response = client.get(url).header("accept", "application/dns-message").send().await.ok()?;
    let body = crate::probe::bounded_body(response, MAX_DNS_BODY).await?;
    if !matches_question(&body, &packet) { return None; }
    blocklist_answer(&body)
}

fn matches_question(response: &[u8], query: &[u8]) -> bool {
    response.get(0..2) == query.get(0..2)
        && response.get(4..6) == query.get(4..6)
        && response.get(12..).zip(query.get(12..))
            .is_some_and(|(body, question)| body.get(..question.len()).is_some_and(|q| q.eq_ignore_ascii_case(question)))
}

/// NXDOMAIN means not listed and a 127.x answer means listed. 127.255.x is how lists refuse
/// public resolvers, which says nothing about the address.
fn blocklist_answer(packet: &[u8]) -> Option<bool> {
    if packet.len() < 12 || packet[2] & 0xfa != 0x80 {
        return None;
    }
    match packet[3] & 0x0F {
        3 => Some(false),
        0 => {
            let ips = a_records(packet)?;
            if ips.iter().any(|ip| ip.octets()[1] == 255) {
                return None;
            }
            Some(ips.iter().any(|ip| ip.octets()[0] == 127))
        }
        _ => None,
    }
}

/// The IPv4 addresses (type A) in a DNS response. A malformed message is unknown, not empty.
fn a_records(packet: &[u8]) -> Option<Vec<std::net::Ipv4Addr>> {
    Some(address_records(packet, 1)?.into_iter().filter_map(|ip| match ip {
        std::net::IpAddr::V4(ip) => Some(ip),
        std::net::IpAddr::V6(_) => None,
    }).collect())
}

fn address_records(packet: &[u8], query_kind: u16) -> Option<Vec<std::net::IpAddr>> {
    let mut ips = Vec::new();
    if !is_answer(packet) || packet[2] & 0x02 != 0 {
        return None;
    }
    let count = |i: usize| u16::from_be_bytes([packet[i], packet[i + 1]]) as usize;
    let (questions, answers) = (count(4), count(6));
    // Skips a (possibly compressed) name; None if it runs off the end.
    let skip_name = |mut i: usize| -> Option<usize> {
        loop {
            let len = *packet.get(i)? as usize;
            if len == 0 {
                return Some(i + 1);
            }
            if len & 0xC0 == 0xC0 {
                return Some(i + 2);
            }
            i += 1 + len;
        }
    };
    let mut i = 12;
    for _ in 0..questions {
        i = skip_name(i)? + 4;
        if i > packet.len() { return None; }
    }
    for _ in 0..answers {
        let next = skip_name(i)?;
        let head = packet.get(next..next + 10)?;
        let (kind, len) = (u16::from_be_bytes([head[0], head[1]]), u16::from_be_bytes([head[8], head[9]]) as usize);
        let data = packet.get(next + 10..next + 10 + len)?;
        if kind == query_kind && head[2..4] == [0, 1] {
            let ip = match kind {
                1 => std::net::IpAddr::from(<[u8; 4]>::try_from(data).ok()?),
                28 => std::net::IpAddr::from(<[u8; 16]>::try_from(data).ok()?),
                _ => return None,
            };
            ips.push(ip);
        }
        i = next + 10 + len;
    }
    Some(ips)
}

/// A standard DNS query for the A record of `name`.
fn query_packet(name: &str) -> Vec<u8> {
    query_packet_for(name, 1)
}

fn query_packet_for(name: &str, kind: u16) -> Vec<u8> {
    // Header: id 0, recursion desired, one question.
    let mut packet = vec![0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&kind.to_be_bytes());
    packet.extend_from_slice(&[0, 1]); // class IN
    packet
}

/// A response with no error code.
fn is_answer(packet: &[u8]) -> bool {
    packet.len() >= 12 && packet[2] & 0x80 != 0 && packet[3] & 0x0F == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocklist_answers() {
        let header = |rcode: u8, answers: u8| vec![0, 0, 0x81, 0x80 | rcode, 0, 1, 0, answers, 0, 0, 0, 0];
        let question = [1, b'a', 0, 0, 1, 0, 1];
        let answer = |ip: [u8; 4]| {
            let mut p = header(0, 1);
            p.extend(question);
            p.extend([0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            p.extend(ip);
            p
        };
        assert_eq!(blocklist_answer(&header(3, 0)), Some(false));
        assert_eq!(blocklist_answer(&answer([127, 0, 0, 2])), Some(true));
        assert_eq!(blocklist_answer(&answer([127, 255, 255, 254])), None);
        assert_eq!(blocklist_answer(&header(2, 0)), None);
        assert_eq!(blocklist_answer(&header(0, 1)), None);
        let mut truncated = answer([127, 0, 0, 2]);
        truncated[2] |= 2;
        assert_eq!(blocklist_answer(&truncated), None);
        assert_eq!(blocklist_answer(&[0; 4]), None);
    }

    #[test]
    fn the_strict_client_builds_with_every_resolver_pinned() {
        // An invalid name stops before any request; the resolver table itself must be sound.
        let all: Vec<_> = BOOTSTRAP_BACKUPS.into_iter().chain(BOOTSTRAP_LAST).collect();
        for (_, url, host, ip) in &all {
            assert_eq!(url::Url::parse(url).unwrap().host_str(), Some(*host));
            assert!(crate::netinfo::is_public((*ip).into()));
        }
        let ips: std::collections::HashSet<_> = all.iter().map(|r| r.3).collect();
        assert_eq!(ips.len(), all.len());
        let result = tauri::async_runtime::block_on(resolve_bootstrap("not a name", None, None, Lookup::StrictRetry));
        assert_eq!(result.unwrap_err(), "invalid DNS hostname");
    }

    #[test]
    fn packet_shape() {
        let p = query_packet("a.bc");
        assert_eq!(&p[12..], &[1, b'a', 2, b'b', b'c', 0, 0, 1, 0, 1]);
        assert!(is_answer(&[0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]));
        assert!(!is_answer(&[0, 0, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0]));
    }

    #[test]
    fn reads_a_records() {
        // Question a.bc A IN; a CNAME (skipped) then an A record, both with compressed names.
        let mut p = vec![0, 0, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        p.extend_from_slice(&[1, b'a', 2, b'b', b'c', 0, 0, 1, 0, 1]);
        p.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, 12]);
        p.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 7]);
        assert_eq!(a_records(&p), Some(vec![std::net::Ipv4Addr::new(203, 0, 113, 7)]));
        // Truncated or garbage packets give nothing and never panic.
        for cut in 0..p.len() {
            let _ = a_records(&p[..cut]);
        }
        assert!(a_records(&[0, 0, 0x81, 0x80, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 7]).is_none());
    }

    #[test]
    fn bootstrap_answers_require_a_matching_question_and_public_address() {
        let response = |question: &[u8], kind: u16, answers: &[&[u8]]| {
            let mut packet = question.to_vec();
            packet[2] = 0x81;
            packet[3] = 0x80;
            packet[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
            for data in answers {
                packet.extend([0xc0, 12]);
                packet.extend(kind.to_be_bytes());
                packet.extend([0, 1, 0, 0, 0, 60]);
                packet.extend((data.len() as u16).to_be_bytes());
                packet.extend(*data);
            }
            packet
        };
        let v4 = query_packet("example.test");
        let private = &[10, 0, 0, 1];
        let public = &[1, 1, 1, 1];
        assert_eq!(public_bootstrap_answer(&response(&v4, 1, &[private]), &v4, 1), Err("no public address"));
        assert_eq!(public_bootstrap_answer(&response(&v4, 1, &[private, public]), &v4, 1), Ok((*public).into()));

        let v6 = query_packet_for("example.test", 28);
        let ip6: std::net::Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let answer = response(&v6, 28, &[&ip6.octets()]);
        assert_eq!(public_bootstrap_answer(&answer, &v6, 28), Ok(ip6.into()));
        assert_eq!(public_bootstrap_answer(&answer, &v4, 1), Err("DNS question mismatch"));
        assert_eq!(public_bootstrap_answer(&answer[..answer.len() - 1], &v6, 28), Err("malformed or truncated DNS response"));
        let mut missing = response(&v4, 1, &[]);
        assert_eq!(public_bootstrap_answer(&missing, &v4, 1), Err("no address record"));
        missing[3] |= 3;
        assert_eq!(public_bootstrap_answer(&missing, &v4, 1), Err("DNS NXDOMAIN"));
    }
}
