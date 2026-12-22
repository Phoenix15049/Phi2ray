//! Connection info while disconnected: which address and provider this PC has without the VPN,
//! and roughly how good the line is. Runs only when the user opens the page, and never while a
//! connection exists or traffic is blocked.
//!
//! Loss is estimated without raw sockets, which would need extra rights on Linux. Opening a TCP
//! connection takes one packet each way, and the system sends a lost one again only after a
//! second, so an attempt that isn't through by then lost a packet (or the line is that slow).

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::connection::now_ms;
use crate::netinfo;

/// Well-known addresses close to almost everyone, on three separate networks. Written as IPs so
/// nothing has to be looked up first.
const TARGETS: [(&str, Ipv4Addr); 3] = [
    ("Cloudflare", Ipv4Addr::new(1, 1, 1, 1)),
    ("Google", Ipv4Addr::new(8, 8, 8, 8)),
    ("Quad9", Ipv4Addr::new(9, 9, 9, 9)),
];
/// Attempts per target, spread over three seconds: a few kilobytes in all.
const SAMPLES: usize = 20;
const GAP: Duration = Duration::from_millis(150);
/// Below the second after which systems resend the first packet.
const LIMIT: Duration = Duration::from_millis(950);

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    pub name: &'static str,
    /// Median round trip in ms; None when nothing came back.
    pub latency: Option<u32>,
    pub sent: usize,
    pub lost: usize,
}

#[derive(Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Line {
    /// Median round trip to the nearest target, in ms.
    pub latency: Option<u32>,
    /// Average change from one round trip to the next at that target, in ms.
    pub jitter: Option<u32>,
    /// Percent, with one decimal.
    pub loss: Option<f64>,
    pub targets: Vec<Target>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    #[serde(flatten)]
    pub line: Line,
    pub ip: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub asn: Option<String>,
    pub org: Option<String>,
    pub checked_at: u64,
}

enum Piece {
    Sample(usize, usize, Option<Duration>),
    Trace(Option<netinfo::Trace>),
    Place(Option<netinfo::Geo>),
}

/// Dropping this future closes everything it opened.
pub async fn run() -> Result<Report, String> {
    let client = netinfo::direct_client()?;
    let mut pieces = JoinSet::new();
    for (t, &(_, ip)) in TARGETS.iter().enumerate() {
        for i in 0..SAMPLES {
            // Taking turns, so the targets don't compete with each other.
            let wait = GAP * i as u32 + GAP * t as u32 / TARGETS.len() as u32;
            pieces.spawn(async move {
                tokio::time::sleep(wait).await;
                Piece::Sample(t, i, round_trip(SocketAddr::from((ip, 443))).await)
            });
        }
    }
    let trace_client = client.clone();
    pieces.spawn(async move { Piece::Trace(netinfo::trace(&trace_client).await) });
    pieces.spawn(async move { Piece::Place(netinfo::own_place(&client).await) });

    let mut samples = vec![vec![None; SAMPLES]; TARGETS.len()];
    let (mut trace, mut place) = (None, None);
    while let Some(piece) = pieces.join_next().await {
        match piece.map_err(|_| "The connection check stopped unexpectedly.")? {
            Piece::Sample(t, i, time) => samples[t][i] = time,
            Piece::Trace(found) => trace = found,
            Piece::Place(found) => place = found,
        }
    }
    // The provider belongs to the address it was looked up for, so the two stay together.
    let place = place.unwrap_or_default();
    let (ip, country) = match (place.ip, trace) {
        (Some(ip), trace) => (Some(ip), place.country.or(trace.and_then(|t| t.country))),
        (None, Some(trace)) => (Some(trace.ip), trace.country),
        (None, None) => (None, None),
    };
    Ok(Report {
        line: summarize(&samples),
        ip,
        country,
        region: place.region,
        city: place.city,
        asn: place.asn,
        org: place.org,
        checked_at: now_ms(),
    })
}

async fn round_trip(address: SocketAddr) -> Option<Duration> {
    let start = Instant::now();
    let connected = tokio::time::timeout(LIMIT, TcpStream::connect(address)).await;
    let elapsed = start.elapsed();
    connected.ok()?.ok().map(|_| elapsed)
}

/// `samples` holds each target's attempts in order, None for the ones that got no answer.
fn summarize(samples: &[Vec<Option<Duration>>]) -> Line {
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    // At least 1 ms: "0 ms" would look like a missing value.
    let whole = |value: f64| value.round().max(1.0) as u32;
    let mut targets = Vec::new();
    let mut nearest: Option<(f64, f64)> = None;
    for (&(name, _), attempts) in TARGETS.iter().zip(samples) {
        let answers: Vec<f64> = attempts.iter().flatten().map(|&d| ms(d)).collect();
        let median = median(&answers);
        if let Some(median) = median {
            let steps: Vec<f64> = answers.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
            let jitter = steps.iter().sum::<f64>() / steps.len().max(1) as f64;
            if nearest.map_or(true, |(best, _)| median < best) {
                nearest = Some((median, jitter));
            }
        }
        targets.push(Target { name, latency: median.map(whole), sent: attempts.len(), lost: attempts.len() - answers.len() });
    }
    // A target that never answers is blocked on this network, which says nothing about loss. With
    // all three answering, the worst is left out too: one busy or throttled service isn't the
    // line's fault, while a bad line shows at every target.
    let mut counted: Vec<(usize, usize)> = targets.iter().filter(|t| t.latency.is_some()).map(|t| (t.lost, t.sent)).collect();
    counted.sort_unstable();
    if counted.len() == TARGETS.len() {
        counted.pop();
    }
    let (lost, sent) = counted.iter().fold((0, 0), |sum, t| (sum.0 + t.0, sum.1 + t.1));
    Line {
        latency: nearest.map(|(latency, _)| whole(latency)),
        jitter: nearest.map(|(_, jitter)| jitter.round() as u32),
        loss: (sent > 0).then(|| (lost as f64 * 1000.0 / sent as f64).round() / 10.0),
        targets,
    }
}

fn median(values: &[f64]) -> Option<f64> {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let middle = sorted.len() / 2;
    match sorted.len() {
        0 => None,
        n if n % 2 == 1 => Some(sorted[middle]),
        _ => Some((sorted[middle - 1] + sorted[middle]) / 2.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn times(values: &[u64]) -> Vec<Option<Duration>> {
        // 0 stands for an attempt that got no answer.
        values.iter().map(|&v| (v > 0).then(|| Duration::from_millis(v))).collect()
    }

    #[test]
    fn a_steady_line() {
        let line = summarize(&[times(&[40, 42, 40, 42]), times(&[60; 4]), times(&[80; 4])]);
        assert_eq!((line.latency, line.jitter, line.loss), (Some(41), Some(2), Some(0.0)));
        assert_eq!(line.targets[1], Target { name: "Google", latency: Some(60), sent: 4, lost: 0 });
    }

    #[test]
    fn a_blocked_target_is_not_packet_loss() {
        let line = summarize(&[times(&[0; 4]), times(&[60, 0, 60, 60]), times(&[80; 4])]);
        assert_eq!(line.targets[0].latency, None);
        assert_eq!((line.latency, line.loss), (Some(60), Some(12.5)));
    }

    #[test]
    fn one_bad_target_does_not_spoil_the_line_but_a_bad_line_shows() {
        let line = summarize(&[times(&[40, 0, 0, 0]), times(&[60; 4]), times(&[80; 4])]);
        assert_eq!((line.loss, line.targets[0].lost), (Some(0.0), 3));
        let line = summarize(&[times(&[40, 0, 40, 40]), times(&[60, 60, 0, 0]), times(&[80, 80, 0, 80])]);
        assert_eq!(line.loss, Some(25.0));
    }

    #[test]
    fn no_answer_at_all_is_unknown_not_zero() {
        let line = summarize(&[times(&[0; 4]), times(&[0; 4]), times(&[0; 4])]);
        assert_eq!((line.latency, line.jitter, line.loss), (None, None, None));
        // One answer is enough for a latency, and has nothing to vary from.
        let line = summarize(&[times(&[0, 30, 0, 0]), times(&[0; 4]), times(&[0; 4])]);
        assert_eq!((line.latency, line.jitter, line.loss), (Some(30), Some(0), Some(75.0)));
    }
}
