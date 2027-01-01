//! The detailed server test: several timed requests per server instead of the single one of the
//! ordinary delay test, and optionally a download of a fixed size.
//!
//! The servers are first measured a few at a time. Downloads come after that, one server at a
//! time, so they don't share the line and spoil each other's numbers.

use std::path::Path;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::delay::{self, TestTarget};
use crate::parser::Profile;
use crate::probe::{self, LocalProxy};

/// Timed requests per server, the first of which also opens the connection.
const SAMPLES: usize = 10;
const GAP: Duration = Duration::from_millis(150);
/// A server that doesn't answer this many times from the start is down; no need to go on.
const GIVE_UP: usize = 2;

/// Download sizes the window offers, in MB.
pub const SIZES: [u32; 3] = [5, 10, 25];
/// A slow server is judged by how far it got.
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(10);
const DOWNLOAD_URL: &str = "https://speed.cloudflare.com/__down?bytes=";

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Quality {
    /// The first request, with everything it takes to connect: what the ordinary test shows.
    pub first: Option<u32>,
    /// Median of the requests after it, over the open connection.
    pub latency: Option<u32>,
    /// Average change from one request to the next.
    pub jitter: Option<u32>,
    pub sent: usize,
    pub answered: usize,
}

/// One step of a server's test, for the window.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub id: String,
    /// "measuring", "waiting" (for its download), "downloading" or "done".
    pub stage: &'static str,
    pub quality: Option<Quality>,
    /// Bytes per second; None when not asked for or when the download failed.
    pub speed: Option<u64>,
}

pub async fn measure(exe: &Path, assets: &Path, profile: &Profile, target: &TestTarget) -> Quality {
    let url = target.url().to_string();
    delay::with_core(exe, assets, profile, target, |proxy| async move { Some(sample(&url, &proxy).await) })
        .await
        .map(|samples| summarize(&samples))
        .unwrap_or_default()
}

pub async fn download(exe: &Path, assets: &Path, profile: &Profile, target: &TestTarget, megabytes: u32) -> Option<u64> {
    delay::with_core(exe, assets, profile, target, |proxy| async move { fetch(&proxy, megabytes as u64 * 1_000_000).await }).await
}

async fn sample(url: &str, proxy: &LocalProxy) -> Vec<Option<Duration>> {
    let mut samples = Vec::with_capacity(SAMPLES);
    let Ok(client) = probe::client(Some(proxy)) else { return samples };
    while samples.len() < SAMPLES {
        if !samples.is_empty() {
            tokio::time::sleep(GAP).await;
        }
        let start = Instant::now();
        let answered = match client.get(url).send().await {
            // Reading the (empty) body lets the next request use the same connection.
            Ok(response) => probe::bounded_body(response, 64 * 1024).await.is_some(),
            Err(_) => false,
        };
        samples.push(answered.then(|| start.elapsed()));
        if samples.len() >= GIVE_UP && samples.iter().all(Option::is_none) {
            break;
        }
    }
    samples
}

fn summarize(samples: &[Option<Duration>]) -> Quality {
    // At least 1 ms: "0 ms" would look like a missing value.
    let whole = |ms: f64| ms.round().max(1.0) as u32;
    let ms = |d: &Duration| d.as_secs_f64() * 1000.0;
    let mut answers: Vec<f64> = samples.iter().skip(1).flatten().map(ms).collect();
    let steps: Vec<f64> = answers.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
    answers.sort_by(f64::total_cmp);
    let median = (!answers.is_empty()).then(|| {
        let middle = answers.len() / 2;
        if answers.len() % 2 == 1 { answers[middle] } else { (answers[middle - 1] + answers[middle]) / 2.0 }
    });
    Quality {
        first: samples.first().and_then(|s| s.as_ref()).map(|d| whole(ms(d))),
        latency: median.map(whole),
        jitter: (!steps.is_empty()).then(|| (steps.iter().sum::<f64>() / steps.len() as f64).round() as u32),
        sent: samples.len(),
        answered: samples.iter().flatten().count(),
    }
}

async fn fetch(proxy: &LocalProxy, bytes: u64) -> Option<u64> {
    let client = probe::client_with_timeout(Some(proxy), DOWNLOAD_LIMIT + Duration::from_secs(10)).ok()?;
    let mut response = client.get(format!("{DOWNLOAD_URL}{bytes}")).send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    // Counted from the answer on: connecting is what the other numbers are for.
    let start = Instant::now();
    let mut received = 0u64;
    while received < bytes {
        let Some(left) = DOWNLOAD_LIMIT.checked_sub(start.elapsed()) else { break };
        match tokio::time::timeout(left, response.chunk()).await {
            Ok(Ok(Some(chunk))) => received += chunk.len() as u64,
            Ok(Ok(None)) | Err(_) => break,
            // Cut off in the middle: the numbers so far say nothing about the server's speed.
            Ok(Err(_)) => return None,
        }
    }
    speed(received, start.elapsed())
}

/// Too little to judge by gives nothing rather than a made-up number.
fn speed(bytes: u64, time: Duration) -> Option<u64> {
    (bytes >= 32 * 1024 && !time.is_zero()).then(|| (bytes as f64 / time.as_secs_f64()) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samples(ms: &[u64]) -> Vec<Option<Duration>> {
        ms.iter().map(|&ms| (ms > 0).then(|| Duration::from_millis(ms))).collect()
    }

    #[test]
    fn the_first_request_is_kept_apart() {
        let quality = summarize(&samples(&[900, 100, 120, 110, 0, 110]));
        assert_eq!(quality, Quality { first: Some(900), latency: Some(110), jitter: Some(10), sent: 6, answered: 5 });
    }

    #[test]
    fn a_dead_server_has_no_numbers() {
        assert_eq!(summarize(&samples(&[0, 0])), Quality { sent: 2, ..Default::default() });
        assert_eq!(summarize(&[]), Quality::default());
        // Answered once and never again.
        let once = summarize(&samples(&[300, 0, 0]));
        assert_eq!((once.first, once.latency, once.jitter, once.answered), (Some(300), None, None, 1));
    }

    #[test]
    fn speed_needs_enough_data() {
        assert_eq!(speed(5_000_000, Duration::from_secs(2)), Some(2_500_000));
        assert_eq!(speed(1000, Duration::from_secs(2)), None);
        assert_eq!(speed(5_000_000, Duration::ZERO), None);
    }
}
