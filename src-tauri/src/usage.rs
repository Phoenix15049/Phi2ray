//! A rough record of how much went through each server over the last 30 days.
//!
//! Nothing here watches traffic: the connection already keeps running byte totals for the window,
//! and when a connection ends (disconnect, switch, quit) those totals become one record. So the
//! log costs one small entry per connection, stored in the encrypted store, and never touches the
//! network. A crash loses the record of the connection that was running, which is fine for a
//! rough figure.

use serde::{Deserialize, Serialize};

/// Records older than this are dropped.
pub const KEEP_DAYS: u64 = 30;
const DAY_MS: u64 = 86_400_000;
/// Bounds the store even for someone who reconnects all day.
const MAX_RECORDS: usize = 3000;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageRecord {
    pub profile_id: String,
    /// The server's name when the connection ended, so deleted servers still read sensibly.
    pub name: String,
    /// Unix time in milliseconds.
    pub started_at: u64,
    pub ended_at: u64,
    pub up: u64,
    pub down: u64,
}

/// Drops records past the 30 days (or dated more than a day ahead, after a clock change) and
/// keeps at most `MAX_RECORDS`, newest kept.
pub fn prune(records: &mut Vec<UsageRecord>, now: u64) {
    let oldest = now.saturating_sub(KEEP_DAYS * DAY_MS);
    records.retain(|r| r.ended_at >= oldest && r.ended_at <= now.saturating_add(DAY_MS));
    if records.len() > MAX_RECORDS {
        let extra = records.len() - MAX_RECORDS;
        records.drain(..extra);
    }
}

/// Adds a finished connection. Returns false when there is nothing worth keeping.
pub fn add(records: &mut Vec<UsageRecord>, record: UsageRecord) -> bool {
    if record.up == 0 && record.down == 0 {
        return false;
    }
    let now = record.ended_at;
    records.push(UsageRecord { started_at: record.started_at.min(record.ended_at), ..record });
    prune(records, now);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(ended_at: u64, down: u64) -> UsageRecord {
        UsageRecord { profile_id: "p".into(), name: "Server".into(), started_at: ended_at.saturating_sub(1000), ended_at, up: 1, down }
    }

    #[test]
    fn keeps_thirty_days_and_skips_empty_connections() {
        let now = 100 * DAY_MS;
        let mut records = vec![record(now - 31 * DAY_MS, 5), record(now - 29 * DAY_MS, 5), record(now + 2 * DAY_MS, 5)];
        assert!(add(&mut records, record(now, 7)));
        assert_eq!(records.iter().map(|r| r.ended_at).collect::<Vec<_>>(), [now - 29 * DAY_MS, now]);

        let empty = UsageRecord { up: 0, down: 0, ..record(now, 0) };
        assert!(!add(&mut records, empty));
        assert_eq!(records.len(), 2);

        // A start after the end (clock moved back mid-connection) is clamped.
        let odd = UsageRecord { started_at: now + 5000, ..record(now, 9) };
        add(&mut records, odd);
        assert_eq!(records.last().unwrap().started_at, now);
    }

    #[test]
    fn the_log_is_bounded() {
        let now = 40 * DAY_MS;
        let mut records: Vec<_> = (0..MAX_RECORDS as u64 + 10).map(|i| record(now - 1000 + i, 1)).collect();
        add(&mut records, record(now + 5000, 2));
        assert_eq!(records.len(), MAX_RECORDS);
        assert_eq!(records.last().unwrap().down, 2);
    }
}
