use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

pub const DEFAULT_SPIKE_THRESHOLD_BYTES: u64 = 50 * 1024 * 1024; // 50 MB / 30s

#[derive(Debug)]
pub struct UploadSpikeTracker {
    window: Duration,
    threshold_bytes: u64,
    buckets: HashMap<String, VecDeque<(Instant, u64)>>,
}

impl Default for UploadSpikeTracker {
    fn default() -> Self {
        Self::new(Duration::from_secs(30), DEFAULT_SPIKE_THRESHOLD_BYTES)
    }
}

impl UploadSpikeTracker {
    pub fn new(window: Duration, threshold_bytes: u64) -> Self {
        Self {
            window,
            threshold_bytes,
            buckets: HashMap::new(),
        }
    }

    pub fn record_bytes(&mut self, key: &str, bytes: u64, now: Instant) -> (u64, bool) {
        let q = self.buckets.entry(key.to_string()).or_default();
        q.push_back((now, bytes));
        let cutoff = now.checked_sub(self.window).unwrap_or(now);
        while let Some((ts, _)) = q.front() {
            if *ts < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        let total: u64 = q.iter().map(|(_, b)| *b).sum();
        (total, total > self.threshold_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_50mb_spike_in_30s_window() {
        let mut tracker = UploadSpikeTracker::default();
        let t0 = Instant::now();
        let (total1, spike1) = tracker.record_bytes("node via python3", 30 * 1024 * 1024, t0);
        assert!(!spike1);
        assert_eq!(total1, 30 * 1024 * 1024);

        let (total2, spike2) =
            tracker.record_bytes("node via python3", 25 * 1024 * 1024, t0 + Duration::from_secs(10));
        assert!(spike2);
        assert_eq!(total2, 55 * 1024 * 1024);
    }
}
