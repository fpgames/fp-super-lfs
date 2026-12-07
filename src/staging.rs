use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const DEFAULT_WINDOW: Duration = Duration::from_secs(86_400);
const MAX_TRACKED_KEYS: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuotaExceeded {
    DailyObjects {
        used: usize,
        requested: usize,
        limit: usize,
    },
    DailyBytes {
        used: u64,
        requested: u64,
        limit: u64,
    },
}

impl std::fmt::Display for QuotaExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DailyObjects {
                used,
                requested,
                limit,
            } => write!(
                f,
                "fork staging daily object limit exceeded (used {used}, requested {requested}, limit {limit}/24h)"
            ),
            Self::DailyBytes {
                used,
                requested,
                limit,
            } => write!(
                f,
                "fork staging daily byte limit exceeded (used {used} B, requested {requested} B, limit {limit} B/24h)"
            ),
        }
    }
}

#[derive(Debug, Default)]
struct UserWindow {
    entries: VecDeque<(Instant, u64)>,
    total_bytes: u64,
}

impl UserWindow {
    fn prune(&mut self, now: Instant, window: Duration) {
        while let Some(&(ts, sz)) = self.entries.front() {
            if now.saturating_duration_since(ts) >= window {
                self.entries.pop_front();
                self.total_bytes = self.total_bytes.saturating_sub(sz);
            } else {
                break;
            }
        }
    }
}

/// In-memory rolling-window per-user quota tracker for public-repository fork staging uploads.
#[derive(Debug, Clone)]
pub struct StagingQuotaTracker {
    max_daily_bytes: u64,
    max_daily_objects: usize,
    window: Duration,
    state: Arc<Mutex<HashMap<(String, u64), UserWindow>>>,
}

impl StagingQuotaTracker {
    pub fn new(max_daily_bytes: u64, max_daily_objects: usize) -> Self {
        Self::with_window(max_daily_bytes, max_daily_objects, DEFAULT_WINDOW)
    }

    pub fn with_window(max_daily_bytes: u64, max_daily_objects: usize, window: Duration) -> Self {
        Self {
            max_daily_bytes,
            max_daily_objects,
            window,
            state: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Atomically check and reserve capacity for a single staged upload object.
    pub fn try_reserve_one(
        &self,
        repo_key: &str,
        contributor_id: u64,
        bytes: u64,
    ) -> Result<(), QuotaExceeded> {
        self.try_reserve_at(Instant::now(), repo_key, contributor_id, bytes)
    }

    fn try_reserve_at(
        &self,
        now: Instant,
        repo_key: &str,
        contributor_id: u64,
        bytes: u64,
    ) -> Result<(), QuotaExceeded> {
        let mut guard = self.state.lock().expect("staging quota lock poisoned");

        // Keep map memory strictly bounded inside small container limits.
        if guard.len() >= MAX_TRACKED_KEYS {
            guard.retain(|_, w| {
                w.prune(now, self.window);
                !w.entries.is_empty()
            });
        }

        let key = (repo_key.to_ascii_lowercase(), contributor_id);
        let entry = guard.entry(key).or_default();
        entry.prune(now, self.window);

        let used_objects = entry.entries.len();
        if used_objects.saturating_add(1) > self.max_daily_objects {
            return Err(QuotaExceeded::DailyObjects {
                used: used_objects,
                requested: 1,
                limit: self.max_daily_objects,
            });
        }

        if entry.total_bytes.saturating_add(bytes) > self.max_daily_bytes {
            return Err(QuotaExceeded::DailyBytes {
                used: entry.total_bytes,
                requested: bytes,
                limit: self.max_daily_bytes,
            });
        }

        entry.entries.push_back((now, bytes));
        entry.total_bytes = entry.total_bytes.saturating_add(bytes);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_object_and_byte_limits_per_user_and_repo() {
        let tracker = StagingQuotaTracker::with_window(100, 2, Duration::from_secs(60));
        let t0 = Instant::now();

        assert!(tracker.try_reserve_at(t0, "org/repo", 1, 60).is_ok());
        // Exceeds remaining byte quota (60 + 50 > 100)
        assert!(matches!(
            tracker.try_reserve_at(t0, "org/repo", 1, 50),
            Err(QuotaExceeded::DailyBytes {
                used: 60,
                requested: 50,
                limit: 100
            })
        ));
        // Second object within byte limit succeeds
        assert!(tracker.try_reserve_at(t0, "org/repo", 1, 40).is_ok());
        // Third object hits object count limit even for 0 bytes
        assert!(matches!(
            tracker.try_reserve_at(t0, "org/repo", 1, 0),
            Err(QuotaExceeded::DailyObjects {
                used: 2,
                requested: 1,
                limit: 2
            })
        ));
        // Different user has independent quota
        assert!(tracker.try_reserve_at(t0, "org/repo", 2, 100).is_ok());
        // Different repo has independent quota
        assert!(tracker.try_reserve_at(t0, "org/other", 1, 100).is_ok());
    }

    #[test]
    fn rolling_window_expires_old_entries() {
        let tracker = StagingQuotaTracker::with_window(100, 1, Duration::from_secs(10));
        let t0 = Instant::now();
        assert!(tracker.try_reserve_at(t0, "org/repo", 7, 100).is_ok());
        assert!(tracker.try_reserve_at(t0, "org/repo", 7, 1).is_err());

        let t1 = t0 + Duration::from_secs(11);
        assert!(tracker.try_reserve_at(t1, "org/repo", 7, 100).is_ok());
    }
}
