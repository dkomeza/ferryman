//! GitHub rate limits per installation, read from `x-ratelimit-*` response headers
//! (DESIGN.md §9 "Overview": rate limit remaining per installation).
//!
//! Kept in memory only: a window lasts an hour, so after a restart the next proxied
//! request fills it in again. Each installation has one entry per GitHub resource
//! (`core` for REST, `graphql`, ...), since those are separate budgets.

use std::{collections::HashMap, sync::Mutex};

use axum::http::HeaderMap;
use serde::Serialize;

use crate::db::now_ms;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Snapshot {
    pub resource: String,
    pub limit: u64,
    pub remaining: u64,
    pub used: u64,
    /// Unix seconds when the window resets.
    pub reset: i64,
    /// Unix milliseconds of the response this came from.
    pub observed_at: i64,
}

#[derive(Default)]
pub struct RateLimits {
    by_installation: Mutex<HashMap<(i64, String), Snapshot>>,
}

impl RateLimits {
    /// Record the rate-limit headers of a GitHub response made with `installation_id`'s
    /// token. Responses without them (or with garbage) are ignored.
    pub fn observe(&self, installation_id: i64, headers: &HeaderMap) {
        if let Some(s) = parse(headers, now_ms()) {
            self.record(installation_id, s);
        }
    }

    fn record(&self, installation_id: i64, s: Snapshot) {
        let mut map = self.by_installation.lock().expect("rate-limit lock");
        let key = (installation_id, s.resource.clone());
        match map.get(&key) {
            // Concurrent responses can arrive out of order. Within one window `remaining`
            // only goes down, so keep the lowest; a later window always wins.
            Some(old) if old.reset > s.reset => {}
            Some(old) if old.reset == s.reset && old.remaining < s.remaining => {}
            _ => {
                map.insert(key, s);
            }
        }
    }

    /// Every recorded snapshot of `installation_id`, by resource name. A window that has
    /// already reset is reported as full.
    pub fn for_installation(&self, installation_id: i64, now_s: i64) -> Vec<Snapshot> {
        let map = self.by_installation.lock().expect("rate-limit lock");
        let mut out: Vec<Snapshot> = map
            .iter()
            .filter(|((id, _), _)| *id == installation_id)
            .map(|(_, s)| {
                let mut s = s.clone();
                if s.reset <= now_s {
                    s.remaining = s.limit;
                    s.used = 0;
                }
                s
            })
            .collect();
        out.sort_by(|a, b| a.resource.cmp(&b.resource));
        out
    }
}

fn parse(h: &HeaderMap, observed_at: i64) -> Option<Snapshot> {
    let get = |name: &str| h.get(name)?.to_str().ok().map(str::trim);
    let num = |name: &str| get(name)?.parse::<u64>().ok();
    let limit = num("x-ratelimit-limit")?;
    let remaining = num("x-ratelimit-remaining")?;
    let reset = get("x-ratelimit-reset")?.parse::<i64>().ok()?;
    Some(Snapshot {
        // GitHub always sends it; `core` is what a REST call without it would count against.
        resource: get("x-ratelimit-resource")
            .filter(|r| !r.is_empty())
            .unwrap_or("core")
            .to_string(),
        limit,
        remaining,
        used: num("x-ratelimit-used").unwrap_or(limit.saturating_sub(remaining)),
        reset,
        observed_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    fn snap(resource: &str, remaining: u64, reset: i64) -> Snapshot {
        Snapshot {
            resource: resource.into(),
            limit: 5000,
            remaining,
            used: 5000 - remaining,
            reset,
            observed_at: 0,
        }
    }

    #[test]
    fn parses_github_headers() {
        let h = headers(&[
            ("x-ratelimit-limit", "5000"),
            ("x-ratelimit-remaining", "4990"),
            ("x-ratelimit-used", "10"),
            ("x-ratelimit-reset", "1700000000"),
            ("x-ratelimit-resource", "graphql"),
        ]);
        assert_eq!(
            parse(&h, 7),
            Some(Snapshot {
                resource: "graphql".into(),
                limit: 5000,
                remaining: 4990,
                used: 10,
                reset: 1_700_000_000,
                observed_at: 7,
            })
        );
    }

    #[test]
    fn defaults_and_rejects() {
        let s = parse(
            &headers(&[
                ("x-ratelimit-limit", "60"),
                ("x-ratelimit-remaining", "50"),
                ("x-ratelimit-reset", "1"),
            ]),
            0,
        )
        .unwrap();
        assert_eq!((s.resource.as_str(), s.used), ("core", 10));
        assert_eq!(parse(&HeaderMap::new(), 0), None);
        assert_eq!(
            parse(
                &headers(&[
                    ("x-ratelimit-limit", "x"),
                    ("x-ratelimit-remaining", "1"),
                    ("x-ratelimit-reset", "1"),
                ]),
                0
            ),
            None
        );
    }

    #[test]
    fn keeps_lowest_remaining_and_newest_window() {
        let rl = RateLimits::default();
        rl.record(1, snap("core", 100, 10));
        rl.record(1, snap("core", 200, 10)); // older response of the same window
        assert_eq!(rl.for_installation(1, 0)[0].remaining, 100);
        rl.record(1, snap("core", 4999, 20)); // new window
        assert_eq!(rl.for_installation(1, 0)[0].remaining, 4999);
        rl.record(1, snap("core", 50, 10)); // straggler from the old window
        assert_eq!(rl.for_installation(1, 0)[0].remaining, 4999);
    }

    #[test]
    fn separates_installations_and_resources_and_refills_after_reset() {
        let rl = RateLimits::default();
        rl.record(1, snap("graphql", 10, 100));
        rl.record(1, snap("core", 20, 100));
        rl.record(2, snap("core", 30, 100));
        let one = rl.for_installation(1, 50);
        assert_eq!(
            one.iter()
                .map(|s| (s.resource.as_str(), s.remaining))
                .collect::<Vec<_>>(),
            [("core", 20), ("graphql", 10)]
        );
        let after = rl.for_installation(2, 100);
        assert_eq!((after[0].remaining, after[0].used), (5000, 0));
        assert!(rl.for_installation(3, 0).is_empty());
    }
}
