//! Public HTTP & local bearer-token hardening helpers.
//!
//! - Constant-time `Authorization: Bearer <token>` check (for local `adt-vscode`-compatible HTTP mode)
//! - Bounded per-IP token-bucket rate limiter (for public anonymous `developers.sap.com/mcp/abap`)

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, header};

/// Maximum HTTP request body size accepted by the MCP server (512 KiB — 2x workspace source cap).
pub const MAX_MCP_BODY_BYTES: usize = 512 * 1024;

/// Maximum distinct IP buckets kept in memory before evicting stale/oldest entries.
pub const MAX_RATE_BUCKETS: usize = 10_000;

/// Constant-time string comparison to avoid timing leaks on local bearer tokens.
#[must_use]
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let max_len = ab.len().max(bb.len());
    let mut diff = ab.len() ^ bb.len();
    for i in 0..max_len {
        let x = ab.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

/// Validate `Authorization: Bearer <token>` against an expected secret.
#[must_use]
pub fn verify_bearer_token(headers: &HeaderMap, expected: &str) -> bool {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(provided) = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
    else {
        return false;
    };
    constant_time_eq(provided.trim(), expected)
}

/// Extract a client key for rate limiting.
///
/// - When `trust_proxy` is `true`, uses the **rightmost** non-empty IP from `X-Forwarded-For`
///   (the hop appended by the trusted reverse proxy / Cloud Foundry gorouter, preventing client
///   spoofing of leftmost entries), falling back to `peer_ip`.
/// - When `trust_proxy` is `false`, ignores `X-Forwarded-For` completely and keys strictly on the
///   real socket `peer_ip` (`ConnectInfo<SocketAddr>`).
#[must_use]
pub fn extract_client_key(headers: &HeaderMap, peer_ip: Option<&str>, trust_proxy: bool) -> String {
    if trust_proxy
        && let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(rightmost) = xff.rsplit(',').map(str::trim).find(|seg| !seg.is_empty())
    {
        return rightmost.to_owned();
    }
    peer_ip
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("direct")
        .to_owned()
}

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Simple, lock-bounded per-IP token bucket limiter (0 RPM disables rate limiting).
pub struct RateLimiter {
    rpm: u32,
    burst: f64,
    max_buckets: usize,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl RateLimiter {
    #[must_use]
    pub fn new(rpm: u32) -> Self {
        Self::with_max_buckets(rpm, MAX_RATE_BUCKETS)
    }

    /// Construct a rate limiter with an explicit bucket-map capacity (useful for testing eviction).
    #[must_use]
    pub fn with_max_buckets(rpm: u32, max_buckets: usize) -> Self {
        let burst = f64::from(rpm.max(1)).min(30.0).max(f64::from(rpm) / 2.0);
        Self {
            rpm,
            burst,
            max_buckets: max_buckets.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `Ok(())` when allowed, or `Err(retry_after_secs)` when throttled.
    pub fn check(&self, key: &str) -> Result<(), u64> {
        if self.rpm == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let refill_per_sec = f64::from(self.rpm) / 60.0;
        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if map.len() >= self.max_buckets && !map.contains_key(key) {
            let stale_cutoff = Duration::from_secs(300);
            map.retain(|_, b| now.duration_since(b.last_refill) < stale_cutoff);
            if map.len() >= self.max_buckets {
                // Evict the oldest buckets by `last_refill` instead of clearing the whole map,
                // so active/recently throttled callers cannot reset their quota via IP flooding.
                let overflow = map.len() - self.max_buckets + 1;
                let evict_count = overflow.max((self.max_buckets / 10).max(1)).min(map.len());
                let mut oldest: Vec<(String, Instant)> = map
                    .iter()
                    .map(|(k, b)| (k.clone(), b.last_refill))
                    .collect();
                oldest.sort_by_key(|(_, ts)| *ts);
                for (old_key, _) in oldest.into_iter().take(evict_count) {
                    map.remove(&old_key);
                }
            }
        }

        let bucket = map.entry(key.to_owned()).or_insert_with(|| Bucket {
            tokens: self.burst,
            last_refill: now,
        });
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * refill_per_sec).min(self.burst);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            let wait = ((1.0 - bucket.tokens) / refill_per_sec).ceil().max(1.0) as u64;
            Err(wait)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn extract_client_key_ignores_xff_unless_trust_proxy_enabled() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.7, 203.0.113.42"),
        );

        // Direct mode (trust_proxy = false) ignores spoofed XFF and uses real peer IP.
        assert_eq!(
            extract_client_key(&headers, Some("10.0.0.5"), false),
            "10.0.0.5"
        );
        // Proxy mode (trust_proxy = true) uses rightmost hop appended by trusted proxy.
        assert_eq!(
            extract_client_key(&headers, Some("10.0.0.5"), true),
            "203.0.113.42"
        );
        // Proxy mode falls back to peer_ip when XFF is absent.
        assert_eq!(
            extract_client_key(&HeaderMap::new(), Some("10.0.0.5"), true),
            "10.0.0.5"
        );
    }

    #[test]
    fn rate_limiter_evicts_oldest_buckets_instead_of_clearing_all() {
        let limiter = RateLimiter::with_max_buckets(2, 4);
        // Create 3 older buckets first
        assert!(limiter.check("10.0.0.1").is_ok());
        assert!(limiter.check("10.0.0.2").is_ok());
        assert!(limiter.check("10.0.0.3").is_ok());
        // Exhaust newest bucket `10.0.0.99` (burst=2)
        assert!(limiter.check("10.0.0.99").is_ok());
        assert!(limiter.check("10.0.0.99").is_ok());
        assert!(limiter.check("10.0.0.99").is_err());

        // Trigger bucket capacity eviction with a new IP — oldest bucket(s) evicted,
        // NOT the whole map, so `10.0.0.99` remains throttled!
        assert!(limiter.check("10.0.0.100").is_ok());
        assert!(
            limiter.check("10.0.0.99").is_err(),
            "newest throttled caller must stay rate-limited after capacity eviction"
        );
    }
}
