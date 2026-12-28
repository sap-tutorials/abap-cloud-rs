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

/// Maximum distinct IP buckets kept in memory before evicting stale entries.
const MAX_TRACKED_IPS: usize = 10_000;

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

/// Extract a client key for rate limiting (`X-Forwarded-For` leftmost IP or fallback).
#[must_use]
pub fn extract_client_key(headers: &HeaderMap, peer_ip: Option<&str>) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff.split(',').next().map(str::trim)
        && !first.is_empty()
    {
        return first.to_owned();
    }
    peer_ip.unwrap_or("unknown").to_owned()
}

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Simple, lock-bounded per-IP token bucket limiter (0 RPM disables rate limiting).
pub struct RateLimiter {
    rpm: u32,
    burst: f64,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl RateLimiter {
    #[must_use]
    pub fn new(rpm: u32) -> Self {
        let burst = f64::from(rpm.max(1)).min(30.0).max(f64::from(rpm) / 2.0);
        Self {
            rpm,
            burst,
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

        if map.len() >= MAX_TRACKED_IPS && !map.contains_key(key) {
            let stale_cutoff = Duration::from_secs(300);
            map.retain(|_, b| now.duration_since(b.last_refill) < stale_cutoff);
            if map.len() >= MAX_TRACKED_IPS {
                map.clear();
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
