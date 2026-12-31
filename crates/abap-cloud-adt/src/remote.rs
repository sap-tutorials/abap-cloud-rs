//! Remote CAP HTTP backend for per-user persistent ABAP Cloud ADT workspaces.
//!
//! Uses `ureq` v3 (pure-Rust `rustls` + `ring`, zero OpenSSL) with HMAC-SHA256
//! service-to-service authentication (`X-Abap-Auth-Ts` / `X-Abap-Auth-Sig`).
//! All network or upstream errors fail open with stderr diagnostics so ADT
//! sessions never crash on transient CAP outages.

use std::sync::Once;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::hmac::{
    HEADER_AUTH_SIG, HEADER_AUTH_TS, is_valid_user_id, now_unix_secs, sign_service_request,
};

/// Default write-behind debounce window in milliseconds (4 seconds).
pub const DEFAULT_DEBOUNCE_MS: u64 = 4000;

/// Default maximum concurrent in-RAM ADT sessions per authenticated user.
pub const DEFAULT_MAX_SESSIONS_PER_USER: usize = 2;

/// Default HTTP timeout for CAP workspace fetch/flush calls.
const REMOTE_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum number of retries after the initial attempt on transient `5xx` flush errors.
pub const MAX_FLUSH_5XX_RETRIES: usize = 2;

/// Backoff delays before retry attempt 1 and attempt 2 on transient `5xx` flush errors.
const FLUSH_RETRY_BACKOFF_MS: [u64; MAX_FLUSH_5XX_RETRIES] = [50, 150];

static RUSTLS_PROVIDER_INIT: Once = Once::new();

fn ensure_rustls_provider() {
    RUSTLS_PROVIDER_INIT.call_once(|| {
        // Use `ring` over `aws-lc-rs` to keep static musl builds free of C++/CMake toolchains.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Configuration for the remote CAP workspace persistence backend.
#[derive(Debug, Clone)]
pub struct RemoteCapConfig {
    pub base_url: String,
    pub api_key: String,
    pub debounce_ms: u64,
    pub max_sessions_per_user: usize,
}

impl RemoteCapConfig {
    #[must_use]
    pub fn new(base_url: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            api_key: api_key.into(),
            debounce_ms: DEFAULT_DEBOUNCE_MS,
            max_sessions_per_user: DEFAULT_MAX_SESSIONS_PER_USER,
        }
    }
}

/// Wire representation of a single AFF source file in CAP workspace storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteWorkspaceFile {
    pub name: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inactive: Option<bool>,
}

/// Optional server-side limits returned by CAP on workspace fetch.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteWorkspaceLimits {
    pub debounce_ms: Option<u64>,
    pub max_files: Option<usize>,
    pub max_bytes: Option<usize>,
}

/// Response JSON from `GET {base_url}/internal/abap-workspace/{user_id}`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteWorkspaceFetchResponse {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub exists: bool,
    pub revision: Option<i64>,
    pub files: Option<Vec<RemoteWorkspaceFile>>,
    pub limits: Option<RemoteWorkspaceLimits>,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RemoteWorkspacePutRequest<'a> {
    files: &'a [RemoteWorkspaceFile],
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_revision: Option<i64>,
    client: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoteWorkspacePutResponse {
    #[allow(dead_code)]
    #[serde(default)]
    ok: bool,
    revision: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoteConflictResponse {
    #[allow(dead_code)]
    error: Option<String>,
    current_revision: Option<i64>,
    last_client: Option<String>,
}

/// Typed error returned by [`RemoteCapBackend::fetch_workspace`].
///
/// Explicitly separates a genuine empty/missing remote workspace (`HTTP 404`) from
/// transient upstream outages (`5xx`, network/TLS timeouts) so callers never silently
/// overwrite an existing remote workspace with revision `0` after a transient failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteFetchError {
    /// Genuine empty / non-existent remote workspace (`HTTP 404`).
    NotFound,
    /// Transient upstream outage (`HTTP 5xx`, timeout, or network/transport failure).
    Transient(String),
    /// Non-retryable upstream rejection (`4xx` other than `404`) or malformed response payload.
    Rejected { status: u16, message: String },
}

impl std::fmt::Display for RemoteFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "remote workspace not found (HTTP 404)"),
            Self::Transient(msg) => write!(f, "transient remote fetch error: {msg}"),
            Self::Rejected { status, message } => {
                if message.is_empty() {
                    write!(f, "HTTP {status}")
                } else {
                    write!(f, "HTTP {status}: {message}")
                }
            }
        }
    }
}

/// Typed error returned by [`RemoteCapBackend::put_workspace`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteFlushError {
    /// Optimistic-concurrency revision conflict (`HTTP 409`); carries `currentRevision`.
    Conflict(i64),
    /// Upstream rejected the payload (`413`, `429`, `503`, etc.).
    Rejected { status: u16, message: String },
    /// Network, TLS, or JSON serialization/deserialization error.
    Transport(String),
}

impl std::fmt::Display for RemoteFlushError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict(rev) => write!(f, "revision conflict (currentRevision={rev})"),
            Self::Rejected { status, message } => {
                if message.is_empty() {
                    write!(f, "HTTP {status}")
                } else {
                    write!(f, "HTTP {status}: {message}")
                }
            }
            Self::Transport(msg) => write!(f, "transport error: {msg}"),
        }
    }
}

/// Blocking HTTP client for the CAP internal ABAP workspace persistence API.
pub struct RemoteCapBackend {
    config: RemoteCapConfig,
    base_url_trimmed: String,
    agent: ureq::Agent,
}

impl RemoteCapBackend {
    #[must_use]
    pub fn new(config: RemoteCapConfig) -> Self {
        ensure_rustls_provider();
        let base_url_trimmed = config.base_url.trim_end_matches('/').to_owned();
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .timeout_global(Some(REMOTE_HTTP_TIMEOUT))
                .http_status_as_error(false)
                .build(),
        );
        Self {
            config,
            base_url_trimmed,
            agent,
        }
    }

    #[must_use]
    pub fn config(&self) -> &RemoteCapConfig {
        &self.config
    }

    #[must_use]
    pub fn api_key(&self) -> &str {
        &self.config.api_key
    }

    #[must_use]
    pub fn debounce_duration(&self) -> Duration {
        Duration::from_millis(self.config.debounce_ms)
    }

    #[must_use]
    pub fn max_sessions_per_user(&self) -> usize {
        self.config.max_sessions_per_user.max(1)
    }

    /// Fetch a user's persisted workspace from CAP (`GET /internal/abap-workspace/{user_id}`).
    pub fn fetch_workspace(
        &self,
        user_id: &str,
    ) -> Result<RemoteWorkspaceFetchResponse, RemoteFetchError> {
        if !is_valid_user_id(user_id) {
            return Err(RemoteFetchError::Rejected {
                status: 400,
                message: format!("invalid user_id `{user_id}`"),
            });
        }
        let url = format!(
            "{}/internal/abap-workspace/{user_id}",
            self.base_url_trimmed
        );
        let pathname = extract_url_pathname(&url);
        let ts = now_unix_secs();
        let sig = sign_service_request(&self.config.api_key, "GET", pathname, ts, b"");

        let response = self
            .agent
            .get(&url)
            .header("Accept", "application/json")
            .header(HEADER_AUTH_TS, &ts.to_string())
            .header(HEADER_AUTH_SIG, &sig)
            .call()
            .map_err(|e| RemoteFetchError::Transient(format!("GET {url} failed: {e}")))?;

        let status = response.status().as_u16();
        let body = response.into_body().read_to_string().map_err(|e| {
            RemoteFetchError::Transient(format!("failed to read GET {url} body: {e}"))
        })?;

        if status == 404 {
            return Err(RemoteFetchError::NotFound);
        }
        if (500..=599).contains(&status) {
            return Err(RemoteFetchError::Transient(format!(
                "GET {url} returned HTTP {status}: {}",
                body.trim()
            )));
        }
        if !(200..300).contains(&status) {
            return Err(RemoteFetchError::Rejected {
                status,
                message: body.trim().to_owned(),
            });
        }

        serde_json::from_str::<RemoteWorkspaceFetchResponse>(&body).map_err(|e| {
            RemoteFetchError::Rejected {
                status,
                message: format!("invalid JSON from GET {url}: {e}"),
            }
        })
    }

    /// Persist a user's workspace snapshot to CAP (`PUT /internal/abap-workspace/{user_id}`).
    ///
    /// Automatically retries transient `5xx` responses up to [`MAX_FLUSH_5XX_RETRIES`] times
    /// with brief backoff. Never retries `409 Conflict` or `4xx` client rejections.
    pub fn put_workspace(
        &self,
        user_id: &str,
        files: &[RemoteWorkspaceFile],
        expected_revision: Option<i64>,
    ) -> Result<i64, RemoteFlushError> {
        if !is_valid_user_id(user_id) {
            return Err(RemoteFlushError::Transport(format!(
                "invalid user_id `{user_id}`"
            )));
        }
        let url = format!(
            "{}/internal/abap-workspace/{user_id}",
            self.base_url_trimmed
        );
        let pathname = extract_url_pathname(&url);
        let payload = RemoteWorkspacePutRequest {
            files,
            expected_revision,
            client: "adt-vscode",
        };
        let raw_body = serde_json::to_string(&payload)
            .map_err(|e| RemoteFlushError::Transport(format!("JSON serialize failed: {e}")))?;

        let max_attempts = MAX_FLUSH_5XX_RETRIES + 1;
        for attempt in 0..max_attempts {
            let ts = now_unix_secs();
            let sig = sign_service_request(
                &self.config.api_key,
                "PUT",
                pathname,
                ts,
                raw_body.as_bytes(),
            );

            let response = match self
                .agent
                .put(&url)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .header(HEADER_AUTH_TS, &ts.to_string())
                .header(HEADER_AUTH_SIG, &sig)
                .send(raw_body.as_str())
            {
                Ok(resp) => resp,
                Err(e) => {
                    return Err(RemoteFlushError::Transport(format!(
                        "PUT {url} failed: {e}"
                    )));
                }
            };

            let status = response.status().as_u16();
            let resp_body = response.into_body().read_to_string().map_err(|e| {
                RemoteFlushError::Transport(format!("read PUT {url} body failed: {e}"))
            })?;

            if status == 200 {
                let parsed: RemoteWorkspacePutResponse =
                    serde_json::from_str(&resp_body).map_err(|e| {
                        RemoteFlushError::Transport(format!("invalid JSON from PUT {url}: {e}"))
                    })?;
                return Ok(parsed.revision);
            }

            if status == 409 {
                let parsed = serde_json::from_str::<RemoteConflictResponse>(&resp_body).ok();
                let current_rev = parsed
                    .as_ref()
                    .and_then(|c| c.current_revision)
                    .unwrap_or(-1);
                let last_client = parsed
                    .and_then(|c| c.last_client)
                    .unwrap_or_else(|| "unknown".to_owned());
                eprintln!(
                    "[abap-cloud-adt] CAP workspace revision conflict (409) for user {user_id}: expectedRevision={expected_revision:?}, currentRevision={current_rev}, lastClient={last_client}"
                );
                return Err(RemoteFlushError::Conflict(current_rev));
            }

            let trimmed = resp_body.trim().to_owned();
            if (500..=599).contains(&status)
                && let Some(&delay_ms) = FLUSH_RETRY_BACKOFF_MS.get(attempt)
            {
                eprintln!(
                    "[abap-cloud-adt] CAP workspace PUT transient HTTP {status} for user {user_id} (attempt {}/{max_attempts}); retrying in {delay_ms}ms: {trimmed}",
                    attempt + 1
                );
                std::thread::sleep(Duration::from_millis(delay_ms));
                continue;
            }

            eprintln!(
                "[abap-cloud-adt] CAP workspace PUT failed for user {user_id} (HTTP {status}, attempt {}/{max_attempts}): {trimmed}",
                attempt + 1
            );
            return Err(RemoteFlushError::Rejected {
                status,
                message: trimmed,
            });
        }

        unreachable!("flush retry loop always returns on final attempt")
    }
}

/// Extract the pathname portion (without query string or fragment) from an HTTP(S) URL.
#[must_use]
fn extract_url_pathname(url: &str) -> &str {
    let after_scheme = url.find("://").map_or(url, |idx| &url[idx + 3..]);
    let path_and_more = after_scheme
        .find('/')
        .map_or("/", |idx| &after_scheme[idx..]);
    let without_frag = path_and_more
        .split_once('#')
        .map_or(path_and_more, |(p, _)| p);
    without_frag
        .split_once('?')
        .map_or(without_frag, |(p, _)| p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_url_pathname_handles_root_prefix_and_query() {
        assert_eq!(
            extract_url_pathname("https://cap.example.com/internal/abap-workspace/u1"),
            "/internal/abap-workspace/u1"
        );
        assert_eq!(
            extract_url_pathname("http://127.0.0.1:4004/prefix/internal/abap-workspace/u1?x=1#f"),
            "/prefix/internal/abap-workspace/u1"
        );
    }
}
