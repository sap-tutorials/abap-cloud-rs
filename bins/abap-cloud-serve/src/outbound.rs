//! Zero-dependency pure-Rust allowlisted HTTP/1.1 outbound transport for `abap-cloud-serve`.
//!
//! Enforces explicit host allowlisting (`--allow-outbound <host>`) before opening any TCP socket.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use abap_cloud_vm::{OutboundHttpRequest, OutboundHttpResponse, OutboundHttpTransport};

const MAX_OUTBOUND_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct AllowlistedTcpHttpTransport {
    allowed_hosts: Vec<String>,
    timeout: Duration,
}

impl AllowlistedTcpHttpTransport {
    #[must_use]
    pub fn new(allowed_hosts: Vec<String>) -> Self {
        Self {
            allowed_hosts,
            timeout: Duration::from_secs(10),
        }
    }

    fn is_host_allowed(&self, host: &str) -> bool {
        let host_low = host.to_ascii_lowercase();
        self.allowed_hosts.iter().any(|allowed| {
            let a = allowed.trim().to_ascii_lowercase();
            a == "*" || a == host_low || host_low.ends_with(&format!(".{a}"))
        })
    }
}

impl OutboundHttpTransport for AllowlistedTcpHttpTransport {
    fn execute(&mut self, req: &OutboundHttpRequest) -> Result<OutboundHttpResponse, String> {
        #[cfg(feature = "tls-outbound")]
        if req.url.trim().starts_with("https://") {
            let host = extract_host_from_https(&req.url)?;
            if !self.is_host_allowed(&host) {
                return Err(format!(
                    "Outbound HTTPS host `{host}` is not in --allow-outbound allowlist"
                ));
            }
            return execute_with_ureq(req, self.timeout);
        }

        let parsed = parse_http_url(&req.url)?;
        if !self.is_host_allowed(&parsed.host) {
            return Err(format!(
                "Outbound HTTP host `{}` is not in --allow-outbound allowlist",
                parsed.host
            ));
        }

        let addr = format!("{}:{}", parsed.host, parsed.port);
        let mut stream =
            TcpStream::connect(&addr).map_err(|e| format!("Failed to connect to `{addr}`: {e}"))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let body_bytes = req.body.as_bytes();
        let mut wire = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            req.method.to_ascii_uppercase(),
            parsed.path_and_query,
            parsed.host_header
        );
        for (k, v) in &req.headers {
            if k.eq_ignore_ascii_case("host")
                || k.eq_ignore_ascii_case("connection")
                || k.eq_ignore_ascii_case("content-length")
            {
                continue;
            }
            let ck = k.replace(['\r', '\n'], "");
            let cv = v.replace(['\r', '\n'], "");
            wire.push_str(&format!("{ck}: {cv}\r\n"));
        }
        if !body_bytes.is_empty() {
            wire.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        wire.push_str("\r\n");

        stream
            .write_all(wire.as_bytes())
            .and_then(|()| stream.write_all(body_bytes))
            .and_then(|()| stream.flush())
            .map_err(|e| format!("Failed to write HTTP request to `{addr}`: {e}"))?;

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .map_err(|e| format!("Failed to read HTTP status from `{addr}`: {e}"))?;
        let mut parts = status_line.trim_end_matches(['\r', '\n']).splitn(3, ' ');
        let _http_ver = parts.next();
        let status: u16 = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("Malformed HTTP status line: `{status_line}`"))?;
        let reason = parts.next().unwrap_or("OK").to_string();

        let mut headers = HashMap::new();
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("Failed to read HTTP headers: {e}"))?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_string(), v.trim().to_string());
            }
        }

        let mut body_buf = Vec::new();
        reader
            .take(MAX_OUTBOUND_RESPONSE_BYTES as u64)
            .read_to_end(&mut body_buf)
            .map_err(|e| format!("Failed to read HTTP response body: {e}"))?;

        Ok(OutboundHttpResponse {
            status,
            reason,
            headers,
            body: String::from_utf8_lossy(&body_buf).into_owned(),
        })
    }
}

struct ParsedHttpUrl {
    host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
}

fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl, String> {
    let trimmed = raw.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if trimmed.starts_with("https://") {
        return Err(
            "Native abap-cloud-serve TCP transport supports http:// URLs; use Node.js/CAP invokeAsync (native fetch) for TLS https:// destinations.".into(),
        );
    } else {
        return Err(format!("Unsupported URL scheme in `{trimmed}`"));
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) if !h.contains(']') => {
            let port = p_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port in `{trimmed}`"))?;
            (h.to_string(), port)
        }
        _ => (authority.to_string(), 80),
    };
    if host.is_empty() {
        return Err(format!("Missing host in `{trimmed}`"));
    }
    Ok(ParsedHttpUrl {
        host,
        port,
        host_header: authority.to_string(),
        path_and_query,
    })
}

#[cfg(feature = "tls-outbound")]
fn extract_host_from_https(raw: &str) -> Result<String, String> {
    let rest = raw
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| format!("Expected https:// URL, got `{raw}`"))?;
    let authority = rest.split('/').next().unwrap_or(rest);
    let host = match authority.rsplit_once(':') {
        Some((h, _)) if !h.contains(']') => h,
        _ => authority,
    };
    if host.is_empty() {
        return Err(format!("Missing host in `{raw}`"));
    }
    Ok(host.to_string())
}

#[cfg(feature = "tls-outbound")]
fn execute_with_ureq(
    req: &OutboundHttpRequest,
    timeout: Duration,
) -> Result<OutboundHttpResponse, String> {
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .build(),
    );
    let method = req.method.to_ascii_uppercase();
    let response = match method.as_str() {
        "POST" => {
            let mut b = agent.post(&req.url);
            for (k, v) in &req.headers {
                b = b.header(k.as_str(), v.as_str());
            }
            b.send(req.body.as_str())
        }
        "PUT" => {
            let mut b = agent.put(&req.url);
            for (k, v) in &req.headers {
                b = b.header(k.as_str(), v.as_str());
            }
            b.send(req.body.as_str())
        }
        "PATCH" => {
            let mut b = agent.patch(&req.url);
            for (k, v) in &req.headers {
                b = b.header(k.as_str(), v.as_str());
            }
            b.send(req.body.as_str())
        }
        "DELETE" => {
            let mut b = agent.delete(&req.url);
            for (k, v) in &req.headers {
                b = b.header(k.as_str(), v.as_str());
            }
            b.call()
        }
        "HEAD" => {
            let mut b = agent.head(&req.url);
            for (k, v) in &req.headers {
                b = b.header(k.as_str(), v.as_str());
            }
            b.call()
        }
        _ => {
            let mut b = agent.get(&req.url);
            for (k, v) in &req.headers {
                b = b.header(k.as_str(), v.as_str());
            }
            b.call()
        }
    }
    .map_err(|e| format!("HTTPS outbound call failed: {e}"))?;

    let status = response.status().as_u16();
    let reason = response
        .status()
        .canonical_reason()
        .unwrap_or("OK")
        .to_string();
    let mut headers = HashMap::new();
    for (k, v) in response.headers() {
        if let Ok(vs) = v.to_str() {
            headers.insert(k.to_string(), vs.to_string());
        }
    }
    let body = response
        .into_body()
        .read_to_string()
        .map_err(|e| format!("Failed reading HTTPS response body: {e}"))?;
    Ok(OutboundHttpResponse {
        status,
        reason,
        headers,
        body,
    })
}
