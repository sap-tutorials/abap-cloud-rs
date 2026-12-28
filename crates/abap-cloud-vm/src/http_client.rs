//! SAP BTP ABAP Cloud Outbound HTTP Client runtime:
//! - `CL_HTTP_DESTINATION_PROVIDER` (`create_by_url`, `create_by_cloud_destination`)
//! - `CL_WEB_HTTP_CLIENT_MANAGER` (`create_by_http_destination`)
//! - `IF_WEB_HTTP_CLIENT` (`get_http_request`, `execute`, `close`, HTTP method constants)
//!
//! Supports three execution modes:
//! 1. Cached / stubbed responses (`RuntimeContext.outbound_responses`) for deterministic tests & WASM.
//! 2. Async effect replay (`RuntimeContext.allow_async_http_replay = true`) for Node.js/CAP `invokeAsync`
//!    (halts cleanly with `pending_http_request`, host executes native `fetch` / `cds.connect.to`, and replays).
//! 3. Pluggable native `OutboundHttpTransport` (used by `abap-cloud-serve --allow-outbound`).

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_hir::{HirCallArg, SourceLoc};
use abap_cloud_value::{AbapValue, HeapId};
use serde::{Deserialize, Serialize};

use crate::vm::{Vm, VmSignal};

/// Outbound HTTP request emitted by `IF_WEB_HTTP_CLIENT->EXECUTE(...)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundHttpRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub body: String,
    /// Optional BTP / CAP destination name when created via `create_by_cloud_destination`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
}

/// Outbound HTTP response returned to `IF_WEB_HTTP_CLIENT->EXECUTE(...)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundHttpResponse {
    pub status: u16,
    #[serde(default = "default_ok_reason")]
    pub reason: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub body: String,
}

fn default_ok_reason() -> String {
    "OK".into()
}

/// Pluggable host transport for native outbound HTTP execution (e.g. in `abap-cloud-serve`).
pub trait OutboundHttpTransport {
    fn execute(&mut self, req: &OutboundHttpRequest) -> Result<OutboundHttpResponse, String>;
}

/// Build the canonical cache key (`"GET https://..."`) used for `outbound_responses`.
#[must_use]
pub fn outbound_cache_key(method: &str, url: &str) -> String {
    format!("{} {}", method.trim().to_ascii_uppercase(), url.trim())
}

fn join_url(base: &str, uri_path: &str, query: &str) -> String {
    let mut url = base.trim().to_string();
    let p = uri_path.trim();
    if !p.is_empty() && p != "/" {
        if url.ends_with('/') && p.starts_with('/') {
            url.pop();
        } else if !url.is_empty() && !url.ends_with('/') && !p.starts_with('/') {
            url.push('/');
        }
        url.push_str(p);
    }
    let q = query.trim().trim_start_matches('?');
    if !q.is_empty() {
        if url.contains('?') {
            url.push('&');
        } else {
            url.push('?');
        }
        url.push_str(q);
    }
    url
}

impl Vm<'_> {
    pub(crate) fn try_eval_http_client_static_member(member_up: &str) -> Option<AbapValue> {
        let val = match member_up {
            "GET" => "GET",
            "POST" => "POST",
            "PUT" => "PUT",
            "PATCH" => "PATCH",
            "DELETE" => "DELETE",
            "HEAD" => "HEAD",
            "OPTIONS" => "OPTIONS",
            _ => return None,
        };
        Some(AbapValue::Str(Rc::from(val)))
    }

    pub(crate) fn invoke_http_destination_provider(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        match m_up {
            "CREATE_BY_URL" => {
                let mut url = String::new();
                for a in args {
                    if a.name
                        .as_deref()
                        .is_none_or(|n| matches!(n, "I_URL" | "URL"))
                    {
                        url = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    }
                }
                if url.trim().is_empty() {
                    return Err(self.raise_system_exception(
                        "CX_HTTP_DEST_PROVIDER_ERROR",
                        "HTTP destination URL cannot be empty",
                        loc,
                    ));
                }
                let mut attrs = HashMap::new();
                attrs.insert("__URL".into(), AbapValue::Str(Rc::from(url)));
                attrs.insert("__DEST".into(), AbapValue::Str(Rc::from("")));
                let id = self.alloc_stdlib_object("IF_HTTP_DESTINATION", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "IF_HTTP_DESTINATION".into(),
                    target: Some(id),
                })
            }
            "CREATE_BY_CLOUD_DESTINATION" | "CREATE_BY_COMM_ARRANGEMENT" => {
                let mut name = String::new();
                for a in args {
                    if a.name.as_deref().is_none_or(|n| {
                        matches!(n, "I_NAME" | "NAME" | "I_DESTINATION" | "I_SERVICE_ID")
                    }) {
                        name = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    }
                }
                let dest_key = name.trim().to_string();
                let resolved_url = self
                    .destinations
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(&dest_key))
                    .map(|(_, v)| v.clone())
                    .unwrap_or_else(|| format!("destination://{dest_key}"));

                let mut attrs = HashMap::new();
                attrs.insert("__URL".into(), AbapValue::Str(Rc::from(resolved_url)));
                attrs.insert("__DEST".into(), AbapValue::Str(Rc::from(dest_key)));
                let id = self.alloc_stdlib_object("IF_HTTP_DESTINATION", attrs);
                Ok(AbapValue::ObjRef {
                    class_name: "IF_HTTP_DESTINATION".into(),
                    target: Some(id),
                })
            }
            _ => Err(self.raise_system_exception(
                "CX_HTTP_DEST_PROVIDER_ERROR",
                format!("Unsupported CL_HTTP_DESTINATION_PROVIDER method `{m_up}`"),
                loc,
            )),
        }
    }

    pub(crate) fn invoke_http_client_manager(
        &mut self,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        if m_up != "CREATE_BY_HTTP_DESTINATION" {
            return Err(self.raise_system_exception(
                "CX_WEB_HTTP_CLIENT_ERROR",
                format!("Unsupported CL_WEB_HTTP_CLIENT_MANAGER method `{m_up}`"),
                loc,
            ));
        }

        let mut base_url = String::new();
        let mut dest_name = String::new();
        for a in args {
            if a.name
                .as_deref()
                .is_none_or(|n| matches!(n, "I_DESTINATION" | "DESTINATION"))
            {
                let v = self.eval_expr(&a.expr, None, loc)?;
                if let AbapValue::ObjRef {
                    target: Some(dest_id),
                    ..
                } = v
                {
                    base_url = self
                        .get_stdlib_attr(dest_id, "__URL")
                        .map_or_else(String::new, |x| x.to_abap_string());
                    dest_name = self
                        .get_stdlib_attr(dest_id, "__DEST")
                        .map_or_else(String::new, |x| x.to_abap_string());
                } else {
                    base_url = v.to_abap_string();
                }
            }
        }

        // Pre-allocate mutable `IF_WEB_HTTP_REQUEST` owned by this client
        let mut req_attrs = HashMap::new();
        req_attrs.insert("__METHOD".into(), AbapValue::Str(Rc::from("GET")));
        req_attrs.insert("__PATH".into(), AbapValue::Str(Rc::from("")));
        req_attrs.insert("__QUERY_RAW".into(), AbapValue::Str(Rc::from("")));
        req_attrs.insert("__BODY".into(), AbapValue::Str(Rc::from("")));
        req_attrs.insert("__HEADERS".into(), AbapValue::Str(Rc::from("{}")));
        req_attrs.insert("__QUERY".into(), AbapValue::Str(Rc::from("{}")));
        let req_id = self.alloc_stdlib_object("IF_WEB_HTTP_REQUEST", req_attrs);

        let mut client_attrs = HashMap::new();
        client_attrs.insert("__BASE_URL".into(), AbapValue::Str(Rc::from(base_url)));
        client_attrs.insert("__DEST".into(), AbapValue::Str(Rc::from(dest_name)));
        client_attrs.insert("__REQ_ID".into(), AbapValue::Int8(req_id as i64));
        let client_id = self.alloc_stdlib_object("IF_WEB_HTTP_CLIENT", client_attrs);

        Ok(AbapValue::ObjRef {
            class_name: "IF_WEB_HTTP_CLIENT".into(),
            target: Some(client_id),
        })
    }

    pub(crate) fn invoke_http_client(
        &mut self,
        me_id: Option<HeapId>,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let Some(client_id) = me_id else {
            return Ok(AbapValue::Int4(0));
        };
        let clean = m_up.rsplit('~').next().unwrap_or(m_up);
        match clean {
            "GET_HTTP_REQUEST" => {
                let req_id = self
                    .get_stdlib_attr(client_id, "__REQ_ID")
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0) as HeapId;
                Ok(AbapValue::ObjRef {
                    class_name: "IF_WEB_HTTP_REQUEST".into(),
                    target: Some(req_id),
                })
            }
            "CLOSE" => Ok(AbapValue::Int4(0)),
            "EXECUTE" => {
                let mut method = String::from("GET");
                for a in args {
                    if a.name
                        .as_deref()
                        .is_none_or(|n| matches!(n, "I_METHOD" | "METHOD"))
                    {
                        let m = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                        if !m.trim().is_empty() {
                            method = m.trim().to_ascii_uppercase();
                        }
                    }
                }

                let base_url = self
                    .get_stdlib_attr(client_id, "__BASE_URL")
                    .map_or_else(String::new, |v| v.to_abap_string());
                let dest_raw = self
                    .get_stdlib_attr(client_id, "__DEST")
                    .map_or_else(String::new, |v| v.to_abap_string());
                let req_id = self
                    .get_stdlib_attr(client_id, "__REQ_ID")
                    .and_then(|v| v.to_i64().ok())
                    .unwrap_or(0) as HeapId;

                let uri_path = self
                    .get_stdlib_attr(req_id, "__PATH")
                    .map_or_else(String::new, |v| v.to_abap_string());
                let query_raw = self
                    .get_stdlib_attr(req_id, "__QUERY_RAW")
                    .map_or_else(String::new, |v| v.to_abap_string());
                let body = self
                    .get_stdlib_attr(req_id, "__BODY")
                    .map_or_else(String::new, |v| v.to_abap_string());
                let headers: HashMap<String, String> = self
                    .get_stdlib_attr(req_id, "__HEADERS")
                    .and_then(|v| serde_json::from_str(&v.to_abap_string()).ok())
                    .unwrap_or_default();

                let full_url = join_url(&base_url, &uri_path, &query_raw);
                let out_req = OutboundHttpRequest {
                    method: method.clone(),
                    url: full_url.clone(),
                    headers,
                    body,
                    destination: if dest_raw.is_empty() {
                        None
                    } else {
                        Some(dest_raw.clone())
                    },
                };

                let resp = self.dispatch_outbound_http(&out_req, loc)?;
                let resp_hdrs =
                    serde_json::to_string(&resp.headers).unwrap_or_else(|_| "{}".into());
                let mut resp_attrs = HashMap::new();
                resp_attrs.insert("__STATUS".into(), AbapValue::Int4(i32::from(resp.status)));
                resp_attrs.insert("__REASON".into(), AbapValue::Str(Rc::from(resp.reason)));
                resp_attrs.insert("__BODY".into(), AbapValue::Str(Rc::from(resp.body)));
                resp_attrs.insert("__HEADERS".into(), AbapValue::Str(Rc::from(resp_hdrs)));
                let resp_id = self.alloc_stdlib_object("IF_WEB_HTTP_RESPONSE", resp_attrs);

                Ok(AbapValue::ObjRef {
                    class_name: "IF_WEB_HTTP_RESPONSE".into(),
                    target: Some(resp_id),
                })
            }
            _ => Err(self.raise_system_exception(
                "CX_WEB_HTTP_CLIENT_ERROR",
                format!("Unsupported IF_WEB_HTTP_CLIENT method `{clean}`"),
                loc,
            )),
        }
    }

    fn dispatch_outbound_http(
        &mut self,
        req: &OutboundHttpRequest,
        loc: &SourceLoc,
    ) -> Result<OutboundHttpResponse, VmSignal> {
        // 1. Check cached / stubbed responses (`"METHOD URL"`, `"URL"`, or `"DEST:<NAME>"`)
        let exact_key = outbound_cache_key(&req.method, &req.url);
        if let Some(hit) = self.outbound_responses.get(&exact_key).cloned() {
            return Ok(hit);
        }
        if let Some(hit) = self.outbound_responses.get(&req.url).cloned() {
            return Ok(hit);
        }
        if let Some(dest) = &req.destination {
            let dk = format!("DEST:{}", dest.to_ascii_uppercase());
            if let Some(hit) = self.outbound_responses.get(&dk).cloned() {
                return Ok(hit);
            }
        }

        // 2. If native host transport is attached (e.g. `abap-cloud-serve --allow-outbound`), execute live!
        if let Some(mut transport) = self.outbound_transport.take() {
            let res = transport.execute(req);
            self.outbound_transport = Some(transport);
            return match res {
                Ok(resp) => Ok(resp),
                Err(msg) => Err(self.raise_system_exception("CX_WEB_HTTP_CLIENT_ERROR", msg, loc)),
            };
        }

        // 3. If async replay is enabled (Node.js / CAP `invokeAsync`), yield the pending HTTP request cleanly!
        if self.allow_async_http_replay {
            self.pending_http_request = Some(req.clone());
            return Err(self.raise_system_exception(
                "CX_ABAP_HTTP_PENDING_REPLAY",
                format!(
                    "Awaiting host HTTP execution for {} {}",
                    req.method, req.url
                ),
                loc,
            ));
        }

        // 4. Default sandbox posture: block unconfigured outbound egress cleanly.
        Err(self.raise_system_exception(
            "CX_WEB_HTTP_CLIENT_ERROR",
            format!(
                "Outbound HTTP call `{} {}` blocked: no stubbed response, async replay, or --allow-outbound host configured.",
                req.method, req.url
            ),
            loc,
        ))
    }
}
