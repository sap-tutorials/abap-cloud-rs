//! SAP ABAP Cloud `IF_HTTP_SERVICE_EXTENSION` runtime (`IF_WEB_HTTP_REQUEST` & `IF_WEB_HTTP_RESPONSE`).

use std::collections::HashMap;
use std::rc::Rc;

use abap_cloud_hir::{HirCallArg, HirExpr, SourceLoc};
use abap_cloud_value::{
    AbapType, AbapValue, HeapId, ItabData, StructField, StructType, StructValue, TableKind,
    TableType,
};
use serde::{Deserialize, Serialize};

use crate::console::MemoryConsole;
use crate::http_client::OutboundHttpRequest;
use crate::rap_exec::RapRaisedEvent;
use crate::script::{JsonKeyMode, TableDelta};
use crate::stdlib::SyState;
use crate::vm::{RuntimeError, Vm, VmSignal};

/// Incoming HTTP request passed into `IF_HTTP_SERVICE_EXTENSION~HANDLE_REQUEST`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRequestData {
    #[serde(default = "default_method")]
    pub method: String,
    #[serde(default = "default_path")]
    pub path: String,
    #[serde(default)]
    pub query: HashMap<String, String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub body: String,
}

fn default_method() -> String {
    "GET".into()
}

fn default_path() -> String {
    "/".into()
}

impl Default for HttpRequestData {
    fn default() -> Self {
        Self {
            method: default_method(),
            path: default_path(),
            query: HashMap::new(),
            headers: HashMap::new(),
            body: String::new(),
        }
    }
}

/// Outgoing HTTP response populated by `IF_WEB_HTTP_RESPONSE`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpResponseData {
    pub status: u16,
    pub reason: String,
    pub headers: HashMap<String, String>,
    pub body: String,
}

impl Default for HttpResponseData {
    fn default() -> Self {
        Self {
            status: 200,
            reason: "OK".into(),
            headers: HashMap::new(),
            body: String::new(),
        }
    }
}

/// Full result of handling an HTTP request through an ABAP Cloud `IF_HTTP_SERVICE_EXTENSION` class.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpInvokeResult {
    pub ok: bool,
    pub response: HttpResponseData,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub table_deltas: Vec<TableDelta>,
    pub console: MemoryConsole,
    pub plain_console: String,
    pub sy: SyState,
    pub fuel_used: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rap_events: Vec<RapRaisedEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_http_request: Option<OutboundHttpRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_error: Option<RuntimeError>,
}

fn name_value_table_value(map: &HashMap<String, String>) -> AbapValue {
    let row_st = Rc::new(StructType {
        name: Some("NAME_VALUE_PAIR".into()),
        fields: vec![
            StructField {
                name: "NAME".into(),
                ty: AbapType::String,
            },
            StructField {
                name: "VALUE".into(),
                ty: AbapType::String,
            },
        ],
    });
    let tab_ty = Rc::new(TableType {
        kind: TableKind::Standard,
        row_type: AbapType::Struct(Rc::clone(&row_st)),
        key_fields: vec!["NAME".into()],
        unique: false,
        secondary_keys: Vec::new(),
    });
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    let rows = keys
        .into_iter()
        .map(|k| {
            AbapValue::Struct(Box::new(StructValue {
                ty: Rc::clone(&row_st),
                fields: vec![
                    AbapValue::Str(Rc::from(k.as_str())),
                    AbapValue::Str(Rc::from(map[k].as_str())),
                ],
            }))
        })
        .collect();
    AbapValue::Table(Rc::new(ItabData::from_rows(tab_ty, rows)))
}

fn default_reason_phrase(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

impl Vm<'_> {
    /// Dispatch an HTTP request to a workspace class implementing `IF_HTTP_SERVICE_EXTENSION`.
    pub fn handle_http_request(
        &mut self,
        class_name: Option<&str>,
        req: &HttpRequestData,
        key_mode: JsonKeyMode,
    ) -> HttpInvokeResult {
        let resolved_cls = class_name
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .or_else(|| self.program.http_handler_classes().into_iter().next());

        let Some(cls_up) = resolved_cls else {
            let err = RuntimeError {
                exception_class: "CX_ABAP_HTTP_NO_HANDLER".into(),
                message: "No class implementing IF_HTTP_SERVICE_EXTENSION found in workspace."
                    .into(),
                loc: SourceLoc::synthetic("http"),
                stack_trace: Vec::new(),
            };
            return HttpInvokeResult {
                ok: false,
                response: HttpResponseData {
                    status: 500,
                    reason: "Internal Server Error".into(),
                    headers: HashMap::new(),
                    body: err.message.clone(),
                },
                table_deltas: Vec::new(),
                console: self.console.clone(),
                plain_console: self.console.plain_text(),
                sy: self.sy.clone(),
                fuel_used: self.config.max_fuel.saturating_sub(self.fuel_left),
                rap_events: self.rap_events.clone(),
                pending_http_request: None,
                runtime_error: Some(err),
            };
        };

        let loc = SourceLoc::synthetic(&cls_up);
        let track_only_extra = !self.program.extra_tables.is_empty();
        let before_snap = self.snapshot_tables(track_only_extra);

        let headers_json = serde_json::to_string(&req.headers).unwrap_or_else(|_| "{}".into());
        let query_json = serde_json::to_string(&req.query).unwrap_or_else(|_| "{}".into());

        let mut req_attrs = HashMap::new();
        req_attrs.insert(
            "__METHOD".into(),
            AbapValue::Str(Rc::from(req.method.to_ascii_uppercase())),
        );
        req_attrs.insert("__PATH".into(), AbapValue::Str(Rc::from(req.path.as_str())));
        req_attrs.insert("__BODY".into(), AbapValue::Str(Rc::from(req.body.as_str())));
        req_attrs.insert("__HEADERS".into(), AbapValue::Str(Rc::from(headers_json)));
        req_attrs.insert("__QUERY".into(), AbapValue::Str(Rc::from(query_json)));
        let req_id = self.alloc_stdlib_object("IF_WEB_HTTP_REQUEST", req_attrs);

        let mut resp_attrs = HashMap::new();
        resp_attrs.insert("__STATUS".into(), AbapValue::Int4(200));
        resp_attrs.insert("__REASON".into(), AbapValue::Str(Rc::from("OK")));
        resp_attrs.insert("__BODY".into(), AbapValue::Str(Rc::from("")));
        resp_attrs.insert("__HEADERS".into(), AbapValue::Str(Rc::from("{}")));
        let resp_id = self.alloc_stdlib_object("IF_WEB_HTTP_RESPONSE", resp_attrs);

        let run_res = (|| -> Result<(), VmSignal> {
            self.ensure_class_initialized(&cls_up, &loc)?;
            let inst_id = self.instantiate_object(&cls_up, &[], &loc)?;
            let args = vec![
                HirCallArg {
                    name: Some("REQUEST".into()),
                    expr: HirExpr::Literal(AbapValue::ObjRef {
                        class_name: "IF_WEB_HTTP_REQUEST".into(),
                        target: Some(req_id),
                    }),
                    target_place: None,
                },
                HirCallArg {
                    name: Some("RESPONSE".into()),
                    expr: HirExpr::Literal(AbapValue::ObjRef {
                        class_name: "IF_WEB_HTTP_RESPONSE".into(),
                        target: Some(resp_id),
                    }),
                    target_place: None,
                },
            ];
            let _ = self.invoke_method(
                Some(inst_id),
                &cls_up,
                "IF_HTTP_SERVICE_EXTENSION",
                "IF_HTTP_SERVICE_EXTENSION~HANDLE_REQUEST",
                &args,
                &loc,
            )?;
            Ok(())
        })();

        match run_res {
            Ok(()) => {
                let status = self
                    .get_stdlib_attr(resp_id, "__STATUS")
                    .and_then(|v| match v {
                        AbapValue::Int4(n) => u16::try_from(n).ok(),
                        _ => None,
                    })
                    .unwrap_or(200);
                let reason = self.get_stdlib_attr(resp_id, "__REASON").map_or_else(
                    || default_reason_phrase(status).into(),
                    |v| v.to_abap_string(),
                );
                let body = self
                    .get_stdlib_attr(resp_id, "__BODY")
                    .map_or_else(String::new, |v| v.to_abap_string());
                let headers: HashMap<String, String> = self
                    .get_stdlib_attr(resp_id, "__HEADERS")
                    .and_then(|v| serde_json::from_str(&v.to_abap_string()).ok())
                    .unwrap_or_default();

                let table_deltas = self.compute_table_deltas(&before_snap, key_mode);
                let plain_console = self.console.plain_text();
                HttpInvokeResult {
                    ok: true,
                    response: HttpResponseData {
                        status,
                        reason,
                        headers,
                        body,
                    },
                    table_deltas,
                    console: self.console.clone(),
                    plain_console,
                    sy: self.sy.clone(),
                    fuel_used: self.config.max_fuel.saturating_sub(self.fuel_left),
                    rap_events: self.rap_events.clone(),
                    pending_http_request: None,
                    runtime_error: None,
                }
            }
            Err(sig) => {
                let pending = self.pending_http_request.clone();
                let rerr = if pending.is_some() {
                    None
                } else {
                    Some(self.signal_to_runtime_error(sig))
                };
                let plain_console = self.console.plain_text();
                let err_body = rerr.as_ref().map_or_else(
                    || r#"{"pending":"outbound_http_replay"}"#.into(),
                    |r| {
                        serde_json::json!({
                            "error": r.exception_class,
                            "message": r.message,
                        })
                        .to_string()
                    },
                );
                HttpInvokeResult {
                    ok: false,
                    response: HttpResponseData {
                        status: if pending.is_some() { 202 } else { 500 },
                        reason: if pending.is_some() {
                            "Accepted".into()
                        } else {
                            "Internal Server Error".into()
                        },
                        headers: HashMap::from([(
                            "Content-Type".into(),
                            "application/json".into(),
                        )]),
                        body: err_body,
                    },
                    table_deltas: Vec::new(),
                    console: self.console.clone(),
                    plain_console,
                    sy: self.sy.clone(),
                    fuel_used: self.config.max_fuel.saturating_sub(self.fuel_left),
                    rap_events: self.rap_events.clone(),
                    pending_http_request: pending,
                    runtime_error: rerr,
                }
            }
        }
    }

    pub(crate) fn invoke_http_request(
        &mut self,
        me_id: Option<HeapId>,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let Some(id) = me_id else {
            return Ok(AbapValue::Str(Rc::from("")));
        };
        let clean = m_up.rsplit('~').next().unwrap_or(m_up);
        match clean {
            "GET_METHOD" => Ok(self
                .get_stdlib_attr(id, "__METHOD")
                .unwrap_or_else(|| AbapValue::Str(Rc::from("GET")))),
            "GET_URI_PATH" | "GET_PATH" => Ok(self
                .get_stdlib_attr(id, "__PATH")
                .unwrap_or_else(|| AbapValue::Str(Rc::from("/")))),
            "GET_TEXT" => Ok(self
                .get_stdlib_attr(id, "__BODY")
                .unwrap_or_else(|| AbapValue::Str(Rc::from("")))),
            "GET_BINARY" => {
                let txt = self
                    .get_stdlib_attr(id, "__BODY")
                    .map_or_else(String::new, |v| v.to_abap_string());
                Ok(AbapValue::XString(txt.into_bytes()))
            }
            "GET_HEADER_FIELD" => {
                let mut name = String::new();
                for a in args {
                    if a.name
                        .as_deref()
                        .is_none_or(|n| n == "I_NAME" || n == "NAME")
                    {
                        name = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    }
                }
                let headers: HashMap<String, String> = self
                    .get_stdlib_attr(id, "__HEADERS")
                    .and_then(|v| serde_json::from_str(&v.to_abap_string()).ok())
                    .unwrap_or_default();
                let val = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name.trim()))
                    .map_or_else(String::new, |(_, v)| v.clone());
                Ok(AbapValue::Str(Rc::from(val)))
            }
            "GET_HEADER_FIELDS" => {
                let headers: HashMap<String, String> = self
                    .get_stdlib_attr(id, "__HEADERS")
                    .and_then(|v| serde_json::from_str(&v.to_abap_string()).ok())
                    .unwrap_or_default();
                Ok(name_value_table_value(&headers))
            }
            "GET_FORM_FIELD" => {
                let mut name = String::new();
                for a in args {
                    if a.name
                        .as_deref()
                        .is_none_or(|n| n == "I_NAME" || n == "NAME")
                    {
                        name = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    }
                }
                let query: HashMap<String, String> = self
                    .get_stdlib_attr(id, "__QUERY")
                    .and_then(|v| serde_json::from_str(&v.to_abap_string()).ok())
                    .unwrap_or_default();
                let val = query
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name.trim()))
                    .map_or_else(String::new, |(_, v)| v.clone());
                Ok(AbapValue::Str(Rc::from(val)))
            }
            "GET_FORM_FIELDS" => {
                let query: HashMap<String, String> = self
                    .get_stdlib_attr(id, "__QUERY")
                    .and_then(|v| serde_json::from_str(&v.to_abap_string()).ok())
                    .unwrap_or_default();
                Ok(name_value_table_value(&query))
            }
            "SET_URI_PATH" | "SET_PATH" => {
                let mut p = String::new();
                for a in args {
                    if a.name
                        .as_deref()
                        .is_none_or(|n| matches!(n, "I_URI_PATH" | "URI_PATH" | "I_PATH" | "PATH"))
                    {
                        p = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    }
                }
                self.set_stdlib_attr(id, "__PATH", AbapValue::Str(Rc::from(p)));
                Ok(AbapValue::ObjRef {
                    class_name: "IF_WEB_HTTP_REQUEST".into(),
                    target: Some(id),
                })
            }
            "SET_QUERY" => {
                let mut q = String::new();
                for a in args {
                    if a.name
                        .as_deref()
                        .is_none_or(|n| matches!(n, "I_QUERY" | "QUERY"))
                    {
                        q = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    }
                }
                self.set_stdlib_attr(id, "__QUERY_RAW", AbapValue::Str(Rc::from(q)));
                Ok(AbapValue::ObjRef {
                    class_name: "IF_WEB_HTTP_REQUEST".into(),
                    target: Some(id),
                })
            }
            "SET_TEXT" => {
                let mut txt = String::new();
                for a in args {
                    if a.name
                        .as_deref()
                        .is_none_or(|n| matches!(n, "I_TEXT" | "TEXT"))
                    {
                        txt = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    }
                }
                self.set_stdlib_attr(id, "__BODY", AbapValue::Str(Rc::from(txt)));
                Ok(AbapValue::ObjRef {
                    class_name: "IF_WEB_HTTP_REQUEST".into(),
                    target: Some(id),
                })
            }
            "SET_HEADER_FIELD" => {
                let mut name = String::new();
                let mut value = String::new();
                for a in args {
                    let v = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    match a.name.as_deref() {
                        Some("I_NAME" | "NAME") => name = v,
                        Some("I_VALUE" | "VALUE") => value = v,
                        _ => {}
                    }
                }
                if !name.is_empty() {
                    let mut headers: HashMap<String, String> = self
                        .get_stdlib_attr(id, "__HEADERS")
                        .and_then(|v| serde_json::from_str(&v.to_abap_string()).ok())
                        .unwrap_or_default();
                    headers.insert(name, value);
                    let encoded = serde_json::to_string(&headers).unwrap_or_else(|_| "{}".into());
                    self.set_stdlib_attr(id, "__HEADERS", AbapValue::Str(Rc::from(encoded)));
                }
                Ok(AbapValue::ObjRef {
                    class_name: "IF_WEB_HTTP_REQUEST".into(),
                    target: Some(id),
                })
            }
            "SET_CONTENT_TYPE" => {
                let mut ct = String::new();
                for a in args {
                    if a.name
                        .as_deref()
                        .is_none_or(|n| matches!(n, "I_CONTENT_TYPE" | "CONTENT_TYPE"))
                    {
                        ct = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    }
                }
                if !ct.is_empty() {
                    let mut headers: HashMap<String, String> = self
                        .get_stdlib_attr(id, "__HEADERS")
                        .and_then(|v| serde_json::from_str(&v.to_abap_string()).ok())
                        .unwrap_or_default();
                    headers.insert("Content-Type".into(), ct);
                    let encoded = serde_json::to_string(&headers).unwrap_or_else(|_| "{}".into());
                    self.set_stdlib_attr(id, "__HEADERS", AbapValue::Str(Rc::from(encoded)));
                }
                Ok(AbapValue::ObjRef {
                    class_name: "IF_WEB_HTTP_REQUEST".into(),
                    target: Some(id),
                })
            }
            _ => Ok(AbapValue::Str(Rc::from(""))),
        }
    }

    pub(crate) fn invoke_http_response(
        &mut self,
        me_id: Option<HeapId>,
        m_up: &str,
        args: &[HirCallArg],
        loc: &SourceLoc,
    ) -> Result<AbapValue, VmSignal> {
        let Some(id) = me_id else {
            return Ok(AbapValue::Str(Rc::from("")));
        };
        let self_ref = || AbapValue::ObjRef {
            class_name: "IF_WEB_HTTP_RESPONSE".into(),
            target: Some(id),
        };
        let clean = m_up.rsplit('~').next().unwrap_or(m_up);
        match clean {
            "SET_STATUS" => {
                let mut code: i32 = 200;
                let mut reason: Option<String> = None;
                for a in args {
                    let v = self.eval_expr(&a.expr, None, loc)?;
                    match a.name.as_deref() {
                        Some("I_CODE" | "CODE") | None => {
                            if let Ok(AbapValue::Int4(n)) = v.convert_to(&AbapType::Int4) {
                                code = n;
                            }
                        }
                        Some("I_REASON" | "REASON") => {
                            reason = Some(v.to_abap_string());
                        }
                        _ => {}
                    }
                }
                let code_u16 = u16::try_from(code).unwrap_or(200);
                let phrase = reason.unwrap_or_else(|| default_reason_phrase(code_u16).into());
                self.set_stdlib_attr(id, "__STATUS", AbapValue::Int4(i32::from(code_u16)));
                self.set_stdlib_attr(id, "__REASON", AbapValue::Str(Rc::from(phrase)));
                Ok(self_ref())
            }
            "SET_TEXT" => {
                let mut text = String::new();
                for a in args {
                    if a.name
                        .as_deref()
                        .is_none_or(|n| n == "I_TEXT" || n == "TEXT")
                    {
                        text = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    }
                }
                self.set_stdlib_attr(id, "__BODY", AbapValue::Str(Rc::from(text)));
                Ok(self_ref())
            }
            "SET_BINARY" => {
                let mut bytes = Vec::new();
                for a in args {
                    if a.name
                        .as_deref()
                        .is_none_or(|n| n == "I_DATA" || n == "DATA")
                    {
                        let v = self.eval_expr(&a.expr, None, loc)?;
                        bytes = match v {
                            AbapValue::XString(b) => b,
                            other => other.to_abap_string().into_bytes(),
                        };
                    }
                }
                let s = String::from_utf8_lossy(&bytes).into_owned();
                self.set_stdlib_attr(id, "__BODY", AbapValue::Str(Rc::from(s)));
                Ok(self_ref())
            }
            "SET_HEADER_FIELD" => {
                let mut name = String::new();
                let mut value = String::new();
                for a in args {
                    let v = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    match a.name.as_deref() {
                        Some("I_NAME" | "NAME") => name = v,
                        Some("I_VALUE" | "VALUE") => value = v,
                        _ => {}
                    }
                }
                if !name.is_empty() {
                    let mut headers: HashMap<String, String> = self
                        .get_stdlib_attr(id, "__HEADERS")
                        .and_then(|v| serde_json::from_str(&v.to_abap_string()).ok())
                        .unwrap_or_default();
                    headers.insert(name, value);
                    let encoded = serde_json::to_string(&headers).unwrap_or_else(|_| "{}".into());
                    self.set_stdlib_attr(id, "__HEADERS", AbapValue::Str(Rc::from(encoded)));
                }
                Ok(self_ref())
            }
            "SET_CONTENT_TYPE" => {
                let mut ct = String::new();
                for a in args {
                    if a.name
                        .as_deref()
                        .is_none_or(|n| n == "I_CONTENT_TYPE" || n == "CONTENT_TYPE")
                    {
                        ct = self.eval_expr(&a.expr, None, loc)?.to_abap_string();
                    }
                }
                if !ct.is_empty() {
                    let mut headers: HashMap<String, String> = self
                        .get_stdlib_attr(id, "__HEADERS")
                        .and_then(|v| serde_json::from_str(&v.to_abap_string()).ok())
                        .unwrap_or_default();
                    headers.insert("Content-Type".into(), ct);
                    let encoded = serde_json::to_string(&headers).unwrap_or_else(|_| "{}".into());
                    self.set_stdlib_attr(id, "__HEADERS", AbapValue::Str(Rc::from(encoded)));
                }
                Ok(self_ref())
            }
            "GET_STATUS" => {
                let code = self
                    .get_stdlib_attr(id, "__STATUS")
                    .unwrap_or(AbapValue::Int4(200));
                let reason = self
                    .get_stdlib_attr(id, "__REASON")
                    .unwrap_or_else(|| AbapValue::Str(Rc::from("OK")));
                let st = Rc::new(StructType {
                    name: Some("HTTP_STATUS".into()),
                    fields: vec![
                        StructField {
                            name: "CODE".into(),
                            ty: AbapType::Int4,
                        },
                        StructField {
                            name: "REASON".into(),
                            ty: AbapType::String,
                        },
                    ],
                });
                Ok(AbapValue::Struct(Box::new(StructValue {
                    ty: st,
                    fields: vec![code, reason],
                })))
            }
            "GET_TEXT" => Ok(self
                .get_stdlib_attr(id, "__BODY")
                .unwrap_or_else(|| AbapValue::Str(Rc::from("")))),
            _ => Ok(self_ref()),
        }
    }
}
