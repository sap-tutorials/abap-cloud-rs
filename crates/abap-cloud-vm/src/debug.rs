//! Deterministic Time-Travel ABAP Cloud Debugger (`/h` for WebAssembly).
//!
//! Records statement-level snapshots (`DebugStepSnapshot`) across classes, methods,
//! loops, exceptions, SQL queries, and RAP Behavior Pool handlers (`FOR MODIFY`,
//! `FOR DETERMINE`, `FOR VALIDATE`) with zero `SharedArrayBuffer` / COOP-COEP requirements.

use abap_cloud_hir::SourceLoc;
use abap_cloud_value::{AbapType, AbapValue};
use serde::{Deserialize, Serialize};

use crate::rap_exec::RapTransactionalBuffer;
use crate::stdlib::SyState;
use crate::vm::{ExecutionResult, StackFrameInfo};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum DebugValueView {
    Scalar {
        type_label: String,
        value: String,
    },
    Struct {
        type_label: String,
        fields: Vec<(String, DebugValueView)>,
    },
    Table {
        type_label: String,
        row_count: usize,
        columns: Vec<String>,
        /// Capped preview rows (`<= 25`) to keep trace payloads compact.
        rows: Vec<Vec<String>>,
    },
    ObjRef {
        type_label: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        object_id: Option<usize>,
        attrs: Vec<(String, DebugValueView)>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RapBufferEntitySnapshot {
    pub entity_name: String,
    pub created_count: usize,
    pub updated_count: usize,
    pub deleted_count: usize,
    pub columns: Vec<String>,
    /// `(op_badge: "CREATE" | "UPDATE" | "DRAFT", field_values)`
    pub rows: Vec<(String, Vec<String>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locked_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rap_events: Vec<crate::rap_exec::RapRaisedEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DebugStepSnapshot {
    pub step_index: usize,
    pub loc: SourceLoc,
    pub is_explicit_breakpoint: bool,
    pub stack_depth: usize,
    pub stack: Vec<StackFrameInfo>,
    pub sy: SyState,
    pub variables: Vec<(String, DebugValueView)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rap_buffer: Vec<RapBufferEntitySnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rap_events: Vec<crate::rap_exec::RapRaisedEvent>,
    pub console_entry_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DebugSessionTrace {
    pub execution: ExecutionResult,
    pub steps: Vec<DebugStepSnapshot>,
    pub trace_truncated: bool,
}

pub(crate) struct DebugRecorder {
    pub max_steps: usize,
    pub steps: Vec<DebugStepSnapshot>,
    pub truncated: bool,
    last_recorded_key: Option<(usize, String, u32, u32)>,
}

impl DebugRecorder {
    pub fn new(max_steps: usize) -> Self {
        Self {
            max_steps,
            steps: Vec::new(),
            truncated: false,
            last_recorded_key: None,
        }
    }

    pub fn should_record(&mut self, depth: usize, loc: &SourceLoc, force: bool) -> bool {
        if loc.line == 0 || loc.file.starts_with("__") {
            return false;
        }
        let key = (depth, loc.file.clone(), loc.line, loc.start_byte);
        if !force && self.last_recorded_key.as_ref() == Some(&key) {
            return false;
        }
        if self.steps.len() >= self.max_steps {
            self.truncated = true;
            return false;
        }
        self.last_recorded_key = Some(key);
        true
    }
}

pub(crate) fn snapshot_abap_value<F>(
    val: &AbapValue,
    heap_lookup: &F,
    depth: usize,
) -> DebugValueView
where
    F: Fn(usize) -> Option<(String, Vec<(String, AbapValue)>)>,
{
    if depth > 3 {
        return DebugValueView::Scalar {
            type_label: val.abap_type().label(),
            value: val.to_abap_string(),
        };
    }

    match val {
        AbapValue::Struct(s) => {
            let fields =
                s.ty.fields
                    .iter()
                    .zip(&s.fields)
                    .map(|(f, fv)| {
                        (
                            f.name.to_ascii_lowercase(),
                            snapshot_abap_value(fv, heap_lookup, depth + 1),
                        )
                    })
                    .collect();
            DebugValueView::Struct {
                type_label: val.abap_type().label(),
                fields,
            }
        }
        AbapValue::Table(t) => {
            let (columns, rows) = match &t.ty.row_type {
                AbapType::Struct(st) => {
                    let cols: Vec<String> = st
                        .fields
                        .iter()
                        .map(|f| f.name.to_ascii_lowercase())
                        .collect();
                    let rws: Vec<Vec<String>> = t
                        .rows
                        .iter()
                        .take(25)
                        .map(|r| match r {
                            AbapValue::Struct(rs) => {
                                rs.fields.iter().map(AbapValue::to_abap_string).collect()
                            }
                            other => vec![other.to_abap_string()],
                        })
                        .collect();
                    (cols, rws)
                }
                _ => {
                    let cols = vec!["table_line".to_string()];
                    let rws = t
                        .rows
                        .iter()
                        .take(25)
                        .map(|r| vec![r.to_abap_string()])
                        .collect();
                    (cols, rws)
                }
            };
            DebugValueView::Table {
                type_label: val.abap_type().label(),
                row_count: t.len(),
                columns,
                rows,
            }
        }
        AbapValue::ObjRef {
            class_name,
            target: Some(id),
        } => {
            // Skip built-in singleton `IF_OO_ADT_CLASSRUN_OUT` noise
            if class_name == "IF_OO_ADT_CLASSRUN_OUT" {
                return DebugValueView::ObjRef {
                    type_label: "REF TO if_oo_adt_classrun_out".into(),
                    object_id: Some(*id),
                    attrs: Vec::new(),
                };
            }
            let (actual_cls, raw_attrs) =
                heap_lookup(*id).unwrap_or_else(|| (class_name.clone(), Vec::new()));
            let attrs = if depth < 2 {
                raw_attrs
                    .into_iter()
                    .map(|(k, v)| {
                        (
                            k.to_ascii_lowercase(),
                            snapshot_abap_value(&v, heap_lookup, depth + 1),
                        )
                    })
                    .collect()
            } else {
                Vec::new()
            };
            DebugValueView::ObjRef {
                type_label: format!("REF TO {}", actual_cls.to_ascii_lowercase()),
                object_id: Some(*id),
                attrs,
            }
        }
        AbapValue::ObjRef {
            class_name,
            target: None,
        } => DebugValueView::ObjRef {
            type_label: format!("REF TO {}", class_name.to_ascii_lowercase()),
            object_id: None,
            attrs: Vec::new(),
        },
        other => DebugValueView::Scalar {
            type_label: other.abap_type().label(),
            value: other.to_abap_string(),
        },
    }
}

pub(crate) fn snapshot_rap_buffer(
    buf: &RapTransactionalBuffer,
    all_events: &[crate::rap_exec::RapRaisedEvent],
) -> Vec<RapBufferEntitySnapshot> {
    use std::collections::BTreeSet;

    let mut out = Vec::new();
    let mut names: BTreeSet<String> = buf.entities.keys().cloned().collect();
    for k in buf.locked_keys.keys() {
        names.insert(k.clone());
    }
    for ev in all_events {
        names.insert(ev.entity.clone());
    }

    for ename in names {
        let eb = buf.entities.get(&ename);
        let locked_keys: Vec<String> = buf
            .locked_keys
            .get(&ename)
            .map(|keys| {
                keys.iter()
                    .map(|kp| {
                        kp.iter()
                            .map(|(k, v)| format!("{}={}", k, v.to_abap_string().trim()))
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .collect()
            })
            .unwrap_or_default();
        let entity_events: Vec<crate::rap_exec::RapRaisedEvent> = all_events
            .iter()
            .filter(|ev| ev.entity.eq_ignore_ascii_case(&ename))
            .cloned()
            .collect();

        let has_rows = eb.is_some_and(|e| {
            !e.created.is_empty()
                || !e.updated.is_empty()
                || !e.deleted_keys.is_empty()
                || !e.drafts.is_empty()
        });
        if !has_rows && locked_keys.is_empty() && entity_events.is_empty() {
            continue;
        }

        let sample_st = eb.and_then(|e| {
            e.created
                .first()
                .or_else(|| e.updated.first())
                .or_else(|| e.drafts.first())
                .map(|b| &b.cds_row.ty)
        });
        let columns: Vec<String> = sample_st
            .map(|st| {
                st.fields
                    .iter()
                    .map(|f| f.name.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        let mut rows = Vec::new();
        if let Some(eb) = eb {
            for d in eb.drafts.iter().take(15) {
                rows.push((
                    "DRAFT".into(),
                    d.cds_row
                        .fields
                        .iter()
                        .map(AbapValue::to_abap_string)
                        .collect(),
                ));
            }
            for c in eb.created.iter().take(15) {
                rows.push((
                    "CREATE".into(),
                    c.cds_row
                        .fields
                        .iter()
                        .map(AbapValue::to_abap_string)
                        .collect(),
                ));
            }
            for u in eb.updated.iter().take(15) {
                rows.push((
                    "UPDATE".into(),
                    u.cds_row
                        .fields
                        .iter()
                        .map(AbapValue::to_abap_string)
                        .collect(),
                ));
            }
        }

        out.push(RapBufferEntitySnapshot {
            entity_name: ename,
            created_count: eb.map_or(0, |e| e.created.len()),
            updated_count: eb.map_or(0, |e| e.updated.len()),
            deleted_count: eb.map_or(0, |e| e.deleted_keys.len()),
            columns,
            rows,
            locked_keys,
            rap_events: entity_events,
        });
    }
    out
}
