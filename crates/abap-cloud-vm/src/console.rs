//! Structured `if_oo_adt_classrun_out` console output (text, key-value structs, and tables).

use abap_cloud_value::{AbapType, AbapValue};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum ConsoleEntry {
    Text {
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        text: String,
    },
    Struct {
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        fields: Vec<(String, String)>,
    },
    Table {
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryConsole {
    pub entries: Vec<ConsoleEntry>,
}

impl MemoryConsole {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn write_value(&mut self, value: &AbapValue, name: Option<String>) {
        let clean_name = name.filter(|s| !s.trim().is_empty());
        match value {
            AbapValue::Struct(s) => {
                let fields =
                    s.ty.fields
                        .iter()
                        .zip(&s.fields)
                        .map(|(f, v)| (f.name.to_ascii_lowercase(), v.to_abap_string()))
                        .collect();
                self.entries.push(ConsoleEntry::Struct {
                    name: clean_name,
                    fields,
                });
            }
            AbapValue::Table(tab) => {
                let (columns, rows) = match &tab.ty.row_type {
                    AbapType::Struct(st) => {
                        let cols: Vec<String> = st
                            .fields
                            .iter()
                            .map(|f| f.name.to_ascii_lowercase())
                            .collect();
                        let rws: Vec<Vec<String>> = tab
                            .rows
                            .iter()
                            .map(|row| match row {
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
                        let rws = tab.rows.iter().map(|r| vec![r.to_abap_string()]).collect();
                        (cols, rws)
                    }
                };
                self.entries.push(ConsoleEntry::Table {
                    name: clean_name,
                    columns,
                    rows,
                });
            }
            other => {
                self.entries.push(ConsoleEntry::Text {
                    name: clean_name,
                    text: other.to_abap_string(),
                });
            }
        }
    }

    /// Plain-text rendering matching ADT Console output for CLI & test assertions.
    #[must_use]
    pub fn plain_text(&self) -> String {
        let mut out = String::new();
        for (idx, entry) in self.entries.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            match entry {
                ConsoleEntry::Text { name, text } => {
                    if let Some(n) = name {
                        out.push_str(n);
                        out.push_str(": ");
                    }
                    out.push_str(text);
                }
                ConsoleEntry::Struct { name, fields } => {
                    if let Some(n) = name {
                        out.push_str(n);
                        out.push('\n');
                    }
                    let pairs: Vec<String> =
                        fields.iter().map(|(k, v)| format!("{k}: {v}")).collect();
                    out.push_str(&pairs.join(" | "));
                }
                ConsoleEntry::Table {
                    name,
                    columns,
                    rows,
                } => {
                    if let Some(n) = name {
                        out.push_str(n);
                        out.push('\n');
                    }
                    out.push_str(&columns.join(" | "));
                    for r in rows {
                        out.push('\n');
                        out.push_str(&r.join(" | "));
                    }
                }
            }
        }
        out
    }
}
