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

/// Hard compile-time ceiling on structured console entries per execution.
pub const MAX_CONSOLE_ENTRIES: usize = 1_000;

/// Hard compile-time ceiling on total console text output bytes per execution (256 KiB).
pub const MAX_CONSOLE_TEXT_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryConsole {
    pub entries: Vec<ConsoleEntry>,
    #[serde(skip)]
    total_bytes: usize,
    #[serde(skip)]
    truncated: bool,
}

impl MemoryConsole {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn estimate_entry_bytes(entry: &ConsoleEntry) -> usize {
        match entry {
            ConsoleEntry::Text { name, text } => name.as_ref().map_or(0, String::len) + text.len(),
            ConsoleEntry::Struct { name, fields } => {
                name.as_ref().map_or(0, String::len)
                    + fields.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>()
            }
            ConsoleEntry::Table {
                name,
                columns,
                rows,
            } => {
                name.as_ref().map_or(0, String::len)
                    + columns.iter().map(String::len).sum::<usize>()
                    + rows
                        .iter()
                        .map(|r| r.iter().map(String::len).sum::<usize>())
                        .sum::<usize>()
            }
        }
    }

    pub fn write_value(&mut self, value: &AbapValue, name: Option<String>) {
        if self.truncated {
            return;
        }
        let clean_name = name.filter(|s| !s.trim().is_empty());
        let entry = match value {
            AbapValue::Struct(s) => {
                let fields =
                    s.ty.fields
                        .iter()
                        .zip(&s.fields)
                        .map(|(f, v)| (f.name.to_ascii_lowercase(), v.to_abap_string()))
                        .collect();
                ConsoleEntry::Struct {
                    name: clean_name,
                    fields,
                }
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
                ConsoleEntry::Table {
                    name: clean_name,
                    columns,
                    rows,
                }
            }
            other => ConsoleEntry::Text {
                name: clean_name,
                text: other.to_abap_string(),
            },
        };

        let entry_bytes = Self::estimate_entry_bytes(&entry);
        if self.entries.len() >= MAX_CONSOLE_ENTRIES
            || self.total_bytes.saturating_add(entry_bytes) > MAX_CONSOLE_TEXT_BYTES
        {
            self.truncated = true;
            self.entries.push(ConsoleEntry::Text {
                name: None,
                text: "[Console output truncated: educational playground limit reached]".into(),
            });
            return;
        }

        self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
        self.entries.push(entry);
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
