//! Pluggable storage backends (`StorageBackend`) for `abap-cloud-serve`:
//! - `MemoryJsonBackend`: in-memory `RwLock` store with optional JSON file persistence.
//! - `SqliteBackend`: ACID transactional SQLite persistence (`--sqlite <path.db | :memory:>`).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

use abap_cloud_hir::{DdicTableSchema, ExternalTableDef};
use abap_cloud_value::AbapType;
use abap_cloud_vm::{SqlDialect, TableDelta, compile_create_table_ddl, quote_ident};
use rusqlite::types::{Value as SqliteValue, ValueRef};
use rusqlite::{Connection, params_from_iter};

/// Pluggable persistence backend shared across worker threads in `abap-cloud-serve`.
pub trait StorageBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;

    /// Load row snapshots for the requested uppercase ABAP table names (or all tables if `None`).
    fn load_snapshot(
        &self,
        only_tables: Option<&[String]>,
    ) -> Result<HashMap<String, Vec<serde_json::Value>>, String>;

    /// Persist a batch of ABAP `TableDelta`s atomically.
    fn apply_deltas(&self, deltas: &[TableDelta]) -> Result<(), String>;
}

// ─── 1. In-Memory + Optional JSON File Backend ───────────────────────────────

struct MemoryInner {
    rows: HashMap<String, Vec<serde_json::Value>>,
    key_fields: HashMap<String, Vec<String>>,
    persist_path: Option<PathBuf>,
}

pub struct MemoryJsonBackend {
    inner: RwLock<MemoryInner>,
}

impl MemoryJsonBackend {
    #[must_use]
    pub fn new(
        tables: &[ExternalTableDef],
        initial_data: &HashMap<String, Vec<serde_json::Value>>,
        persist_path: Option<PathBuf>,
    ) -> Self {
        let mut rows = HashMap::new();
        let mut key_fields = HashMap::new();

        for t in tables {
            let ddic = t.to_ddic_schema();
            let keys: Vec<String> = ddic
                .key_fields
                .iter()
                .map(|k| {
                    ddic.external_field_names
                        .get(k)
                        .cloned()
                        .unwrap_or_else(|| k.clone())
                })
                .collect();
            key_fields.insert(ddic.name.clone(), keys);

            let seed = find_seed_rows(&ddic, initial_data);
            rows.insert(ddic.name, seed);
        }

        Self {
            inner: RwLock::new(MemoryInner {
                rows,
                key_fields,
                persist_path,
            }),
        }
    }
}

impl StorageBackend for MemoryJsonBackend {
    fn backend_name(&self) -> &'static str {
        "memory"
    }

    fn load_snapshot(
        &self,
        only_tables: Option<&[String]>,
    ) -> Result<HashMap<String, Vec<serde_json::Value>>, String> {
        let guard = self
            .inner
            .read()
            .map_err(|_| "memory storage lock poisoned".to_string())?;
        let Some(filter) = only_tables else {
            return Ok(guard.rows.clone());
        };
        let mut out = HashMap::new();
        for t in filter {
            let up = t.to_ascii_uppercase();
            if let Some(rows) = guard.rows.get(&up) {
                out.insert(up, rows.clone());
            }
        }
        Ok(out)
    }

    fn apply_deltas(&self, deltas: &[TableDelta]) -> Result<(), String> {
        if deltas.is_empty() {
            return Ok(());
        }
        let mut guard = self
            .inner
            .write()
            .map_err(|_| "memory storage lock poisoned".to_string())?;
        let key_fields = guard.key_fields.clone();

        for delta in deltas {
            let table_up = delta.table.to_ascii_uppercase();
            let Some(store_rows) = guard.rows.get_mut(&table_up) else {
                continue;
            };
            let keys = key_fields.get(&table_up).cloned().unwrap_or_default();

            let same_key = |a: &serde_json::Value, b: &serde_json::Value| -> bool {
                if keys.is_empty() {
                    return a == b;
                }
                keys.iter()
                    .all(|k| json_field_ci(a, k) == json_field_ci(b, k))
            };

            for del in &delta.deleted {
                store_rows.retain(|r| !same_key(r, del));
            }
            for upd in &delta.updated {
                if let Some(slot) = store_rows.iter_mut().find(|r| same_key(r, upd)) {
                    *slot = upd.clone();
                } else {
                    store_rows.push(upd.clone());
                }
            }
            for ins in &delta.inserted {
                if let Some(slot) = store_rows.iter_mut().find(|r| same_key(r, ins)) {
                    *slot = ins.clone();
                } else {
                    store_rows.push(ins.clone());
                }
            }
        }

        if let Some(path) = &guard.persist_path
            && let Ok(text) = serde_json::to_string_pretty(&guard.rows)
        {
            fs::write(path, text).map_err(|e| format!("failed to persist JSON data: {e}"))?;
        }
        Ok(())
    }
}

// ─── 2. Transactional SQLite Backend ─────────────────────────────────────────

#[derive(Debug, Clone)]
struct SqliteColMeta {
    abap_name: String,
    external_name: String,
    is_bool: bool,
    is_key: bool,
}

#[derive(Debug, Clone)]
struct SqliteTableMeta {
    abap_name: String,
    columns: Vec<SqliteColMeta>,
}

pub struct SqliteBackend {
    conn: Mutex<Connection>,
    tables: HashMap<String, SqliteTableMeta>,
    table_order: Vec<String>,
}

impl SqliteBackend {
    pub fn open(
        path: &Path,
        tables: &[ExternalTableDef],
        initial_data: &HashMap<String, Vec<serde_json::Value>>,
    ) -> Result<Self, String> {
        let is_memory = path.as_os_str() == ":memory:";
        let mut conn = if is_memory {
            Connection::open_in_memory()
                .map_err(|e| format!("failed to open in-memory SQLite: {e}"))?
        } else {
            Connection::open(path)
                .map_err(|e| format!("failed to open SQLite `{}`: {e}", path.display()))?
        };

        if !is_memory {
            let _ = conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
        }

        let mut meta_map = HashMap::new();
        let mut table_order = Vec::with_capacity(tables.len());

        for t in tables {
            let ddic = t.to_ddic_schema();
            let ddl = compile_create_table_ddl(&ddic, SqlDialect::Sqlite);
            conn.execute(&ddl, [])
                .map_err(|e| format!("SQLite DDL failed for `{}`: {e}", ddic.name))?;

            let cols: Vec<SqliteColMeta> = ddic
                .row_type
                .fields
                .iter()
                .map(|f| SqliteColMeta {
                    abap_name: f.name.clone(),
                    external_name: ddic
                        .external_field_names
                        .get(&f.name)
                        .cloned()
                        .unwrap_or_else(|| f.name.clone()),
                    is_bool: matches!(f.ty, AbapType::Bool),
                    is_key: ddic.key_fields.iter().any(|k| k == &f.name),
                })
                .collect();

            let tmeta = SqliteTableMeta {
                abap_name: ddic.name.clone(),
                columns: cols,
            };

            // Seed initial rows only when the SQLite table is empty (preserves durability on restart!)
            let seed = find_seed_rows(&ddic, initial_data);
            if !seed.is_empty() {
                let count_sql = format!("SELECT COUNT(*) FROM {}", quote_ident(&ddic.name));
                let existing: i64 = conn
                    .query_row(&count_sql, [], |r| r.get(0))
                    .map_err(|e| format!("SQLite count failed on `{}`: {e}", ddic.name))?;
                if existing == 0 {
                    let tx = conn
                        .transaction()
                        .map_err(|e| format!("SQLite seed transaction error: {e}"))?;
                    for row in &seed {
                        sqlite_upsert_row(&tx, &tmeta, row)?;
                    }
                    tx.commit()
                        .map_err(|e| format!("SQLite seed commit error: {e}"))?;
                }
            }

            table_order.push(ddic.name.clone());
            meta_map.insert(ddic.name, tmeta);
        }

        Ok(Self {
            conn: Mutex::new(conn),
            tables: meta_map,
            table_order,
        })
    }
}

impl StorageBackend for SqliteBackend {
    fn backend_name(&self) -> &'static str {
        "sqlite"
    }

    fn load_snapshot(
        &self,
        only_tables: Option<&[String]>,
    ) -> Result<HashMap<String, Vec<serde_json::Value>>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;

        let target_names: Vec<String> = match only_tables {
            Some(list) => list
                .iter()
                .map(|s| s.to_ascii_uppercase())
                .filter(|n| self.tables.contains_key(n))
                .collect(),
            None => self.table_order.clone(),
        };

        let mut out = HashMap::with_capacity(target_names.len());
        for tname in target_names {
            let Some(tmeta) = self.tables.get(&tname) else {
                continue;
            };
            let col_list: Vec<String> = tmeta
                .columns
                .iter()
                .map(|c| quote_ident(&c.abap_name))
                .collect();
            let sql = format!(
                "SELECT {} FROM {}",
                col_list.join(", "),
                quote_ident(&tmeta.abap_name)
            );
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|e| format!("SQLite prepare failed on `{tname}`: {e}"))?;
            let rows_iter = stmt
                .query_map([], |row| {
                    let mut obj = serde_json::Map::with_capacity(tmeta.columns.len());
                    for (idx, col) in tmeta.columns.iter().enumerate() {
                        let vref = row.get_ref(idx)?;
                        let jv = sqlite_value_ref_to_json(vref, col.is_bool);
                        obj.insert(col.external_name.clone(), jv);
                    }
                    Ok(serde_json::Value::Object(obj))
                })
                .map_err(|e| format!("SQLite query failed on `{tname}`: {e}"))?;

            let mut loaded = Vec::new();
            for r in rows_iter {
                loaded.push(r.map_err(|e| format!("SQLite row decode failed: {e}"))?);
            }
            out.insert(tname, loaded);
        }

        Ok(out)
    }

    fn apply_deltas(&self, deltas: &[TableDelta]) -> Result<(), String> {
        if deltas.is_empty() {
            return Ok(());
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "SQLite connection lock poisoned".to_string())?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("SQLite BEGIN transaction failed: {e}"))?;

        for delta in deltas {
            let table_up = delta.table.to_ascii_uppercase();
            let Some(tmeta) = self.tables.get(&table_up) else {
                continue;
            };

            for del in &delta.deleted {
                sqlite_delete_row(&tx, tmeta, del)?;
            }
            for upd in &delta.updated {
                sqlite_update_row(&tx, tmeta, upd)?;
            }
            for ins in &delta.inserted {
                sqlite_upsert_row(&tx, tmeta, ins)?;
            }
        }

        tx.commit()
            .map_err(|e| format!("SQLite COMMIT failed: {e}"))?;
        Ok(())
    }
}

fn sqlite_upsert_row(
    tx: &rusqlite::Transaction<'_>,
    tmeta: &SqliteTableMeta,
    row: &serde_json::Value,
) -> Result<(), String> {
    let cols: Vec<String> = tmeta
        .columns
        .iter()
        .map(|c| quote_ident(&c.abap_name))
        .collect();
    let placeholders: Vec<&str> = vec!["?"; tmeta.columns.len()];
    let sql = format!(
        "INSERT OR REPLACE INTO {} ({}) VALUES ({})",
        quote_ident(&tmeta.abap_name),
        cols.join(", "),
        placeholders.join(", ")
    );
    let params: Vec<SqliteValue> = tmeta
        .columns
        .iter()
        .map(|c| extract_sqlite_param(row, c))
        .collect();
    tx.execute(&sql, params_from_iter(params))
        .map_err(|e| format!("SQLite INSERT failed on `{}`: {e}", tmeta.abap_name))?;
    Ok(())
}

fn sqlite_update_row(
    tx: &rusqlite::Transaction<'_>,
    tmeta: &SqliteTableMeta,
    row: &serde_json::Value,
) -> Result<(), String> {
    let key_cols: Vec<&SqliteColMeta> = tmeta.columns.iter().filter(|c| c.is_key).collect();
    let non_key_cols: Vec<&SqliteColMeta> = tmeta.columns.iter().filter(|c| !c.is_key).collect();
    if key_cols.is_empty() || non_key_cols.is_empty() {
        return sqlite_upsert_row(tx, tmeta, row);
    }

    let set_clauses: Vec<String> = non_key_cols
        .iter()
        .map(|c| format!("{} = ?", quote_ident(&c.abap_name)))
        .collect();
    let where_clauses: Vec<String> = key_cols
        .iter()
        .map(|c| format!("{} = ?", quote_ident(&c.abap_name)))
        .collect();

    let sql = format!(
        "UPDATE {} SET {} WHERE {}",
        quote_ident(&tmeta.abap_name),
        set_clauses.join(", "),
        where_clauses.join(" AND ")
    );

    let mut params = Vec::with_capacity(tmeta.columns.len());
    for c in &non_key_cols {
        params.push(extract_sqlite_param(row, c));
    }
    for c in &key_cols {
        params.push(extract_sqlite_param(row, c));
    }
    let affected = tx
        .execute(&sql, params_from_iter(params))
        .map_err(|e| format!("SQLite UPDATE failed on `{}`: {e}", tmeta.abap_name))?;
    if affected == 0 {
        sqlite_upsert_row(tx, tmeta, row)?;
    }
    Ok(())
}

fn sqlite_delete_row(
    tx: &rusqlite::Transaction<'_>,
    tmeta: &SqliteTableMeta,
    row: &serde_json::Value,
) -> Result<(), String> {
    let key_cols: Vec<&SqliteColMeta> = {
        let ks: Vec<&SqliteColMeta> = tmeta.columns.iter().filter(|c| c.is_key).collect();
        if ks.is_empty() {
            tmeta.columns.iter().collect()
        } else {
            ks
        }
    };
    let where_clauses: Vec<String> = key_cols
        .iter()
        .map(|c| format!("{} = ?", quote_ident(&c.abap_name)))
        .collect();
    let sql = format!(
        "DELETE FROM {} WHERE {}",
        quote_ident(&tmeta.abap_name),
        where_clauses.join(" AND ")
    );
    let params: Vec<SqliteValue> = key_cols
        .iter()
        .map(|c| extract_sqlite_param(row, c))
        .collect();
    tx.execute(&sql, params_from_iter(params))
        .map_err(|e| format!("SQLite DELETE failed on `{}`: {e}", tmeta.abap_name))?;
    Ok(())
}

fn extract_sqlite_param(row: &serde_json::Value, col: &SqliteColMeta) -> SqliteValue {
    let jv = json_field_ci(row, &col.external_name)
        .or_else(|| json_field_ci(row, &col.abap_name))
        .unwrap_or(&serde_json::Value::Null);
    match jv {
        serde_json::Value::Null => SqliteValue::Null,
        serde_json::Value::Bool(b) => SqliteValue::Integer(i64::from(*b)),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                SqliteValue::Integer(i)
            } else {
                SqliteValue::Real(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => SqliteValue::Text(s.clone()),
        other => SqliteValue::Text(other.to_string()),
    }
}

fn sqlite_value_ref_to_json(vref: ValueRef<'_>, is_bool: bool) -> serde_json::Value {
    match vref {
        ValueRef::Null => serde_json::Value::Null,
        ValueRef::Integer(i) => {
            if is_bool {
                serde_json::Value::Bool(i != 0)
            } else {
                serde_json::Value::Number(i.into())
            }
        }
        ValueRef::Real(f) => serde_json::Number::from_f64(f)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        ValueRef::Text(bytes) => {
            serde_json::Value::String(String::from_utf8_lossy(bytes).into_owned())
        }
        ValueRef::Blob(bytes) => {
            serde_json::Value::String(String::from_utf8_lossy(bytes).into_owned())
        }
    }
}

fn find_seed_rows(
    ddic: &DdicTableSchema,
    initial_data: &HashMap<String, Vec<serde_json::Value>>,
) -> Vec<serde_json::Value> {
    initial_data
        .iter()
        .find(|(k, _)| {
            k.eq_ignore_ascii_case(&ddic.name)
                || ddic
                    .external_name
                    .as_deref()
                    .is_some_and(|e| e.eq_ignore_ascii_case(k))
        })
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

fn json_field_ci<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    let obj = v.as_object()?;
    if let Some(exact) = obj.get(key) {
        return Some(exact);
    }
    obj.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, val)| val)
}

/// Convert a decimal string to a JSON number when it fits losslessly in IEEE-754 `f64`
/// (<= 15 significant digits), or preserve it as an exact JSON string otherwise.
#[cfg_attr(
    not(any(feature = "hana", feature = "postgres", test)),
    allow(dead_code)
)]
pub(crate) fn decimal_str_to_json(s: String) -> serde_json::Value {
    let unsigned = s.trim().trim_start_matches(['+', '-']);
    let (int_part, frac_part) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    let int_trimmed = int_part.trim_start_matches('0');
    let frac_trimmed = frac_part.trim_end_matches('0');
    let sig_digits = if int_trimmed.is_empty() {
        frac_trimmed.trim_start_matches('0').len()
    } else {
        int_trimmed.len() + frac_trimmed.len()
    };
    if sig_digits <= 15
        && let Ok(f) = s.trim().parse::<f64>()
        && let Some(num) = serde_json::Number::from_f64(f)
    {
        return serde_json::Value::Number(num);
    }
    serde_json::Value::String(s)
}
