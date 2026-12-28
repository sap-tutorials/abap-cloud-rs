//! Direct PostgreSQL `StorageBackend` driver powered by pure-Rust `postgres`.
//!
//! Enabled via `--features postgres`. Supports:
//! - Explicit connection URL (`--postgres postgres://...` or `DATABASE_URL` env var)
//! - Automatic SAP BTP `VCAP_SERVICES` (`postgresql-db[0].credentials.uri`) via `--postgres vcap`
//! - Native PostgreSQL DDL (`NUMERIC`, `VARCHAR`) and transactional `ON CONFLICT DO UPDATE`

#[cfg(feature = "postgres")]
use std::collections::HashMap;
#[cfg(feature = "postgres")]
use std::sync::Mutex;

#[cfg(feature = "postgres")]
use abap_cloud_hir::{DdicTableSchema, ExternalTableDef};
#[cfg(feature = "postgres")]
use abap_cloud_value::AbapType;
#[cfg(feature = "postgres")]
use abap_cloud_vm::{
    SqlDialect, SqlParam, TableDelta, compile_create_table_ddl, compile_dml_delta_to_sql,
    quote_ident,
};

#[cfg(feature = "postgres")]
use crate::storage::StorageBackend;

/// Extract a PostgreSQL URI from BTP `VCAP_SERVICES` (`postgresql-db` / `postgresql`).
#[cfg_attr(not(any(feature = "postgres", test)), allow(dead_code))]
pub fn parse_vcap_postgres_uri(vcap_json: &str) -> Result<String, String> {
    let root: serde_json::Value =
        serde_json::from_str(vcap_json).map_err(|e| format!("Invalid VCAP_SERVICES JSON: {e}"))?;
    let obj = root
        .as_object()
        .ok_or_else(|| "VCAP_SERVICES must be a JSON object".to_string())?;

    for key in ["postgresql-db", "postgresql", "postgres"] {
        if let Some(arr) = obj.get(key).and_then(serde_json::Value::as_array)
            && let Some(uri) = arr.iter().find_map(|entry| {
                entry
                    .get("credentials")
                    .and_then(|c| c.get("uri"))
                    .and_then(serde_json::Value::as_str)
            })
        {
            return Ok(uri.to_string());
        }
    }
    Err("No PostgreSQL binding found in VCAP_SERVICES".into())
}

#[cfg(feature = "postgres")]
#[derive(Debug, Clone, Copy)]
enum PgColKind {
    Int4,
    Int8,
    Float,
    Bool,
    Packed,
    Text,
}

#[cfg(feature = "postgres")]
impl PgColKind {
    fn from_abap(ty: &AbapType) -> Self {
        match ty {
            AbapType::Int4 => Self::Int4,
            AbapType::Int8 => Self::Int8,
            AbapType::Float => Self::Float,
            AbapType::Bool => Self::Bool,
            AbapType::Packed { .. } => Self::Packed,
            _ => Self::Text,
        }
    }
}

#[cfg(feature = "postgres")]
struct PgTableMeta {
    table_name: String,
    def: ExternalTableDef,
    columns: Vec<(String, String, PgColKind)>,
}

#[cfg(feature = "postgres")]
pub struct PostgresBackend {
    client: Mutex<postgres::Client>,
    tables: HashMap<String, PgTableMeta>,
    table_order: Vec<String>,
}

#[cfg(feature = "postgres")]
impl PostgresBackend {
    pub fn connect(
        spec: &str,
        tables: &[ExternalTableDef],
        initial_data: &HashMap<String, Vec<serde_json::Value>>,
    ) -> Result<Self, String> {
        let uri = if spec.eq_ignore_ascii_case("vcap") {
            let vcap = std::env::var("VCAP_SERVICES").map_err(|_| {
                "VCAP_SERVICES environment variable is not set (required for `--postgres vcap`)"
                    .to_string()
            })?;
            parse_vcap_postgres_uri(&vcap)?
        } else {
            spec.to_string()
        };

        let mut client = postgres::Client::connect(&uri, postgres::NoTls)
            .map_err(|e| format!("PostgreSQL connection failed: {e}"))?;

        let mut meta_map = HashMap::new();
        let mut table_order = Vec::with_capacity(tables.len());

        for t in tables {
            let ddic = t.to_ddic_schema();
            let ddl = compile_create_table_ddl(&ddic, SqlDialect::Postgres);
            client
                .batch_execute(&ddl)
                .map_err(|e| format!("PostgreSQL DDL failed for `{}`: {e}", ddic.name))?;

            let columns: Vec<(String, String, PgColKind)> = ddic
                .row_type
                .fields
                .iter()
                .map(|f| {
                    let ext = ddic
                        .external_field_names
                        .get(&f.name)
                        .cloned()
                        .unwrap_or_else(|| f.name.clone());
                    (f.name.clone(), ext, PgColKind::from_abap(&f.ty))
                })
                .collect();

            if let Some(seed) = find_seed_rows(&ddic, initial_data)
                && !seed.is_empty()
            {
                let count_sql = format!("SELECT COUNT(*) FROM {}", quote_ident(&ddic.name));
                let existing: i64 = client
                    .query_one(&count_sql, &[])
                    .map(|r| r.get(0))
                    .map_err(|e| format!("PostgreSQL count failed on `{}`: {e}", ddic.name))?;
                if existing == 0 {
                    let seed_delta = TableDelta {
                        table: ddic.name.clone(),
                        external_name: ddic.external_name.clone(),
                        inserted: seed,
                        updated: Vec::new(),
                        deleted: Vec::new(),
                    };
                    exec_pg_delta_tx(&mut client, &[(&ddic, &seed_delta)])?;
                }
            }

            table_order.push(ddic.name.clone());
            meta_map.insert(
                ddic.name.clone(),
                PgTableMeta {
                    table_name: ddic.name,
                    def: t.clone(),
                    columns,
                },
            );
        }

        Ok(Self {
            client: Mutex::new(client),
            tables: meta_map,
            table_order,
        })
    }
}

#[cfg(feature = "postgres")]
impl StorageBackend for PostgresBackend {
    fn backend_name(&self) -> &'static str {
        "postgres"
    }

    fn load_snapshot(
        &self,
        only_tables: Option<&[String]>,
    ) -> Result<HashMap<String, Vec<serde_json::Value>>, String> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| "PostgreSQL client lock poisoned".to_string())?;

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
            // Cast NUMERIC/DECIMAL to TEXT in SQL so we preserve exact decimal precision without extra crates
            let cols: Vec<String> = tmeta
                .columns
                .iter()
                .map(|(abap, _, kind)| {
                    let q = quote_ident(abap);
                    if matches!(kind, PgColKind::Packed) {
                        format!("{q}::TEXT")
                    } else {
                        q
                    }
                })
                .collect();
            let sql = format!(
                "SELECT {} FROM {}",
                cols.join(", "),
                quote_ident(&tmeta.table_name)
            );
            let rows = client
                .query(&sql, &[])
                .map_err(|e| format!("PostgreSQL SELECT failed on `{tname}`: {e}"))?;

            let mut loaded = Vec::with_capacity(rows.len());
            for row in rows {
                let mut obj = serde_json::Map::with_capacity(tmeta.columns.len());
                for (idx, (_, ext_name, kind)) in tmeta.columns.iter().enumerate() {
                    let jv = pg_col_to_json(&row, idx, *kind);
                    obj.insert(ext_name.clone(), jv);
                }
                loaded.push(serde_json::Value::Object(obj));
            }
            out.insert(tname, loaded);
        }
        Ok(out)
    }

    fn apply_deltas(&self, deltas: &[TableDelta]) -> Result<(), String> {
        if deltas.is_empty() {
            return Ok(());
        }
        let mut client = self
            .client
            .lock()
            .map_err(|_| "PostgreSQL client lock poisoned".to_string())?;
        let owned: Vec<(DdicTableSchema, &TableDelta)> = deltas
            .iter()
            .filter_map(|d| {
                self.tables
                    .get(&d.table.to_ascii_uppercase())
                    .map(|m| (m.def.to_ddic_schema(), d))
            })
            .collect();
        let pairs: Vec<(&DdicTableSchema, &TableDelta)> =
            owned.iter().map(|(s, d)| (s, *d)).collect();
        exec_pg_delta_tx(&mut client, &pairs)
    }
}

#[cfg(feature = "postgres")]
fn exec_pg_delta_tx(
    client: &mut postgres::Client,
    pairs: &[(&DdicTableSchema, &TableDelta)],
) -> Result<(), String> {
    if pairs.is_empty() {
        return Ok(());
    }
    let mut tx = client
        .transaction()
        .map_err(|e| format!("PostgreSQL BEGIN failed: {e}"))?;

    for (schema, delta) in pairs {
        let compiled = compile_dml_delta_to_sql(schema, delta, SqlDialect::Postgres);
        for stmt_spec in compiled {
            let boxed: Vec<Box<dyn postgres::types::ToSql + Sync>> =
                stmt_spec.params.iter().map(sql_param_to_pg).collect();
            let refs: Vec<&(dyn postgres::types::ToSql + Sync)> =
                boxed.iter().map(Box::as_ref).collect();
            tx.execute(&stmt_spec.sql, &refs)
                .map_err(|e| format!("PostgreSQL execute `{}` failed: {e}", stmt_spec.sql))?;
        }
    }

    tx.commit()
        .map_err(|e| format!("PostgreSQL COMMIT failed: {e}"))?;
    Ok(())
}

#[cfg(feature = "postgres")]
fn sql_param_to_pg(p: &SqlParam) -> Box<dyn postgres::types::ToSql + Sync> {
    match p {
        SqlParam::Null => Box::new(Option::<String>::None),
        SqlParam::Int(i) => Box::new(*i),
        SqlParam::Float(f) => Box::new(*f),
        SqlParam::Text(s) => Box::new(s.clone()),
        SqlParam::Bool(b) => Box::new(*b),
        SqlParam::Blob(b) => Box::new(b.clone()),
    }
}

#[cfg(feature = "postgres")]
fn pg_col_to_json(row: &postgres::Row, idx: usize, kind: PgColKind) -> serde_json::Value {
    match kind {
        PgColKind::Int4 => row
            .try_get::<_, Option<i32>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, |v| serde_json::json!(v)),
        PgColKind::Int8 => row
            .try_get::<_, Option<i64>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, |v| serde_json::json!(v)),
        PgColKind::Float => row
            .try_get::<_, Option<f64>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, |v| serde_json::json!(v)),
        PgColKind::Bool => row
            .try_get::<_, Option<bool>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, serde_json::Value::Bool),
        PgColKind::Packed => row.try_get::<_, Option<String>>(idx).ok().flatten().map_or(
            serde_json::Value::Null,
            |s| {
                s.parse::<f64>()
                    .ok()
                    .and_then(serde_json::Number::from_f64)
                    .map_or(serde_json::Value::String(s), serde_json::Value::Number)
            },
        ),
        PgColKind::Text => row
            .try_get::<_, Option<String>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, serde_json::Value::String),
    }
}

#[cfg(feature = "postgres")]
fn find_seed_rows(
    ddic: &DdicTableSchema,
    initial_data: &HashMap<String, Vec<serde_json::Value>>,
) -> Option<Vec<serde_json::Value>> {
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sap_btp_vcap_services_postgres_binding() {
        let vcap = serde_json::json!({
            "postgresql-db": [{
                "name": "my-pg",
                "credentials": {
                    "uri": "postgres://user:placeholder@pg.internal:5432/appdb"
                }
            }]
        })
        .to_string();
        assert_eq!(
            parse_vcap_postgres_uri(&vcap).unwrap(),
            "postgres://user:placeholder@pg.internal:5432/appdb"
        );
    }
}
