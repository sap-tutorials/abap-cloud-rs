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

/// Open a direct PostgreSQL client from an explicit `postgres://...` URI or `"vcap"` (`VCAP_SERVICES`).
#[cfg(feature = "postgres")]
pub fn open_postgres_client(spec: &str) -> Result<postgres::Client, String> {
    let uri = if spec.eq_ignore_ascii_case("vcap") {
        let vcap = std::env::var("VCAP_SERVICES").map_err(|_| {
            "VCAP_SERVICES environment variable is not set (required for `--postgres vcap`)"
                .to_string()
        })?;
        parse_vcap_postgres_uri(&vcap)?
    } else {
        spec.to_string()
    };

    postgres::Client::connect(&uri, postgres::NoTls)
        .map_err(|e| format!("PostgreSQL connection failed: {e}"))
}

#[cfg(feature = "postgres")]
impl PostgresBackend {
    pub fn connect(
        spec: &str,
        tables: &[ExternalTableDef],
        initial_data: &HashMap<String, Vec<serde_json::Value>>,
    ) -> Result<Self, String> {
        let mut client = open_postgres_client(spec)?;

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
            let stmt = tx
                .prepare(&stmt_spec.sql)
                .map_err(|e| format!("PostgreSQL prepare `{}` failed: {e}", stmt_spec.sql))?;
            let param_types = stmt.params();
            let boxed: Vec<Box<dyn postgres::types::ToSql + Sync>> = stmt_spec
                .params
                .iter()
                .enumerate()
                .map(|(i, p)| sql_param_to_pg(p, param_types.get(i)))
                .collect::<Result<_, _>>()?;
            let refs: Vec<&(dyn postgres::types::ToSql + Sync)> =
                boxed.iter().map(Box::as_ref).collect();
            tx.execute(&stmt, &refs)
                .map_err(|e| format!("PostgreSQL execute `{}` failed: {e}", stmt_spec.sql))?;
        }
    }

    tx.commit()
        .map_err(|e| format!("PostgreSQL COMMIT failed: {e}"))?;
    Ok(())
}

/// Exact PostgreSQL binary wire encoder for `NUMERIC` (base-10000 digits, zero extra crates).
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct PgNumeric {
    weight: i16,
    sign: u16,
    dscale: i16,
    digits: Vec<i16>,
}

#[cfg(feature = "postgres")]
impl PgNumeric {
    fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        let (negative, unsigned) = if let Some(rest) = s.strip_prefix('-') {
            (true, rest)
        } else if let Some(rest) = s.strip_prefix('+') {
            (false, rest)
        } else {
            (false, s)
        };
        let (int_raw, frac_raw) = unsigned.split_once('.').unwrap_or((unsigned, ""));
        if !int_raw.bytes().all(|b| b.is_ascii_digit())
            || !frac_raw.bytes().all(|b| b.is_ascii_digit())
            || (int_raw.is_empty() && frac_raw.is_empty())
        {
            return Err(format!("invalid PostgreSQL NUMERIC literal `{raw}`"));
        }

        let dscale = i16::try_from(frac_raw.len())
            .map_err(|_| format!("NUMERIC scale too large in `{raw}`"))?;
        let int_trimmed = int_raw.trim_start_matches('0');
        let frac_trimmed = frac_raw.trim_end_matches('0');

        if int_trimmed.is_empty() && frac_trimmed.is_empty() {
            return Ok(Self {
                weight: 0,
                sign: 0x0000,
                dscale,
                digits: Vec::new(),
            });
        }

        let mut digits: Vec<i16> = Vec::new();
        let mut weight: i16 = 0;

        if !int_trimmed.is_empty() {
            let pad = (4 - (int_trimmed.len() % 4)) % 4;
            let mut padded = String::with_capacity(pad + int_trimmed.len());
            for _ in 0..pad {
                padded.push('0');
            }
            padded.push_str(int_trimmed);
            let int_groups = padded.len() / 4;
            weight = i16::try_from(int_groups - 1)
                .map_err(|_| format!("NUMERIC integer part too large in `{raw}`"))?;
            for chunk in padded.as_bytes().chunks(4) {
                let d: i16 = std::str::from_utf8(chunk)
                    .ok()
                    .and_then(|c| c.parse().ok())
                    .ok_or_else(|| format!("invalid NUMERIC digit in `{raw}`"))?;
                digits.push(d);
            }
        }

        if !frac_trimmed.is_empty() {
            let pad = (4 - (frac_trimmed.len() % 4)) % 4;
            let mut padded = String::with_capacity(frac_trimmed.len() + pad);
            padded.push_str(frac_trimmed);
            for _ in 0..pad {
                padded.push('0');
            }
            if int_trimmed.is_empty() {
                weight = -1;
            }
            for chunk in padded.as_bytes().chunks(4) {
                let d: i16 = std::str::from_utf8(chunk)
                    .ok()
                    .and_then(|c| c.parse().ok())
                    .ok_or_else(|| format!("invalid NUMERIC digit in `{raw}`"))?;
                if digits.is_empty() && d == 0 {
                    weight -= 1;
                } else {
                    digits.push(d);
                }
            }
        }

        while digits.last() == Some(&0) {
            digits.pop();
        }

        Ok(Self {
            weight,
            sign: if negative && !digits.is_empty() {
                0x4000
            } else {
                0x0000
            },
            dscale,
            digits,
        })
    }

    fn encode_binary(&self, out: &mut Vec<u8>) {
        let ndigits = self.digits.len() as i16;
        out.extend_from_slice(&ndigits.to_be_bytes());
        out.extend_from_slice(&self.weight.to_be_bytes());
        out.extend_from_slice(&self.sign.to_be_bytes());
        out.extend_from_slice(&self.dscale.to_be_bytes());
        for d in &self.digits {
            out.extend_from_slice(&d.to_be_bytes());
        }
    }
}

#[cfg(feature = "postgres")]
impl postgres::types::ToSql for PgNumeric {
    fn to_sql(
        &self,
        _ty: &postgres::types::Type,
        out: &mut postgres::types::private::BytesMut,
    ) -> Result<postgres::types::IsNull, Box<dyn std::error::Error + Sync + Send>> {
        let mut buf = Vec::with_capacity(8 + self.digits.len() * 2);
        self.encode_binary(&mut buf);
        out.extend_from_slice(&buf);
        Ok(postgres::types::IsNull::No)
    }

    fn accepts(ty: &postgres::types::Type) -> bool {
        *ty == postgres::types::Type::NUMERIC
    }

    postgres::types::to_sql_checked!();
}

#[cfg(feature = "postgres")]
fn sql_param_to_pg(
    p: &SqlParam,
    target: Option<&postgres::types::Type>,
) -> Result<Box<dyn postgres::types::ToSql + Sync>, String> {
    use postgres::types::Type;
    match target {
        Some(t) if *t == Type::INT4 => match p {
            SqlParam::Null => Ok(Box::new(Option::<i32>::None)),
            SqlParam::Int(i) => Ok(Box::new(
                i32::try_from(*i).map_err(|_| format!("INT4 overflow for `{i}`"))?,
            )),
            SqlParam::Float(f) => Ok(Box::new(*f as i32)),
            SqlParam::Bool(b) => Ok(Box::new(i32::from(*b))),
            SqlParam::Text(s) => Ok(Box::new(
                s.trim()
                    .parse::<i32>()
                    .map_err(|e| format!("invalid INT4 `{s}`: {e}"))?,
            )),
            SqlParam::Blob(_) => Err("cannot bind BLOB to PostgreSQL INT4".into()),
        },
        Some(t) if *t == Type::INT8 => match p {
            SqlParam::Null => Ok(Box::new(Option::<i64>::None)),
            SqlParam::Int(i) => Ok(Box::new(*i)),
            SqlParam::Float(f) => Ok(Box::new(*f as i64)),
            SqlParam::Bool(b) => Ok(Box::new(i64::from(*b))),
            SqlParam::Text(s) => Ok(Box::new(
                s.trim()
                    .parse::<i64>()
                    .map_err(|e| format!("invalid INT8 `{s}`: {e}"))?,
            )),
            SqlParam::Blob(_) => Err("cannot bind BLOB to PostgreSQL INT8".into()),
        },
        Some(t) if *t == Type::FLOAT8 => match p {
            SqlParam::Null => Ok(Box::new(Option::<f64>::None)),
            SqlParam::Float(f) => Ok(Box::new(*f)),
            SqlParam::Int(i) => Ok(Box::new(*i as f64)),
            SqlParam::Text(s) => Ok(Box::new(
                s.trim()
                    .parse::<f64>()
                    .map_err(|e| format!("invalid FLOAT8 `{s}`: {e}"))?,
            )),
            SqlParam::Bool(b) => Ok(Box::new(if *b { 1.0_f64 } else { 0.0_f64 })),
            SqlParam::Blob(_) => Err("cannot bind BLOB to PostgreSQL FLOAT8".into()),
        },
        Some(t) if *t == Type::BOOL => match p {
            SqlParam::Null => Ok(Box::new(Option::<bool>::None)),
            SqlParam::Bool(b) => Ok(Box::new(*b)),
            SqlParam::Int(i) => Ok(Box::new(*i != 0)),
            SqlParam::Text(s) => Ok(Box::new(s == "X" || s.eq_ignore_ascii_case("true"))),
            SqlParam::Float(f) => Ok(Box::new(*f != 0.0)),
            SqlParam::Blob(_) => Err("cannot bind BLOB to PostgreSQL BOOL".into()),
        },
        Some(t) if *t == Type::BYTEA => match p {
            SqlParam::Null => Ok(Box::new(Option::<Vec<u8>>::None)),
            SqlParam::Blob(b) => Ok(Box::new(b.clone())),
            SqlParam::Text(s) => Ok(Box::new(s.as_bytes().to_vec())),
            other => Err(format!("cannot bind `{other:?}` to PostgreSQL BYTEA")),
        },
        Some(t) if *t == Type::NUMERIC => match p {
            SqlParam::Null => Ok(Box::new(Option::<PgNumeric>::None)),
            SqlParam::Int(i) => Ok(Box::new(PgNumeric::parse(&i.to_string())?)),
            SqlParam::Float(f) => Ok(Box::new(PgNumeric::parse(&f.to_string())?)),
            SqlParam::Text(s) => Ok(Box::new(PgNumeric::parse(s)?)),
            SqlParam::Bool(b) => Ok(Box::new(PgNumeric::parse(if *b { "1" } else { "0" })?)),
            SqlParam::Blob(_) => Err("cannot bind BLOB to PostgreSQL NUMERIC".into()),
        },
        _ => match p {
            SqlParam::Null => Ok(Box::new(Option::<String>::None)),
            SqlParam::Text(s) => Ok(Box::new(s.clone())),
            SqlParam::Int(i) => Ok(Box::new(i.to_string())),
            SqlParam::Float(f) => Ok(Box::new(f.to_string())),
            SqlParam::Bool(b) => Ok(Box::new(if *b { "true" } else { "false" }.to_string())),
            SqlParam::Blob(b) => Ok(Box::new(String::from_utf8_lossy(b).into_owned())),
        },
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
        PgColKind::Packed => row
            .try_get::<_, Option<String>>(idx)
            .ok()
            .flatten()
            .map_or(serde_json::Value::Null, crate::storage::decimal_str_to_json),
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

    #[cfg(feature = "postgres")]
    #[test]
    fn encodes_postgres_numeric_binary_format_exactly() {
        let zero = PgNumeric::parse("0.00").unwrap();
        assert_eq!(zero.digits, Vec::<i16>::new());
        assert_eq!(zero.dscale, 2);
        assert_eq!(zero.sign, 0x0000);

        let price = PgNumeric::parse("19.99").unwrap();
        assert_eq!(price.weight, 0);
        assert_eq!(price.sign, 0x0000);
        assert_eq!(price.dscale, 2);
        assert_eq!(price.digits, vec![19, 9900]);

        let tiny = PgNumeric::parse("0.00005").unwrap();
        assert_eq!(tiny.weight, -2);
        assert_eq!(tiny.dscale, 5);
        assert_eq!(tiny.digits, vec![5000]);

        let high_prec = PgNumeric::parse("-12345678901234.5678").unwrap();
        assert_eq!(high_prec.weight, 3);
        assert_eq!(high_prec.sign, 0x4000);
        assert_eq!(high_prec.dscale, 4);
        assert_eq!(high_prec.digits, vec![12, 3456, 7890, 1234, 5678]);

        let mut wire = Vec::new();
        high_prec.encode_binary(&mut wire);
        assert_eq!(wire.len(), 8 + 5 * 2);
        assert_eq!(i16::from_be_bytes([wire[0], wire[1]]), 5);
        assert_eq!(i16::from_be_bytes([wire[2], wire[3]]), 3);
        assert_eq!(u16::from_be_bytes([wire[4], wire[5]]), 0x4000);
        assert_eq!(i16::from_be_bytes([wire[6], wire[7]]), 4);
    }

    #[test]
    fn decimal_str_to_json_preserves_high_precision() {
        assert_eq!(
            crate::storage::decimal_str_to_json("19.99".into()),
            serde_json::json!(19.99)
        );
        assert_eq!(
            crate::storage::decimal_str_to_json("1234567890123.45".into()),
            serde_json::json!(1_234_567_890_123.45)
        );
        assert_eq!(
            crate::storage::decimal_str_to_json("12345678901234.5678".into()),
            serde_json::json!("12345678901234.5678")
        );
    }
}
