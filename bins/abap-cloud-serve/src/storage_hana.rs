//! Direct SAP HANA / SAP HANA Cloud `StorageBackend` driver powered by pure-Rust `hdbconnect`.
//!
//! Enabled via `--features hana`. Supports:
//! - Explicit connection URL (`--hana hdbsqls://user:pass@host:443` or `HANA_URL` env var)
//! - Automatic SAP BTP Cloud Foundry / Kyma `VCAP_SERVICES` binding (`--hana vcap`)
//! - Native HANA DDL (`DECIMAL`, `NVARCHAR`), transactional `UPSERT ... WITH PRIMARY KEY`

#[cfg(feature = "hana")]
use std::collections::HashMap;
#[cfg(feature = "hana")]
use std::sync::Mutex;

#[cfg(feature = "hana")]
use abap_cloud_hir::{DdicTableSchema, ExternalTableDef};
#[cfg(feature = "hana")]
use abap_cloud_value::AbapType;
#[cfg(feature = "hana")]
use abap_cloud_vm::{
    SqlDialect, SqlParam, TableDelta, compile_create_table_ddl, compile_dml_delta_to_sql,
    quote_ident,
};

#[cfg(feature = "hana")]
use crate::storage::StorageBackend;

/// Parsed SAP HANA Cloud credentials from BTP `VCAP_SERVICES` (`hana` / `hana-cloud` / `hanatrial`).
#[cfg_attr(not(any(feature = "hana", test)), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcapHanaCredentials {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub schema: Option<String>,
    pub certificate: Option<String>,
}

/// Extract SAP HANA credentials from a BTP `VCAP_SERVICES` JSON string (no hardcoded secrets).
#[cfg_attr(not(any(feature = "hana", test)), allow(dead_code))]
pub fn parse_vcap_hana_credentials(vcap_json: &str) -> Result<VcapHanaCredentials, String> {
    let root: serde_json::Value =
        serde_json::from_str(vcap_json).map_err(|e| format!("Invalid VCAP_SERVICES JSON: {e}"))?;
    let obj = root
        .as_object()
        .ok_or_else(|| "VCAP_SERVICES must be a JSON object".to_string())?;

    let binding = ["hana", "hana-cloud", "hanatrial", "user-provided"]
        .iter()
        .find_map(|key| {
            obj.get(*key)
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| {
                    arr.iter().find(|entry| {
                        entry
                            .get("credentials")
                            .and_then(|c| c.get("host"))
                            .is_some()
                    })
                })
        })
        .ok_or_else(|| "No SAP HANA binding found in VCAP_SERVICES".to_string())?;

    let creds = binding
        .get("credentials")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "Missing `credentials` in VCAP_SERVICES HANA binding".to_string())?;

    let str_field = |k: &str| -> Option<String> {
        creds
            .get(k)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    };

    let host = str_field("host").ok_or_else(|| "Missing HANA `host`".to_string())?;
    let port: u16 = match creds.get("port") {
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(443),
        Some(serde_json::Value::String(s)) => s.parse::<u16>().unwrap_or(443),
        _ => 443,
    };
    let user = str_field("user")
        .or_else(|| str_field("hdi_user"))
        .ok_or_else(|| "Missing HANA `user`".to_string())?;
    let password = str_field("password")
        .or_else(|| str_field("hdi_password"))
        .ok_or_else(|| "Missing HANA `password`".to_string())?;

    Ok(VcapHanaCredentials {
        host,
        port,
        user,
        password,
        schema: str_field("schema"),
        certificate: str_field("certificate"),
    })
}

/// Ensure bare `hdbsqls://` URLs without an explicit TLS certificate option default to
/// Mozilla's root certificates (required by `hdbconnect` for `hdbsqls://`).
#[cfg_attr(not(any(feature = "hana", test)), allow(dead_code))]
#[must_use]
pub fn normalize_hana_url(spec: &str) -> String {
    let trimmed = spec.trim();
    if trimmed.len() >= 10 && trimmed[..10].eq_ignore_ascii_case("hdbsqls://") {
        let lower = trimmed.to_ascii_lowercase();
        let has_tls_opt = [
            "tls_certificate_dir",
            "tls_certificate_env",
            "tls_certificate_direct",
            "use_mozillas_root_certificates",
            "insecure_omit_server_certificate_check",
        ]
        .iter()
        .any(|opt| lower.contains(opt));
        if !has_tls_opt {
            let sep = if trimmed.contains('?') { '&' } else { '?' };
            return format!("{trimmed}{sep}use_mozillas_root_certificates");
        }
    }
    trimmed.to_string()
}

/// Open a direct SAP HANA connection from an explicit `hdbsql[s]://...` URL or `"vcap"` (`VCAP_SERVICES`).
#[cfg(feature = "hana")]
pub fn open_hana_connection(spec: &str) -> Result<hdbconnect::Connection, String> {
    let mut target_schema: Option<String> = None;

    let conn = if spec.eq_ignore_ascii_case("vcap") {
        let vcap = std::env::var("VCAP_SERVICES").map_err(|_| {
            "VCAP_SERVICES environment variable is not set (required for `--hana vcap`)".to_string()
        })?;
        let creds = parse_vcap_hana_credentials(&vcap)?;
        target_schema = creds.schema.clone();
        let mut builder = hdbconnect::ConnectParams::builder();
        builder
            .hostname(&creds.host)
            .port(creds.port)
            .dbuser(&creds.user)
            .password(&creds.password);
        if let Some(cert) = &creds.certificate {
            builder.tls_with(hdbconnect::ServerCerts::Direct(cert.clone()));
        } else if creds.port == 443 {
            builder.tls_with(hdbconnect::ServerCerts::RootCertificates);
        }
        let params = builder
            .build()
            .map_err(|e| format!("Invalid SAP HANA VCAP ConnectParams: {e}"))?;
        hdbconnect::Connection::new(params)
            .map_err(|e| format!("SAP HANA Cloud connection failed: {e}"))?
    } else {
        let normalized = normalize_hana_url(spec);
        hdbconnect::Connection::new(normalized)
            .map_err(|e| format!("SAP HANA connection failed: {e}"))?
    };

    if let Some(schema_name) = &target_schema {
        conn.dml(format!("SET SCHEMA {}", quote_ident(schema_name)))
            .map_err(|e| format!("SAP HANA SET SCHEMA `{schema_name}` failed: {e}"))?;
    }

    Ok(conn)
}

#[cfg(feature = "hana")]
struct HanaTableMeta {
    table_name: String,
    def: ExternalTableDef,
    columns: Vec<(String, String, bool)>, // (abap_name, external_name, is_bool)
}

#[cfg(feature = "hana")]
pub struct HanaBackend {
    conn: Mutex<hdbconnect::Connection>,
    tables: HashMap<String, HanaTableMeta>,
    table_order: Vec<String>,
}

#[cfg(feature = "hana")]
impl HanaBackend {
    pub fn connect(
        spec: &str,
        tables: &[ExternalTableDef],
        initial_data: &HashMap<String, Vec<serde_json::Value>>,
    ) -> Result<Self, String> {
        let mut conn = open_hana_connection(spec)?;

        let mut meta_map = HashMap::new();
        let mut table_order = Vec::with_capacity(tables.len());

        for t in tables {
            let ddic = t.to_ddic_schema();

            // Authentic SAP HANA table existence check via SYS.TABLES (avoids non-portable IF NOT EXISTS)
            let exists_cnt: i64 = conn
                .prepare("SELECT COUNT(*) FROM SYS.TABLES WHERE SCHEMA_NAME = CURRENT_SCHEMA AND TABLE_NAME = ?")
                .and_then(|mut st| st.execute(&ddic.name))
                .and_then(hdbconnect::HdbResponse::into_result_set)
                .and_then(hdbconnect::ResultSet::try_into)
                .map_err(|e| format!("SAP HANA SYS.TABLES lookup failed for `{}`: {e}", ddic.name))?;

            if exists_cnt == 0 {
                // Strip `IF NOT EXISTS ` because SAP HANA uses `CREATE COLUMN TABLE` / `CREATE TABLE`
                let ddl = compile_create_table_ddl(&ddic, SqlDialect::Hana).replacen(
                    "CREATE TABLE IF NOT EXISTS ",
                    "CREATE COLUMN TABLE ",
                    1,
                );
                conn.dml(ddl)
                    .map_err(|e| format!("SAP HANA DDL failed for `{}`: {e}", ddic.name))?;
            }

            let columns: Vec<(String, String, bool)> = ddic
                .row_type
                .fields
                .iter()
                .map(|f| {
                    let ext = ddic
                        .external_field_names
                        .get(&f.name)
                        .cloned()
                        .unwrap_or_else(|| f.name.clone());
                    (f.name.clone(), ext, matches!(f.ty, AbapType::Bool))
                })
                .collect();

            // Seed initial rows only when the HANA table is empty
            if let Some(seed) = find_seed_rows(&ddic, initial_data)
                && !seed.is_empty()
            {
                let count_sql = format!("SELECT COUNT(*) FROM {}", quote_ident(&ddic.name));
                let existing: i64 = conn
                    .query(&count_sql)
                    .and_then(|rs| rs.try_into())
                    .map_err(|e| format!("SAP HANA count failed on `{}`: {e}", ddic.name))?;
                if existing == 0 {
                    let seed_delta = TableDelta {
                        table: ddic.name.clone(),
                        external_name: ddic.external_name.clone(),
                        inserted: seed,
                        updated: Vec::new(),
                        deleted: Vec::new(),
                    };
                    exec_hana_delta_tx(&mut conn, &[(&ddic, &seed_delta)])?;
                }
            }

            table_order.push(ddic.name.clone());
            meta_map.insert(
                ddic.name.clone(),
                HanaTableMeta {
                    table_name: ddic.name,
                    def: t.clone(),
                    columns,
                },
            );
        }

        Ok(Self {
            conn: Mutex::new(conn),
            tables: meta_map,
            table_order,
        })
    }
}

#[cfg(feature = "hana")]
impl StorageBackend for HanaBackend {
    fn backend_name(&self) -> &'static str {
        "hana"
    }

    fn load_snapshot(
        &self,
        only_tables: Option<&[String]>,
    ) -> Result<HashMap<String, Vec<serde_json::Value>>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "SAP HANA connection lock poisoned".to_string())?;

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
            let cols: Vec<String> = tmeta
                .columns
                .iter()
                .map(|(abap, _, _)| quote_ident(abap))
                .collect();
            let sql = format!(
                "SELECT {} FROM {}",
                cols.join(", "),
                quote_ident(&tmeta.table_name)
            );
            let rs = conn
                .query(&sql)
                .map_err(|e| format!("SAP HANA SELECT failed on `{tname}`: {e}"))?;

            let mut loaded = Vec::new();
            for row_res in rs {
                let row =
                    row_res.map_err(|e| format!("SAP HANA row fetch failed on `{tname}`: {e}"))?;
                let mut obj = serde_json::Map::with_capacity(tmeta.columns.len());
                for (val, (_, ext_name, is_bool)) in row.into_iter().zip(&tmeta.columns) {
                    obj.insert(ext_name.clone(), hdb_value_to_json(val, *is_bool));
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
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "SAP HANA connection lock poisoned".to_string())?;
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
        exec_hana_delta_tx(&mut conn, &pairs)
    }
}

#[cfg(feature = "hana")]
fn exec_hana_delta_tx(
    conn: &mut hdbconnect::Connection,
    pairs: &[(&DdicTableSchema, &TableDelta)],
) -> Result<(), String> {
    if pairs.is_empty() {
        return Ok(());
    }
    conn.set_auto_commit(false)
        .map_err(|e| format!("SAP HANA disable autocommit failed: {e}"))?;

    let run = (|| -> Result<(), String> {
        for (schema, delta) in pairs {
            let compiled = compile_dml_delta_to_sql(schema, delta, SqlDialect::Hana);
            for stmt_spec in compiled {
                let mut prep = conn
                    .prepare(&stmt_spec.sql)
                    .map_err(|e| format!("SAP HANA prepare `{}` failed: {e}", stmt_spec.sql))?;
                let descriptors = prep.parameter_descriptors();
                let in_types: Vec<hdbconnect::TypeId> = descriptors
                    .iter_in()
                    .map(hdbconnect::ParameterDescriptor::type_id)
                    .collect();
                let hdb_params: Vec<hdbconnect::HdbValue<'static>> = stmt_spec
                    .params
                    .iter()
                    .enumerate()
                    .map(|(i, p)| sql_param_to_hdb(p, in_types.get(i).copied()))
                    .collect();
                prep.execute_row(hdb_params)
                    .map_err(|e| format!("SAP HANA execute `{}` failed: {e}", stmt_spec.sql))?;
            }
        }
        conn.commit()
            .map_err(|e| format!("SAP HANA COMMIT failed: {e}"))?;
        Ok(())
    })();

    if run.is_err() {
        let _ = conn.rollback();
    }
    let _ = conn.set_auto_commit(true);
    run
}

#[cfg(feature = "hana")]
fn sql_param_to_hdb(
    p: &SqlParam,
    target: Option<hdbconnect::TypeId>,
) -> hdbconnect::HdbValue<'static> {
    use hdbconnect::{HdbValue, TypeId};
    match p {
        SqlParam::Null => HdbValue::NULL,
        SqlParam::Int(i) => {
            match target {
                Some(TypeId::TINYINT) => u8::try_from(*i)
                    .map_or_else(|_| HdbValue::STRING(i.to_string()), HdbValue::TINYINT),
                Some(TypeId::SMALLINT) => i16::try_from(*i)
                    .map_or_else(|_| HdbValue::STRING(i.to_string()), HdbValue::SMALLINT),
                Some(TypeId::INT) => i32::try_from(*i)
                    .map_or_else(|_| HdbValue::STRING(i.to_string()), HdbValue::INT),
                Some(TypeId::BIGINT) | None => HdbValue::BIGINT(*i),
                Some(TypeId::DOUBLE) => HdbValue::DOUBLE(*i as f64),
                Some(TypeId::REAL) => HdbValue::REAL(*i as f32),
                Some(TypeId::BOOLEAN) => HdbValue::BOOLEAN(*i != 0),
                // Covers DECIMAL/FIXED8/FIXED12/FIXED16 and NVARCHAR/VARCHAR losslessly.
                Some(_) => HdbValue::STRING(i.to_string()),
            }
        }
        SqlParam::Float(f) => match target {
            Some(TypeId::DOUBLE) | None => HdbValue::DOUBLE(*f),
            Some(TypeId::REAL) => HdbValue::REAL(*f as f32),
            // Send exact shortest decimal string for HANA DECIMAL/FIXED* columns so
            // HANA parses exact scale without binary-float truncation.
            Some(_) => HdbValue::STRING(f.to_string()),
        },
        SqlParam::Text(s) => HdbValue::STRING(s.clone()),
        SqlParam::Bool(b) => match target {
            Some(
                TypeId::BOOLEAN | TypeId::TINYINT | TypeId::SMALLINT | TypeId::INT | TypeId::BIGINT,
            )
            | None => HdbValue::BOOLEAN(*b),
            Some(_) => HdbValue::STRING(if *b { "true" } else { "false" }.into()),
        },
        SqlParam::Blob(b) => HdbValue::BINARY(b.clone()),
    }
}

#[cfg(feature = "hana")]
fn hdb_value_to_json(val: hdbconnect::HdbValue<'static>, is_bool: bool) -> serde_json::Value {
    use hdbconnect::HdbValue;
    match val {
        HdbValue::NULL => serde_json::Value::Null,
        HdbValue::BOOLEAN(b) => serde_json::Value::Bool(b),
        HdbValue::TINYINT(n) => {
            if is_bool {
                serde_json::Value::Bool(n != 0)
            } else {
                serde_json::json!(n)
            }
        }
        HdbValue::SMALLINT(n) => serde_json::json!(n),
        HdbValue::INT(n) => {
            if is_bool {
                serde_json::Value::Bool(n != 0)
            } else {
                serde_json::json!(n)
            }
        }
        HdbValue::BIGINT(n) => serde_json::json!(n),
        HdbValue::REAL(f) => serde_json::json!(f64::from(f)),
        HdbValue::DOUBLE(f) => serde_json::json!(f),
        HdbValue::DECIMAL(d) => crate::storage::decimal_str_to_json(d.to_string()),
        HdbValue::STRING(s) => serde_json::Value::String(s),
        other => serde_json::Value::String(format!("{other}")),
    }
}

#[cfg(feature = "hana")]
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
    fn parses_sap_btp_vcap_services_hana_cloud_binding() {
        let vcap = serde_json::json!({
            "hana": [{
                "name": "my-hdi-container",
                "credentials": {
                    "host": "zeus.hana.prod-eu10.hanacloud.ondemand.com",
                    "port": "443",
                    "user": "HDI_RT_USER",
                    "password": "test-placeholder-not-a-secret",
                    "schema": "APP_SCHEMA",
                    "certificate": "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----"
                }
            }]
        })
        .to_string();

        let creds = parse_vcap_hana_credentials(&vcap).expect("parsed VCAP HANA binding");
        assert_eq!(creds.host, "zeus.hana.prod-eu10.hanacloud.ondemand.com");
        assert_eq!(creds.port, 443);
        assert_eq!(creds.user, "HDI_RT_USER");
        assert_eq!(creds.schema.as_deref(), Some("APP_SCHEMA"));
        assert!(creds.certificate.is_some());
    }

    #[test]
    fn normalizes_bare_hdbsqls_url_with_default_root_certs() {
        assert_eq!(
            normalize_hana_url("hdbsqls://user:pass@host.hanacloud.ondemand.com:443"),
            "hdbsqls://user:pass@host.hanacloud.ondemand.com:443?use_mozillas_root_certificates"
        );
        assert_eq!(
            normalize_hana_url("hdbsqls://user:pass@host:443?currentschema=APP"),
            "hdbsqls://user:pass@host:443?currentschema=APP&use_mozillas_root_certificates"
        );
        assert_eq!(
            normalize_hana_url("hdbsqls://user:pass@host:443?tls_certificate_dir=/certs"),
            "hdbsqls://user:pass@host:443?tls_certificate_dir=/certs"
        );
        assert_eq!(
            normalize_hana_url("hdbsql://user:pass@localhost:39017"),
            "hdbsql://user:pass@localhost:39017"
        );
    }

    #[cfg(feature = "hana")]
    #[test]
    fn maps_sql_params_to_matching_hana_type_ids() {
        use hdbconnect::{HdbValue, TypeId};
        assert!(matches!(
            sql_param_to_hdb(&SqlParam::Int(42), Some(TypeId::INT)),
            HdbValue::INT(42)
        ));
        assert!(matches!(
            sql_param_to_hdb(&SqlParam::Int(42), Some(TypeId::BIGINT)),
            HdbValue::BIGINT(42)
        ));
        assert!(matches!(
            sql_param_to_hdb(&SqlParam::Float(19.99), Some(TypeId::FIXED8)),
            HdbValue::STRING(ref s) if s == "19.99"
        ));
        assert!(matches!(
            sql_param_to_hdb(&SqlParam::Int(100), Some(TypeId::DECIMAL)),
            HdbValue::STRING(ref s) if s == "100"
        ));
        assert!(matches!(
            sql_param_to_hdb(&SqlParam::Float(1.5), Some(TypeId::DOUBLE)),
            HdbValue::DOUBLE(f) if (f - 1.5).abs() < f64::EPSILON
        ));
    }
}
