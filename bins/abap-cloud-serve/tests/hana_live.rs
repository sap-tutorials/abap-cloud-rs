//! Opt-in live SAP HANA / SAP HANA Cloud integration tests for `abap-cloud-serve`.
//!
//! Gated by `HANA_TEST_URL` (e.g. `hdbsqls://user:pass@host:443`) or `VCAP_SERVICES`
//! (containing an SAP BTP HANA / HDI container binding) so default `cargo test` runs
//! stay completely offline and fast.
//!
//! Run with:
//! ```bash
//! HANA_TEST_URL="hdbsqls://user:pass@host:443" \
//!   cargo test -p abap-cloud-serve --features hana --test hana_live -- --nocapture
//! ```

mod common;

use std::collections::HashMap;

use abap_cloud_hir::ExternalTableDef;
use abap_cloud_serve::storage::StorageBackend;
use abap_cloud_serve::storage_hana::{
    HanaBackend, open_hana_connection, parse_vcap_hana_credentials,
};
use abap_cloud_vm::{TableDelta, quote_ident};

use crate::common::{
    BackendTarget, col, dec_col, key_col, ledger_table_def, run_decimal_date_time_round_trip,
    run_odata_v4_restart_persistence, unique_table_prefix,
};

fn hana_test_spec(test_name: &str) -> Option<String> {
    if let Ok(url) = std::env::var("HANA_TEST_URL")
        && !url.trim().is_empty()
    {
        return Some(url);
    }
    if let Ok(vcap) = std::env::var("VCAP_SERVICES")
        && parse_vcap_hana_credentials(&vcap).is_ok()
    {
        return Some("vcap".into());
    }
    eprintln!(
        "skipping {test_name}: set HANA_TEST_URL or VCAP_SERVICES to run live SAP HANA Cloud tests"
    );
    None
}

/// Drops temporary test tables on scope exit (even on assertion failure) so the target
/// SAP HANA Cloud HDI container remains clean.
struct HanaCleanupGuard {
    spec: String,
    tables: Vec<String>,
}

impl HanaCleanupGuard {
    fn new(spec: &str, tables: Vec<String>) -> Self {
        Self {
            spec: spec.to_string(),
            tables,
        }
    }
}

impl Drop for HanaCleanupGuard {
    fn drop(&mut self) {
        if let Ok(conn) = open_hana_connection(&self.spec) {
            for table in &self.tables {
                let _ = conn.dml(format!("DROP TABLE {}", quote_ident(table)));
            }
        }
    }
}

#[test]
fn hana_auto_provisions_column_table_types_composite_pk_and_dml() {
    let Some(spec) = hana_test_spec("hana_auto_provisions_column_table_types_composite_pk_and_dml")
    else {
        return;
    };

    let table_name = format!("{}_DDL", unique_table_prefix());
    let _cleanup = HanaCleanupGuard::new(&spec, vec![table_name.clone()]);
    let table_def = ledger_table_def(&table_name);

    let seed = HashMap::from([(
        table_name.clone(),
        vec![serde_json::json!({
            "tenant_id": "0100",
            "doc_id": "SEED-1",
            "qty": 5,
            "big_seq": 10000000001_i64,
            "amount": 123.45,
            "high_prec": "12345678901234.5678",
            "doc_date": "2026-12-29",
            "doc_time": "09:15:30",
            "active": true
        })],
    )]);

    let backend =
        HanaBackend::connect(&spec, std::slice::from_ref(&table_def), &seed).expect("HANA connect");
    assert_eq!(backend.backend_name(), "hana");

    // 1. Verify HANA system catalog: COLUMN table, native SQL types, and composite PRIMARY KEY
    let conn = open_hana_connection(&spec).expect("HANA inspect connection");
    let is_col_table: String = conn
        .prepare(
            "SELECT IS_COLUMN_TABLE FROM SYS.TABLES \
             WHERE SCHEMA_NAME = CURRENT_SCHEMA AND TABLE_NAME = ?",
        )
        .and_then(|mut st| st.execute(&table_name))
        .and_then(hdbconnect::HdbResponse::into_result_set)
        .and_then(hdbconnect::ResultSet::try_into)
        .expect("SYS.TABLES lookup");
    assert_eq!(is_col_table, "TRUE", "expected CREATE COLUMN TABLE");

    let col_types: Vec<(String, String)> = conn
        .prepare(
            "SELECT COLUMN_NAME, DATA_TYPE_NAME FROM SYS.TABLE_COLUMNS \
             WHERE SCHEMA_NAME = CURRENT_SCHEMA AND TABLE_NAME = ? ORDER BY POSITION",
        )
        .and_then(|mut st| st.execute(&table_name))
        .and_then(hdbconnect::HdbResponse::into_result_set)
        .and_then(hdbconnect::ResultSet::try_into)
        .expect("SYS.TABLE_COLUMNS lookup");
    let col_map: HashMap<String, String> = col_types.into_iter().collect();
    assert_eq!(
        col_map.get("TENANT_ID").map(String::as_str),
        Some("NVARCHAR")
    );
    assert_eq!(col_map.get("DOC_ID").map(String::as_str), Some("NVARCHAR"));
    assert_eq!(col_map.get("QTY").map(String::as_str), Some("INTEGER"));
    assert_eq!(col_map.get("BIG_SEQ").map(String::as_str), Some("BIGINT"));
    assert_eq!(col_map.get("AMOUNT").map(String::as_str), Some("DECIMAL"));
    assert_eq!(
        col_map.get("HIGH_PREC").map(String::as_str),
        Some("DECIMAL")
    );
    assert_eq!(col_map.get("ACTIVE").map(String::as_str), Some("BOOLEAN"));

    let mut pk_cols: Vec<String> = conn
        .prepare(
            "SELECT COLUMN_NAME FROM SYS.CONSTRAINTS \
             WHERE SCHEMA_NAME = CURRENT_SCHEMA AND TABLE_NAME = ? AND IS_PRIMARY_KEY = 'TRUE'",
        )
        .and_then(|mut st| st.execute(&table_name))
        .and_then(hdbconnect::HdbResponse::into_result_set)
        .and_then(hdbconnect::ResultSet::try_into)
        .expect("SYS.CONSTRAINTS PK lookup");
    pk_cols.sort();
    assert_eq!(pk_cols, vec!["DOC_ID", "TENANT_ID"]);

    // 2. Verify UPSERT ... WITH PRIMARY KEY (insert + conflict overwrite), UPDATE, and DELETE
    backend
        .apply_deltas(&[TableDelta {
            table: table_name.clone(),
            external_name: None,
            inserted: vec![
                // Conflict on composite PK (0100, SEED-1) -> UPSERT overwrites qty & amount
                serde_json::json!({
                    "tenant_id": "0100",
                    "doc_id": "SEED-1",
                    "qty": 9,
                    "big_seq": 10000000002_i64,
                    "amount": 200.50,
                    "high_prec": "12345678901234.5678",
                    "doc_date": "2026-12-29",
                    "doc_time": "09:15:30",
                    "active": false
                }),
                serde_json::json!({
                    "tenant_id": "0200",
                    "doc_id": "SEED-1",
                    "qty": 1,
                    "big_seq": 2,
                    "amount": 10.00,
                    "high_prec": "0.0001",
                    "doc_date": "2026-12-30",
                    "doc_time": "10:00:00",
                    "active": true
                }),
            ],
            updated: Vec::new(),
            deleted: Vec::new(),
        }])
        .expect("HANA UPSERT delta");

    let snap = backend
        .load_snapshot(Some(std::slice::from_ref(&table_name)))
        .expect("load snapshot");
    let rows = &snap[&table_name];
    assert_eq!(
        rows.len(),
        2,
        "composite PK allows same DOC_ID across tenants"
    );
    let r1 = rows
        .iter()
        .find(|r| r["tenant_id"] == "0100")
        .expect("tenant 0100 row");
    assert_eq!(r1["qty"], serde_json::json!(9));
    assert_eq!(r1["amount"], serde_json::json!(200.5));
    assert_eq!(r1["active"], serde_json::json!(false));

    // Delete one composite-key row and verify only the other remains
    backend
        .apply_deltas(&[TableDelta {
            table: table_name.clone(),
            external_name: None,
            inserted: Vec::new(),
            updated: Vec::new(),
            deleted: vec![serde_json::json!({ "tenant_id": "0200", "doc_id": "SEED-1" })],
        }])
        .expect("HANA DELETE delta");

    let snap_after = backend
        .load_snapshot(Some(std::slice::from_ref(&table_name)))
        .expect("load snapshot after delete");
    assert_eq!(snap_after[&table_name].len(), 1);
    assert_eq!(snap_after[&table_name][0]["tenant_id"], "0100");
}

#[test]
fn hana_decimal_date_time_and_boolean_abap_round_trip() {
    let Some(spec) = hana_test_spec("hana_decimal_date_time_and_boolean_abap_round_trip") else {
        return;
    };

    let table_name = format!("{}_TYP", unique_table_prefix());
    let _cleanup = HanaCleanupGuard::new(&spec, vec![table_name.clone()]);
    run_decimal_date_time_round_trip(&BackendTarget::Hana(spec), &table_name, true);
}

#[test]
fn hana_multi_table_delta_rolls_back_atomically_on_constraint_error() {
    let Some(spec) =
        hana_test_spec("hana_multi_table_delta_rolls_back_atomically_on_constraint_error")
    else {
        return;
    };

    let prefix = unique_table_prefix();
    let parent_name = format!("{prefix}_PAR");
    let child_name = format!("{prefix}_CHD");
    let _cleanup = HanaCleanupGuard::new(&spec, vec![child_name.clone(), parent_name.clone()]);

    let parent_def = ExternalTableDef {
        name: parent_name.clone(),
        external_name: None,
        key_fields: vec!["ID".into()],
        columns: vec![key_col("ID", "char", Some(16)), col("TITLE", "string")],
    };
    let child_def = ExternalTableDef {
        name: child_name.clone(),
        external_name: None,
        key_fields: vec!["ID".into()],
        columns: vec![key_col("ID", "char", Some(16)), dec_col("AMOUNT", 8, 2)],
    };

    let backend = HanaBackend::connect(
        &spec,
        &[parent_def.clone(), child_def.clone()],
        &HashMap::new(),
    )
    .expect("HANA connect");

    // Add a real HANA CHECK constraint on the second table so the 2nd delta fails mid-transaction.
    {
        let conn = open_hana_connection(&spec).expect("HANA alter connection");
        let chk_name = format!("{prefix}_CHK");
        conn.dml(format!(
            "ALTER TABLE {} ADD CONSTRAINT {} CHECK (\"AMOUNT\" >= 0)",
            quote_ident(&child_name),
            quote_ident(&chk_name)
        ))
        .expect("add CHECK constraint on HANA child table");
    }

    // Apply a 2-table batch: valid parent insert + constraint-violating child insert.
    let err = backend
        .apply_deltas(&[
            TableDelta {
                table: parent_name.clone(),
                external_name: None,
                inserted: vec![serde_json::json!({ "id": "P-FAIL", "title": "Must Roll Back" })],
                updated: Vec::new(),
                deleted: Vec::new(),
            },
            TableDelta {
                table: child_name.clone(),
                external_name: None,
                inserted: vec![serde_json::json!({ "id": "C-FAIL", "amount": -1.00 })],
                updated: Vec::new(),
                deleted: Vec::new(),
            },
        ])
        .expect_err("expected HANA CHECK constraint failure");
    assert!(
        err.contains("execute") || err.contains("CHECK") || err.contains("constraint"),
        "unexpected error: {err}"
    );

    // Parent insert MUST have been rolled back atomically!
    let snap = backend
        .load_snapshot(None)
        .expect("load snapshot after rollback");
    assert!(
        snap[&parent_name].is_empty(),
        "parent row leaked despite rollback: {:?}",
        snap[&parent_name]
    );
    assert!(
        snap[&child_name].is_empty(),
        "child row leaked despite rollback: {:?}",
        snap[&child_name]
    );

    // Connection must remain healthy and commit subsequent valid multi-table deltas.
    backend
        .apply_deltas(&[
            TableDelta {
                table: parent_name.clone(),
                external_name: None,
                inserted: vec![serde_json::json!({ "id": "P-OK", "title": "Committed" })],
                updated: Vec::new(),
                deleted: Vec::new(),
            },
            TableDelta {
                table: child_name.clone(),
                external_name: None,
                inserted: vec![serde_json::json!({ "id": "C-OK", "amount": 25.50 })],
                updated: Vec::new(),
                deleted: Vec::new(),
            },
        ])
        .expect("valid multi-table commit after rollback");

    let committed = backend
        .load_snapshot(None)
        .expect("load committed snapshot");
    assert_eq!(committed[&parent_name].len(), 1);
    assert_eq!(committed[&child_name].len(), 1);
}

#[test]
fn hana_odata_v4_rap_dcl_expand_batch_persists_across_restarts() {
    let Some(spec) = hana_test_spec("hana_odata_v4_rap_dcl_expand_batch_persists_across_restarts")
    else {
        return;
    };

    let prefix = unique_table_prefix();
    let ord_table = format!("{prefix}_ORD");
    let itm_table = format!("{prefix}_ITM");
    let _cleanup = HanaCleanupGuard::new(&spec, vec![itm_table.clone(), ord_table.clone()]);

    run_odata_v4_restart_persistence(&BackendTarget::Hana(spec), &ord_table, &itm_table);
}
