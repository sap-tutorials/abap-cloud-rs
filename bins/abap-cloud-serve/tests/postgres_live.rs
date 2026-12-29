//! Opt-in live PostgreSQL integration tests for `abap-cloud-serve`.
//!
//! Gated by `POSTGRES_TEST_URL` (e.g. `postgres://postgres:postgres@127.0.0.1:5432/postgres`)
//! or `VCAP_SERVICES` (containing a PostgreSQL binding) so default `cargo test` runs
//! stay completely offline and fast.
//!
//! Run with:
//! ```bash
//! POSTGRES_TEST_URL="postgres://postgres:postgres@127.0.0.1:5432/postgres" \
//!   cargo test -p abap-cloud-serve --features postgres --test postgres_live -- --nocapture
//! ```

mod common;

use std::collections::HashMap;

use abap_cloud_hir::ExternalTableDef;
use abap_cloud_serve::storage::StorageBackend;
use abap_cloud_serve::storage_postgres::{
    PostgresBackend, open_postgres_client, parse_vcap_postgres_uri,
};
use abap_cloud_vm::{TableDelta, quote_ident};

use crate::common::{
    BackendTarget, col, dec_col, key_col, ledger_table_def, run_decimal_date_time_round_trip,
    run_odata_v4_restart_persistence, unique_table_prefix,
};

fn postgres_test_spec(test_name: &str) -> Option<String> {
    if let Ok(url) = std::env::var("POSTGRES_TEST_URL")
        && !url.trim().is_empty()
    {
        return Some(url);
    }
    if let Ok(vcap) = std::env::var("VCAP_SERVICES")
        && parse_vcap_postgres_uri(&vcap).is_ok()
    {
        return Some("vcap".into());
    }
    eprintln!(
        "skipping {test_name}: set POSTGRES_TEST_URL or VCAP_SERVICES to run live PostgreSQL tests"
    );
    None
}

/// Drops temporary test tables on scope exit (even on assertion failure).
struct PostgresCleanupGuard {
    spec: String,
    tables: Vec<String>,
}

impl PostgresCleanupGuard {
    fn new(spec: &str, tables: Vec<String>) -> Self {
        Self {
            spec: spec.to_string(),
            tables,
        }
    }
}

impl Drop for PostgresCleanupGuard {
    fn drop(&mut self) {
        if let Ok(mut client) = open_postgres_client(&self.spec) {
            for table in &self.tables {
                let _ = client.batch_execute(&format!(
                    "DROP TABLE IF EXISTS {} CASCADE",
                    quote_ident(table)
                ));
            }
        }
    }
}

#[test]
fn postgres_auto_provisions_table_types_composite_pk_and_on_conflict_upsert() {
    let Some(spec) = postgres_test_spec(
        "postgres_auto_provisions_table_types_composite_pk_and_on_conflict_upsert",
    ) else {
        return;
    };

    let table_name = format!("{}_DDL", unique_table_prefix());
    let _cleanup = PostgresCleanupGuard::new(&spec, vec![table_name.clone()]);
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

    let backend = PostgresBackend::connect(&spec, std::slice::from_ref(&table_def), &seed)
        .expect("PostgreSQL connect");
    assert_eq!(backend.backend_name(), "postgres");

    // 1. Inspect PostgreSQL information_schema for native SQL column types & composite PK
    let mut client = open_postgres_client(&spec).expect("PostgreSQL inspect client");
    let rows = client
        .query(
            "SELECT column_name, data_type FROM information_schema.columns \
             WHERE table_schema = current_schema() AND table_name = $1",
            &[&table_name],
        )
        .expect("information_schema.columns lookup");
    let col_map: HashMap<String, String> = rows
        .into_iter()
        .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
        .collect();
    assert_eq!(
        col_map.get("TENANT_ID").map(String::as_str),
        Some("character varying")
    );
    assert_eq!(col_map.get("QTY").map(String::as_str), Some("integer"));
    assert_eq!(col_map.get("BIG_SEQ").map(String::as_str), Some("bigint"));
    assert_eq!(col_map.get("AMOUNT").map(String::as_str), Some("numeric"));
    assert_eq!(
        col_map.get("HIGH_PREC").map(String::as_str),
        Some("numeric")
    );
    assert_eq!(col_map.get("ACTIVE").map(String::as_str), Some("boolean"));

    let pk_rows = client
        .query(
            "SELECT kcu.column_name \
             FROM information_schema.table_constraints tc \
             JOIN information_schema.key_column_usage kcu \
               ON tc.constraint_name = kcu.constraint_name \
              AND tc.table_schema = kcu.table_schema \
             WHERE tc.constraint_type = 'PRIMARY KEY' \
               AND tc.table_schema = current_schema() \
               AND tc.table_name = $1",
            &[&table_name],
        )
        .expect("information_schema PK lookup");
    let mut pk_cols: Vec<String> = pk_rows.into_iter().map(|r| r.get(0)).collect();
    pk_cols.sort();
    assert_eq!(pk_cols, vec!["DOC_ID", "TENANT_ID"]);

    // 2. Verify ON CONFLICT (...) DO UPDATE SET, UPDATE, and DELETE
    backend
        .apply_deltas(&[TableDelta {
            table: table_name.clone(),
            external_name: None,
            inserted: vec![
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
        .expect("PostgreSQL ON CONFLICT upsert");

    let snap = backend
        .load_snapshot(Some(std::slice::from_ref(&table_name)))
        .expect("load snapshot");
    assert_eq!(snap[&table_name].len(), 2);
    let r1 = snap[&table_name]
        .iter()
        .find(|r| r["tenant_id"] == "0100")
        .expect("tenant 0100 row");
    assert_eq!(r1["qty"], serde_json::json!(9));
    assert_eq!(r1["amount"], serde_json::json!(200.5));
    assert_eq!(r1["high_prec"], serde_json::json!("12345678901234.5678"));
    assert_eq!(r1["active"], serde_json::json!(false));

    backend
        .apply_deltas(&[TableDelta {
            table: table_name.clone(),
            external_name: None,
            inserted: Vec::new(),
            updated: Vec::new(),
            deleted: vec![serde_json::json!({ "tenant_id": "0200", "doc_id": "SEED-1" })],
        }])
        .expect("PostgreSQL DELETE delta");

    let snap_after = backend
        .load_snapshot(Some(std::slice::from_ref(&table_name)))
        .expect("load snapshot after delete");
    assert_eq!(snap_after[&table_name].len(), 1);
}

#[test]
fn postgres_decimal_date_time_and_boolean_abap_round_trip() {
    let Some(spec) = postgres_test_spec("postgres_decimal_date_time_and_boolean_abap_round_trip")
    else {
        return;
    };

    let table_name = format!("{}_TYP", unique_table_prefix());
    let _cleanup = PostgresCleanupGuard::new(&spec, vec![table_name.clone()]);
    run_decimal_date_time_round_trip(&BackendTarget::Postgres(spec), &table_name, true);
}

#[test]
fn postgres_multi_table_delta_rolls_back_atomically_on_constraint_error() {
    let Some(spec) =
        postgres_test_spec("postgres_multi_table_delta_rolls_back_atomically_on_constraint_error")
    else {
        return;
    };

    let prefix = unique_table_prefix();
    let parent_name = format!("{prefix}_PAR");
    let child_name = format!("{prefix}_CHD");
    let _cleanup = PostgresCleanupGuard::new(&spec, vec![child_name.clone(), parent_name.clone()]);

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

    let backend = PostgresBackend::connect(
        &spec,
        &[parent_def.clone(), child_def.clone()],
        &HashMap::new(),
    )
    .expect("PostgreSQL connect");

    {
        let mut client = open_postgres_client(&spec).expect("PostgreSQL alter client");
        let chk_name = format!("{prefix}_CHK");
        client
            .batch_execute(&format!(
                "ALTER TABLE {} ADD CONSTRAINT {} CHECK (\"AMOUNT\" >= 0)",
                quote_ident(&child_name),
                quote_ident(&chk_name)
            ))
            .expect("add CHECK constraint on PostgreSQL child table");
    }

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
        .expect_err("expected PostgreSQL CHECK constraint failure");
    assert!(
        err.contains("execute") || err.contains("CHECK") || err.contains("constraint"),
        "unexpected error: {err}"
    );

    let snap = backend
        .load_snapshot(None)
        .expect("load snapshot after rollback");
    assert!(snap[&parent_name].is_empty());
    assert!(snap[&child_name].is_empty());

    // Subsequent valid transaction commits cleanly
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
fn postgres_odata_v4_rap_dcl_expand_batch_persists_across_restarts() {
    let Some(spec) =
        postgres_test_spec("postgres_odata_v4_rap_dcl_expand_batch_persists_across_restarts")
    else {
        return;
    };

    let prefix = unique_table_prefix();
    let ord_table = format!("{prefix}_ORD");
    let itm_table = format!("{prefix}_ITM");
    let _cleanup = PostgresCleanupGuard::new(&spec, vec![itm_table.clone(), ord_table.clone()]);

    run_odata_v4_restart_persistence(&BackendTarget::Postgres(spec), &ord_table, &itm_table);
}
