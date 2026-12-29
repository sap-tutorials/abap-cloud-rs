//! Offline SQLite parity check verifying that the shared ABAP, CDS, BDEF, DCL, SRVD,
//! `$expand`, `$batch`, and typed round-trip fixtures used by `hana_live` and `postgres_live`
//! compile and pass end-to-end across server restarts.

mod common;

use std::path::PathBuf;

use crate::common::{
    BackendTarget, run_decimal_date_time_round_trip, run_odata_v4_restart_persistence,
    unique_table_prefix,
};

struct TempSqliteGuard(PathBuf);

impl Drop for TempSqliteGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_file(self.0.with_extension("sqlite3-wal"));
        let _ = std::fs::remove_file(self.0.with_extension("sqlite3-shm"));
    }
}

#[test]
fn shared_decimal_date_time_harness_passes_on_sqlite() {
    let prefix = unique_table_prefix();
    let db_path = std::env::temp_dir().join(format!("{prefix}_typ.sqlite3"));
    let _guard = TempSqliteGuard(db_path.clone());
    let table_name = format!("{prefix}_TYP");
    // SQLite stores PackedDecimal as IEEE-754 REAL; HANA (DECIMAL) and Postgres (NUMERIC)
    // additionally assert 18-digit exact high-precision decimals.
    run_decimal_date_time_round_trip(&BackendTarget::Sqlite(db_path), &table_name, false);
}

#[test]
fn shared_odata_v4_rap_dcl_expand_batch_harness_passes_on_sqlite() {
    let prefix = unique_table_prefix();
    let db_path = std::env::temp_dir().join(format!("{prefix}_odata.sqlite3"));
    let _guard = TempSqliteGuard(db_path.clone());
    let ord_table = format!("{prefix}_ORD");
    let itm_table = format!("{prefix}_ITM");
    run_odata_v4_restart_persistence(&BackendTarget::Sqlite(db_path), &ord_table, &itm_table);
}
