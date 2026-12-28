# abap-cloud-rs

Pure-Rust ABAP Cloud (`abap_for_cloud_development`, Language Version 5) & ABAP CDS (`DDLS`) compiler, Gatekeeper, Language Intelligence engine, deterministic bytecode VM, and in-memory relational engine compiled to WebAssembly (`wasm32-unknown-unknown`).

## Capabilities

- **Lossless Lexer & CST Parser (`vendor/abap-syntax`, `vendor/kirigami-parser`)** — MIT-licensed, error-tolerant `rowan` syntax trees for ABAP and all 5 CDS dialects (`DDLS`, `DDLX`, `DCL`, `BDEF`, `SRVD`).
- **ABAP Cloud Gatekeeper & Dual-Mode HIR (`crates/abap-cloud-hir`)**:
  - **Scratchpad Mode** (zero-shift source spans, implicit `out`) + **Strict ADT Class Mode** (`if_oo_adt_classrun`) + 1-click **Expand to ADT Class**.
  - Rejects classic R/3 statements (`WRITE`, `PERFORM`, `MOVE`, `REPORT`, `TABLES`, `OCCURS`, `EXEC SQL`) with educational diagnostics and **1-click Quick Fixes**.
  - **IDE Intelligence (`intel.rs`):** Context-sensitive semantic token highlighting (ABAP + CDS), static inline-type inference (`FINAL(...)`, `DATA(...)`, `SELECT ... INTO TABLE @FINAL(...)`), hover type cards, and context-aware autocomplete (`->`, `=>`, `-`, `itab[ ... ]`, `VALUE`, CDS `@` annotations).
- **Pure-Rust Relational Engine + Pre-Seeded `/DMO/` Flight DB (`crates/abap-cloud-vm`)**:
  - Pre-seeded `/DMO/CARRIER`, `/DMO/CONNECTION`, `/DMO/FLIGHT`, `/DMO/AGENCY`, `/DMO/CUSTOMER`, `/DMO/TRAVEL`, `/DMO/BOOKING` (plus `/DMO/I_*` released views).
  - **Executable ABAP CDS View Entities (`DEFINE VIEW ENTITY`):** Joins, associations (`_Customer.last_name` auto-lowered to on-demand `LEFT OUTER JOIN`s), `$projection`, `$parameters`, `$session`, `CAST`, `CASE`, built-in SQL/date functions (`dats_add_days`, `coalesce`, `concat_with_space`, ...), `GROUP BY`, `HAVING`, `UNION`, and view-on-view stacking.
  - **ABAP Cloud SQL (`SELECT` + CTEs + Window Functions + DML):** `WITH +cte AS ( SELECT ... )`, `ROW_NUMBER( ) / RANK( ) / DENSE_RANK( ) / SUM( ) / AVG( ) OVER( PARTITION BY ... ORDER BY ... )`, correlated `EXISTS` & `IN ( SELECT ... )` subqueries, `FOR ALL ENTRIES IN @lt_itab`, `IN @lr_range` selection tables, `UNION [ALL]` / `INTERSECT` / `EXCEPT`, `CURRENCY_CONVERSION` & `UNIT_CONVERSION`, **`SELECT ... FROM @lt_itab`**, `UPDATE ... SET`, and **ADT-style `F8` Data Preview** (`previewEntityJson`).
- **ABAP 2611 / 2702 / 2027 Next-Gen Syntax & Released Cloud Standard Library**:
  - **ABAP 2611 / 2702 Language Additions:** Typed literals (``string`...` ``, ``d`20271231` ``, ``t`1253` ``, ``b`true` ``, ``int8`...` ``), native Boolean datatype `TYPE b` (`true` / `false`) and first-class Boolean Value Expressions in all expression positions, polymorphic structures (`TYPES ... TYPE ANY STRUCTURE CONTAINING ...`), `IS [NOT] COMPATIBLE WITH` & `CASE DATA TYPE OF`, `DELETE DUPLICATES FROM itab` without sorting, self-recursive & circular structure references (`TYPE REF TO ty_node`), `CALL TRANSFORMATION id OPTIONS name_handling = 'lower_camel_case'`, `CL_CSV_WRITER`, and RAP `READ ENTITY ... WITH CHANGES` (`TYPE TABLE FOR READ CHANGES`, `%chg`, `if_abap_behv=>cop`).
  - **Released Cloud APIs (`stdlib_classes.rs` & `stdlib.rs`):** `/ui2/cl_json`, `xco_cp_json`, `cl_system_uuid`, `cl_abap_typedescr` / `cl_abap_structdescr` / `cl_abap_tabledescr` (RTTI), `cl_abap_regex` & `cl_abap_matcher` + PCRE built-ins (`matches`, `match`, `replace`, `find`, `count`), `cl_abap_random_int`, `cl_abap_conv_codepage`, `cl_abap_char_utilities`, `cl_abap_context_info`, `cl_abap_tstmp`, `utclong_*`, `segment`, `to_mixed` / `from_mixed`, `shift_left` / `shift_right`, `distance`, `LET ... IN`, `RANGE OF`, and `LOOP AT ... GROUP BY` / `LOOP AT GROUP`.
- **Managed RAP Runtime (`BDEF` + Behavior Pools + EML in `bdef_lower.rs`, `eml_lower.rs`, `rap_exec.rs`)**:
  - Parses `.bdef.asbdef` behavior definitions (`create`, `update`, `delete`, `field ( readonly, mandatory, numbering : managed )`, `action ... result [1] $self`, `determination ... on modify|save`, `validation ... on save`, `mapping for <dbtab>`).
  - Synthesizes **RAP Derived Types** (`TYPE TABLE FOR CREATE/UPDATE/DELETE/READ RESULT/ACTION IMPORT/ACTION RESULT`, `TYPE RESPONSE FOR MAPPED/FAILED/REPORTED`, `%cid`, `%tky`, `%param`, `%msg`, `%control`) — visible on hover and autocomplete in the editor!
  - Executes `MODIFY ENTITIES`, `READ ENTITIES`, `COMMIT ENTITIES`, and `ROLLBACK ENTITIES` against an in-memory **RAP Transactional Buffer**, dispatching `cl_abap_behavior_handler` local handler methods (`FOR MODIFY`, `FOR DETERMINE`, `FOR VALIDATE`) and enforcing the RAP Save Sequence.
- **Deterministic Fuel-Capped Bytecode VM & ABAP Unit Runner**:
  - Exact `TYPE p LENGTH l DECIMALS d` commercial rounding, proleptic Gregorian `d` arithmetic, `Rc::make_mut` copy-on-write internal tables, row-mutating `FIELD-SYMBOLS`, OO inheritance/polymorphism, `TRY/CATCH/CLEANUP` stack unwinding, `if_oo_adt_classrun_out` console tables, and `FOR TESTING` ABAP Unit (`cl_abap_unit_assert`).
- **Interactive Time-Travel ABAP Debugger (`/h` in `debug.rs` & `debugWorkspaceJson`)**:
  - Deterministic statement-level execution trace with **zero `SharedArrayBuffer` / COOP-COEP header requirements** (safe for any `developers.sap.com` tutorial page or iframe).
  - Supports clickable CodeMirror 6 red `●` gutter breakpoints across tabs, explicit `BREAK-POINT.` statements, **`◀ Step Back` (reverse time-travel)**, `Step Into (F5)`, `Step Over (F6)`, `Step Out (F7)`, `▶ Continue (F8)`, live `sy` strip, Call Stack, **Live Uncommitted RAP Transactional Buffer view**, and expandable Variable & Internal Table inspectors.
  - Total WASM binary size: **`~424 KB` gzipped** (`#forbid(unsafe_code)` across all core crates, zero C/SQLite dependencies, zero JS `eval`).

## Development & Verification

```bash
# Run all 114 workspace unit, property, and golden conformance tests
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Build optimized WebAssembly bundle (populates both playground-poc/ and web-ide/)
bash scripts/build-wasm.sh
npm --prefix playground-poc test

# Start the SAP Fiori Horizon Web IDE (`@sap-tutorials/abap-playground`) at http://localhost:5180
npm --prefix web-ide run dev

# Production build & Vitest suite for the Fiori Web IDE
npm --prefix web-ide run build
npx --prefix web-ide vitest run src/__tests__/ide-utils.test.ts
```

## Licensing

Copyright 2026 SAP SE or an SAP affiliate company and abap-cloud-rs contributors (`Apache-2.0`). Vendored parser crates under `vendor/` are Copyright 2026 Nils Lutz (`MIT`); see [`REUSE.toml`](REUSE.toml).
