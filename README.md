# abap-cloud-rs

Educational pure-Rust **ABAP Cloud** (`abap_for_cloud_development`, Language Version 5) & **ABAP CDS** (`DDLS` / `BDEF`) WebAssembly playground powering interactive tutorials and the Fiori Horizon Web IDE on [`developers.sap.com`](https://developers.sap.com).

> **Educational Sandbox — Not a Production ABAP Runtime**  
> `abap-cloud-rs` is a stateless, in-memory learning sandbox pre-seeded solely with the public `/DMO/` Flight Reference dataset. It is licensed under the **[SAP Developer License Agreement (Version 3.2)](LICENSE)** for non-production learning, tutorial execution, and development targeting **SAP BTP ABAP Environment** and **SAP S/4HANA Cloud**. It **cannot** and **may not** be used to run SAP S/4HANA standard code, host production workloads, or bypass SAP system licensing.

---

## Intended Purpose & Clean Core Role

- **Zero-Friction Onboarding to ABAP Cloud:** Lets learners try modern ABAP Cloud (`2611` / `2702`), ABAP CDS View Entities, ABAP SQL, and Managed RAP directly inside `developers.sap.com` tutorials without waiting to provision a trial account for a 5-minute syntax exercise.
- **Clean Core Funnel into SAP BTP & ADT:** Every exercise enforces `abap_for_cloud_development` (Language Version 5) from line 1, flags classic R/3 syntax with 1-click Quick Fixes, and provides **1-click Expand to ADT Class** and **abapGit `.zip` export** to move code directly into ABAP Development Tools (ADT) on SAP BTP ABAP Environment or SAP S/4HANA Cloud.

---

## Scope Boundaries & Why SAP S/4HANA Code Cannot Execute Here

`abap-cloud-rs` is intentionally architected as a **snippet-scale educational sandbox**, not a standalone ABAP Application Server:

1. **Zero SAP Standard Objects, Schemas, or Business Logic:** SAP S/4HANA relies on hundreds of millions of lines of standard ABAP code, DDIC types, customizing tables, authorization objects, number ranges, BAdIs, and thousands of released `I_*` CDS views. None of these exist here. Only the 7 public `/DMO/*` Flight Reference tables (48 seed rows total) and ~10 minimal utility classes (JSON, UUID, basic RTTI, regex, CSV, timestamps, codepage) are implemented.
2. **Classic ABAP / R/3 Is Actively Rejected:** The ABAP Cloud Gatekeeper (`crates/abap-cloud-hir/src/gatekeeper.rs`) blocks `REPORT`, `PROGRAM`, `WRITE`, `FORM`/`PERFORM`, `TABLES`, `OCCURS`/`HEADER LINE`, `CALL TRANSACTION`, `CALL SCREEN`, `PARAMETERS`/`SELECT-OPTIONS`, `MOVE`, macros, and `EXEC SQL`. There is no RFC, BAPI, `CALL FUNCTION`, `SUBMIT`, Dynpro/SAP GUI, ICF/OData server, background job scheduler, enqueue/lock server, update task, or transport system.
3. **Zero Unmanaged I/O or Persistence:** The WebAssembly engine (`crates/abap-cloud-wasm`) has no direct OS, filesystem, or raw socket access from ABAP code. In the `developers.sap.com` playground, the in-memory `/DMO/` database resets on every run.
4. **Explicit Non-Goals:** This project will **never** become a standalone S/4HANA replacement or classic ABAP application server — it explicitly excludes classic R/3 compatibility, SAP S/4HANA standard business objects/customizing tables, RFC/BAPI/Dynpro servers, and direct unmanaged filesystem/database access from ABAP code.

---

## Technical & Governance Safeguards

Every execution path (WASM, Web IDE, and internal CLI test harness) enforces **compile-time hard ceilings** that cannot be disabled by caller configuration:

| Safeguard | Constant / Rule | Hard Limit / Behavior | Enforced In |
|---|---|---|---|
| **SAP-Reserved Namespace Block** | `CLOUD_SAP_NAMESPACE` | Rejects declaring `CLASS`, `INTERFACE`, or `DEFINE VIEW ENTITY` outside customer (`Z*`/`Y*`), local (`LCL_*`, `LIF_*`, `LTC_*`, `LTCL_*`, `LHC_*`, `LSC_*`, `LCX_*`), or `/DMO/*` namespaces — preventing verbatim SAP standard objects (`CL_*`, `IF_*`, `I_*`, `C_*`, `/SAP*`) from compiling. | `crates/abap-cloud-hir/src/gatekeeper.rs`, `cds_lower.rs` |
| **Instruction Fuel Ceiling** | `HARD_MAX_FUEL` | Clamped to `1,000,000` VM instructions (`default = 250,000`); halts deterministically with `CX_ABAP_PLAYGROUND_FUEL_LIMIT`. | `crates/abap-cloud-vm/src/vm.rs` |
| **Heap Allocation Ceiling** | `HARD_MAX_HEAP_OBJECTS` | Clamped to `100,000` heap objects (`default = 50,000`). | `crates/abap-cloud-vm/src/vm.rs` |
| **Workspace File Count Limit** | `MAX_WORKSPACE_FILES` | Rejects workspaces with `> 20` files (`SANDBOX_LIMIT_FILES`). | `crates/abap-cloud-hir/src/lower.rs` |
| **Workspace Source Size Limit** | `MAX_WORKSPACE_SOURCE_BYTES` | Rejects workspaces exceeding `256 KiB` total source (`SANDBOX_LIMIT_SIZE`). | `crates/abap-cloud-hir/src/lower.rs` |
| **In-Memory DB Row Limit** | `MAX_DB_TABLE_ROWS` | Caps any `/DMO/*` table at `5,000` rows (`CX_ABAP_PLAYGROUND_DB_LIMIT`). | `crates/abap-cloud-vm/src/vm.rs`, `rap_exec.rs` |
| **Console Output Cap** | `MAX_CONSOLE_ENTRIES` / `MAX_CONSOLE_TEXT_BYTES` | Truncates cleanly at `1,000` entries or `256 KiB` text. | `crates/abap-cloud-vm/src/console.rs` |
| **Debugger & Preview Caps** | `HARD_MAX_TRACE_STEPS` / `HARD_MAX_PREVIEW_ROWS` | Clamped to `5,000` trace steps and `500` preview rows. | `crates/abap-cloud-vm/src/vm.rs`, `abap-cloud-wasm` |
| **Crate Registry Protection** | `publish = false` | All Rust crates and the internal `abap-cloud` CLI harness are blocked from accidental crates.io publication. | `crates/*/Cargo.toml`, `bins/abap-cloud-cli/Cargo.toml` |

---

## Capabilities

- **Lossless Lexer & CST Parser (`vendor/abap-syntax`, `vendor/kirigami-parser`)** — MIT-licensed, error-tolerant `rowan` syntax trees for ABAP and all 5 CDS dialects (`DDLS`, `DDLX`, `DCL`, `BDEF`, `SRVD`).
- **ABAP Cloud Gatekeeper & Dual-Mode HIR (`crates/abap-cloud-hir`)**:
  - **Scratchpad Mode** (zero-shift source spans, implicit `out`) + **Strict ADT Class Mode** (`if_oo_adt_classrun`) + 1-click **Expand to ADT Class**.
  - Rejects classic R/3 statements (`WRITE`, `PERFORM`, `MOVE`, `REPORT`, `TABLES`, `OCCURS`, `EXEC SQL`) with educational diagnostics and **1-click Quick Fixes**, and rejects declarations in SAP-reserved namespaces (`CLOUD_SAP_NAMESPACE`).
  - **IDE Intelligence (`intel.rs`):** Context-sensitive semantic token highlighting (ABAP + CDS), static inline-type inference (`FINAL(...)`, `DATA(...)`, `SELECT ... INTO TABLE @FINAL(...)`), hover type cards, and context-aware autocomplete (`->`, `=>`, `-`, `itab[ ... ]`, `VALUE`, CDS `@` annotations).
- **Pure-Rust Relational Engine + Pre-Seeded `/DMO/` Flight DB (`crates/abap-cloud-vm`)**:
  - Pre-seeded `/DMO/CARRIER`, `/DMO/CONNECTION`, `/DMO/FLIGHT`, `/DMO/AGENCY`, `/DMO/CUSTOMER`, `/DMO/TRAVEL`, `/DMO/BOOKING` (plus `/DMO/I_*` released views).
  - **Executable ABAP CDS View Entities (`DEFINE VIEW ENTITY`):** Joins, associations (`_Customer.last_name` auto-lowered to on-demand `LEFT OUTER JOIN`s), `$projection`, `$parameters`, `$session`, `CAST`, `CASE`, built-in SQL/date functions (`dats_add_days`, `coalesce`, `concat_with_space`, ...), `GROUP BY`, `HAVING`, `UNION`, and view-on-view stacking.
  - **ABAP Cloud SQL (`SELECT` + CTEs + Window Functions + DML):** `WITH +cte AS ( SELECT ... )`, `ROW_NUMBER( ) / RANK( ) / DENSE_RANK( ) / SUM( ) / AVG( ) OVER( PARTITION BY ... ORDER BY ... )`, correlated `EXISTS` & `IN ( SELECT ... )` subqueries, `FOR ALL ENTRIES IN @lt_itab`, `IN @lr_range` selection tables, `UNION [ALL]` / `INTERSECT` / `EXCEPT`, `CURRENCY_CONVERSION` & `UNIT_CONVERSION`, **`SELECT ... FROM @lt_itab`**, `UPDATE ... SET`, and **ADT-style `F8` Data Preview** (`previewEntityJson`).
- **ABAP 2611 / 2702 / 2027 Next-Gen Syntax & Released Cloud Standard Library**:
  - **ABAP 2611 / 2702 Language Additions:** Typed literals (``string`...` ``, ``d`20271231` ``, ``t`1253` ``, ``b`true` ``, ``int8`...` ``), native Boolean datatype `TYPE b` (`true` / `false`) and first-class Boolean Value Expressions in all expression positions, polymorphic structures (`TYPES ... TYPE ANY STRUCTURE CONTAINING ...`), `IS [NOT] COMPATIBLE WITH` & `CASE DATA TYPE OF`, `DELETE DUPLICATES FROM itab` without sorting, self-recursive & circular structure references (`TYPE REF TO ty_node`), `CALL TRANSFORMATION id OPTIONS name_handling = 'lower_camel_case'`, `CL_CSV_WRITER`, and RAP `READ ENTITY ... WITH CHANGES` (`TYPE TABLE FOR READ CHANGES`, `%chg`, `if_abap_behv=>cop`).
  - **Released Cloud APIs (`stdlib_classes.rs` & `stdlib.rs`):** `/ui2/cl_json`, `xco_cp_json`, `cl_system_uuid`, `cl_abap_typedescr` / `cl_abap_structdescr` / `cl_abap_tabledescr` (RTTI), `cl_abap_regex` & `cl_abap_matcher` + PCRE built-ins (`matches`, `match`, `replace`, `find`, `count`), `cl_abap_random_int`, `cl_abap_conv_codepage`, `cl_abap_char_utilities`, `cl_abap_context_info`, `cl_abap_tstmp`, `utclong_*`, `segment`, `to_mixed` / `from_mixed`, `shift_left` / `shift_right`, `distance`, `LET ... IN`, `RANGE OF`, and `LOOP AT ... GROUP BY` / `LOOP AT GROUP`.
- **Managed RAP Runtime (`BDEF` + Behavior Pools + EML in `bdef_lower.rs`, `eml_lower.rs`, `rap_exec.rs`)**:
  - Parses `.bdef.asbdef` behavior definitions (`create`, `update`, `delete`, `field ( readonly, mandatory, numbering : managed )`, `action ... result [1] $self`, `determination ... on modify|save`, `validation ... on save`, `mapping for <dbtab>`, parent–child `composition`, and Managed Draft `Edit` / `Prepare` / `Activate` / `Discard`).
  - Synthesizes **RAP Derived Types** (`TYPE TABLE FOR CREATE/UPDATE/DELETE/READ RESULT/ACTION IMPORT/ACTION RESULT`, `TYPE RESPONSE FOR MAPPED/FAILED/REPORTED`, `%cid`, `%tky`, `%param`, `%msg`, `%control`).
  - Executes `MODIFY ENTITIES`, `READ ENTITIES`, `COMMIT ENTITIES`, and `ROLLBACK ENTITIES` against an in-memory **RAP Transactional Buffer**, dispatching `cl_abap_behavior_handler` local handler methods and enforcing the RAP Save Sequence.
- **Deterministic Fuel-Capped Bytecode VM & ABAP Unit Runner**:
  - Exact `TYPE p LENGTH l DECIMALS d` commercial rounding, proleptic Gregorian `d` arithmetic, `Rc::make_mut` copy-on-write internal tables, row-mutating `FIELD-SYMBOLS`, OO inheritance/polymorphism, `TRY/CATCH/CLEANUP` stack unwinding, `if_oo_adt_classrun_out` console tables, and `FOR TESTING` ABAP Unit (`cl_abap_unit_assert`).
- **Interactive Time-Travel ABAP Debugger (`/h` in `debug.rs` & `debugWorkspaceJson`)**:
  - Deterministic statement-level execution trace with **zero `SharedArrayBuffer` / COOP-COEP header requirements** (safe for any `developers.sap.com` tutorial page or iframe).
  - Supports clickable CodeMirror 6 red `●` gutter breakpoints across tabs, explicit `BREAK-POINT.` statements, **`◀ Step Back` (reverse time-travel)**, `Step Into (F5)`, `Step Over (F6)`, `Step Out (F7)`, `▶ Continue (F8)`, live `sy` strip, Call Stack, **Live Uncommitted RAP Transactional Buffer view**, and expandable Variable & Internal Table inspectors.
  - `#![forbid(unsafe_code)]` across all core crates, zero C/SQLite dependencies, zero JS `eval`.
- **ADT-Compatible ABAP Cloud Playground MCP Server (`bins/abap-cloud-mcp`)** — see [`docs/ADT_MCP_COMPATIBILITY.md`](docs/ADT_MCP_COMPATIBILITY.md):
  - Surface-compatible with SAP's official **[ABAP Development Tools for VS Code (`SAPSE.adt-vscode`)](https://marketplace.visualstudio.com/items?itemName=SAPSE.adt-vscode)** ADT MCP Server (`abap_destination_list`, `abap_repository_search_object`, `abap_object_create/check/activate/read/edit/get_document_symbols`, `abap_unit_run_tests`, `abap_atc_*`, `abap_object_run_action`, plus `abap_playground_*` tools and `abap://` resources).
  - Single static pure-Rust binary supporting **Local HTTP** (`http://localhost:2236/mcp` + Bearer token), **Local Stdio** (`--stdio`), and **Stateless Cloud** (`--stateless` for `https://developers.sap.com/mcp/abap`, `mta/abap-cloud-mcp/mta.yaml`).
- **ABAP Cloud Playground & Clean Core Lint CLI (`bins/abap-cloud-cli`)** — see [`docs/CLI_DESIGN.md`](docs/CLI_DESIGN.md):
  - Pure-Rust single binary (`abap-cloud`) embedding `abap-cloud-hir` + `abap-cloud-vm` natively by default, with an opt-in `--remote [URL]` Streamable HTTP MCP client (`https://developers.sap.com/mcp/abap` or local `http://localhost:2236/mcp` + `--token`) and unified `abap-cloud mcp` server subcommand.
  - **Clean Core Linting & Formatting:** `check` (recursive AFF discovery, `--fix` with CRLF-safe Quick Fixes, `--dry-run`, `--format text|json|sarif` for GitHub Code Scanning, automatic per-file static fallback on repos > 20 files), `fmt` (`--check`, `--write`).
  - **Execution, Testing & Introspection:** `run`, `test` (`--format text|json|junit`), `preview` (`table|json|csv` + `--param`), `debug` (`/h` trace + RAP buffer), `sql` (`hana|postgres|sqlite`), `new` (AFF scaffolding), `symbols`, `search`, `schemas`, `expand`, `disasm`.
- **Experimental Node.js / SAP CAP Scripting Plugin & HTTP Harness (`npm/cap-abap-cloud`, `bins/abap-cloud-serve`)** — see [`docs/MICROSERVICE_RUNTIME.md`](docs/MICROSERVICE_RUNTIME.md):
  - **Compiled Program Caching & SQL Compiler (`abap-cloud-wasm`, `sql_compiler.rs`):** `compileScriptWorkspaceJson` (with static per-method `reads`/`writes` table analysis), `invokeScriptJson`, `handleHttpJson`, `compileSqlJson` (SQLite / PostgreSQL / SAP HANA dialects), and `disposeProgramJson`.
  - **External DDIC Tables & Selective CAP Pushdown:** `lower_workspace_with_tables` + `csn-bridge.cjs` convert CAP CSN entities into ABAP DDIC tables, support key-scoped `WHERE` pushdown (`Books[ID=bookId]`), automatic write-only table skip (`Orders:write`), bound actions (`$params.*`), dev hot-reload (`watchAbapWorkspace`), and transactional `TableDelta` persistence via `cds.ql`.
  - **SAP CAP Plugin (`@sap-tutorials/cap-abap-cloud`):** Auto-wires `@abap.dir`, `@abap.watch`, `@abap.on`, `@abap.before.<EVENT>`, `@abap.after.<EVENT>`, and `@abap.tables` annotations (see [`examples/cap-abap-bookshop/`](examples/cap-abap-bookshop/)).
  - **Outbound HTTP & Indexed Tables (`http_client.rs`, `value.rs`, `sql_compiler.rs`):** `CL_HTTP_DESTINATION_PROVIDER`, `CL_WEB_HTTP_CLIENT_MANAGER`, and `IF_WEB_HTTP_CLIENT` with SSRF allowlisting (`invokeAsync` native `fetch` replay in Node.js/CAP & `--allow-outbound` / `--destination` in `abap-cloud-serve`), $O(1)$ `HASHED TABLE` + $O(\log n)$ `SORTED TABLE` lookup, and multi-dialect `compileDeltaSqlJson` (SQLite / PostgreSQL `ON CONFLICT` / SAP HANA `UPSERT`).
  - **`IF_HTTP_SERVICE_EXTENSION`, `SRVD` → OData V4 (`$expand` & `$batch`), `DCL` Auth, & SQLite / SAP HANA / PostgreSQL (`bins/abap-cloud-serve`, `odata_runtime.rs`):** Multi-threaded pure-Rust HTTP/1.1 harness (`GET /_health`, auto-mounted `/odata/v4/{ServiceName}/` with CSDL `$metadata` + `<NavigationProperty>`, `$filter`/`$orderby`/`$select`/`$top`/`$skip`/`$count`/`$expand`, JSON & Fiori Elements `multipart/mixed` `$batch`, Managed RAP CRUD & bound actions, CDS `DCL` row-level authorization from JWT/`X-Roles`, `POST /_rpc/{class}/{method}`, and pluggable in-memory/JSON, ACID `--sqlite`, direct **SAP HANA (`--features hana`, `--hana vcap`)**, and **PostgreSQL (`--features postgres`, `--postgres vcap`)** storage backends + optional `--features tls-outbound` HTTPS; `publish = false`).

---

## Development & Verification

```bash
# Run all workspace unit, property, safeguard, and golden conformance tests
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Build optimized WebAssembly bundle (populates playground-poc/, web-ide/, and npm/abap-cloud-wasm/)
bash scripts/build-wasm.sh
npm --prefix playground-poc test
npm --prefix npm/abap-cloud-wasm test
npm --prefix npm/cap-abap-cloud test

# Run the ABAP Cloud Playground & Clean Core Lint CLI locally (or with --remote against /mcp/abap)
cargo run -p abap-cloud-cli -- check ./src --format sarif
cargo run -p abap-cloud-cli -- check ./src --fix
cargo run -p abap-cloud-cli -- fmt --check ./src
cargo run -p abap-cloud-cli -- test ./src --format junit
cargo run -p abap-cloud-cli -- --remote preview /DMO/TRAVEL --max-rows 5

# Run the internal HTTP microservice test harness (IF_HTTP_SERVICE_EXTENSION + /_rpc)
cargo run -p abap-cloud-serve -- <path-to-http-class.clas.abap> --bind 127.0.0.1:8080

# Start the SAP Fiori Horizon Web IDE (`@sap-tutorials/abap-playground`) at http://localhost:5180
npm --prefix web-ide run dev

# Production build & Vitest suite for the Fiori Web IDE
npm --prefix web-ide run build
npx --prefix web-ide vitest run src/__tests__/ide-utils.test.ts
```

> **Note on `bins/abap-cloud-cli` & `bins/abap-cloud-serve`:** Prebuilt `abap-cloud` CLI binaries are released on GitHub Releases as an educational sandbox and Clean Core lint tool (`publish = false` on crates.io), while `abap-cloud-serve` is an internal prototyping/CI harness. Both are subject to the [SAP Developer License Agreement (Version 3.2)](LICENSE) and are **not** production ABAP runtimes.

---

## Licensing

Copyright 2026 SAP SE or an SAP affiliate company and `abap-cloud-rs` contributors.

This project is licensed under the **SAP Developer License Agreement, Version 3.2** — see [`LICENSE`](LICENSE) and [`REUSE.toml`](REUSE.toml).

Under the SAP Developer License Agreement:
- **Permitted:** Non-production learning, tutorial execution, evaluation, and application development for licensed SAP platforms (such as **SAP BTP ABAP Environment** and **SAP S/4HANA Cloud**).
- **Prohibited:**
  - Bypassing or circumventing SAP software license restrictions, or providing unlicensed access to SAP software (Section 1(b)).
  - Executing proprietary SAP S/4HANA standard source code or metadata outside a licensed SAP system (Section 2(a)(g)).
  - Creating derivative works (such as standalone or server-side ABAP runtimes), redistributing the tools to third parties, or running production workloads (Section 2(a)).
  - Using the tools, APIs, or outputs for artificial intelligence model training or text/data mining (Section 3).

### Third-Party FOSS Components
Vendored parser crates under `vendor/abap-syntax/` and `vendor/kirigami-parser/` are third-party Free and Open Source Software (FOSS) components (Copyright 2026 Nils Lutz), licensed under the **MIT License** — see [`LICENSES/MIT.txt`](LICENSES/MIT.txt) and [`REUSE.toml`](REUSE.toml). Per Section 4 of the SAP Developer License Agreement, their MIT license terms continue to govern those vendored crates.

Full copyright notices and license texts for all vendored and compiled third-party Rust dependencies are collected in [`THIRD_PARTY_LICENSES.txt`](THIRD_PARTY_LICENSES.txt) (and [`npm/abap-cloud-wasm/THIRD_PARTY_LICENSES.txt`](npm/abap-cloud-wasm/THIRD_PARTY_LICENSES.txt) for the npm WASM package; regenerate with `node scripts/generate-third-party-licenses.mjs`), and are distributed alongside all npm and GitHub Release artifacts.

### Community Acknowledgments
An informal thank-you to **Lars Hvam** for his pioneering work on [abaplint](https://github.com/abaplint/abaplint) and his long-standing contributions to the ABAP open-source community, which helped shape modern open ABAP tooling and conventions across the ecosystem, and to **Nils Lutz** for creating and open-sourcing `abap-syntax` and `kirigami-parser`.
