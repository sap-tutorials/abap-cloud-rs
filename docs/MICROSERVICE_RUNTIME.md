# ABAP Cloud Scripting & Microservice Runtime (Phases 1–5)

> **Experimental Non-Production Developer Tooling**  
> Built on `abap-cloud-rs` under the **[SAP Developer License Agreement (Version 3.2)](../LICENSE)** for non-production learning, local/CI business-rule prototyping, and side-by-side developer evaluation. All compile-time sandbox ceilings (`HARD_MAX_FUEL`, `HARD_MAX_HEAP_OBJECTS`, `MAX_WORKSPACE_FILES`, `MAX_DB_TABLE_ROWS`, and `CLOUD_SAP_NAMESPACE`) remain enforced on every execution path.

This document describes the architecture, APIs, and verification workflow for running **ABAP Cloud** (Language Version 5) business logic in two new host environments:

1. **Embedded ABAP Cloud Scripting in Node.js & SAP CAP (`npm/cap-abap-cloud`)** via pure-Rust WebAssembly (`@sap-tutorials/abap-cloud-wasm`, zero native compilation).
2. **Standalone Pure-Rust HTTP Microservice Harness (`bins/abap-cloud-serve`)** supporting SAP ABAP Cloud `IF_HTTP_SERVICE_EXTENSION` and typed JSON RPC (`POST /_rpc/{class}/{method}`).

---

## Architecture Overview

```
                     ┌────────────────────────────────────────────────────────┐
                     │                Host Application Layer                  │
                     │                                                        │
                     │  SAP CAP Service (@abap.* / cds-plugin.js)             │
                     │    ├── CSN -> ExternalTableDef bridge (csn-bridge.cjs) │
                     │    ├── Reads snapshots via cds.tx(req) + SELECT.from   │
                     │    ├── Invokes cached WASM programId                   │
                     │    └── Persists TableDeltas via cds.ql INSERT/UPD/DEL  │
                     │                                                        │
                     │  OR Standalone Rust HTTP Server (bins/abap-cloud-serve)│
                     │    ├── Thread pool (each worker owns CompiledProgram)  │
                     │    ├── Shared RwLock<SharedDb> (+ optional --persist)  │
                     │    └── Routes HTTP -> IF_HTTP_SERVICE_EXTENSION / _rpc │
                     └──────────────────────────┬─────────────────────────────┘
                                                │ JSON / Rust API
                     ┌──────────────────────────▼─────────────────────────────┐
                     │        abap-cloud-wasm (ProgramCache by programId)     │
                     │  compileScriptWorkspaceJson | invokeScriptJson         │
                     │  handleHttpJson             | disposeProgramJson       │
                     └──────────────────────────┬─────────────────────────────┘
                                                │
                     ┌──────────────────────────▼─────────────────────────────┐
                     │               abap-cloud-vm + abap-cloud-hir           │
                     │  • lower_workspace_with_tables(files, extra_tables)    │
                     │  • Vm::with_context (real UTC clock, user, UUID seed)  │
                     │  • Vm::load_table_rows + exact TableDelta diffing      │
                     │  • Vm::invoke_script_method (typed JSON <-> AbapValue) │
                     │  • Vm::handle_http_request (IF_HTTP_SERVICE_EXTENSION) │
                     └────────────────────────────────────────────────────────┘
```

### Design Highlights

- **Compile once, execute per request:** `CompiledProgram` bytecode is cached in WASM (under `programId`) or per worker thread in `abap-cloud-serve`. Each request instantiates a fresh `Vm` and drops it on completion — matching ABAP's internal-session / LUW isolation with zero GC pauses.
- **Transactional CAP Persistence via Snapshots & Deltas:** Because WASM calls are synchronous, CAP reads only the declared `@abap.tables` inside `cds.tx(req)`, passes the rows into the VM, and applies the returned `tableDeltas` (`inserted`, `updated`, `deleted`) back through `cds.ql` (`INSERT.into`, `UPDATE`, `DELETE.from`). CAP commits or rolls back everything atomically.
- **Zero Native Addons / Zero New Rust Crates:** Node.js/CAP runs the same `#![forbid(unsafe_code)]` WASM binary across Windows, macOS, Linux, Cloud Foundry, and Kyma. `abap-cloud-serve` uses `std::net::TcpListener` + `std::thread` with zero extra crates.
- **Authentic ABAP Cloud Semantics:** Commercial `TYPE p` half-away-from-zero rounding, proleptic Gregorian `d` math, `SELECT` / `JOIN` / `GROUP BY` / CTEs / Window Functions / DML, Managed RAP, `/ui2/cl_json`, `cl_system_uuid`, `cl_abap_context_info`, and `CX_*` exception unwinding (including `super->constructor( )`).

---

## 1. Core Rust APIs (`abap-cloud-hir`, `abap-cloud-vm`, `abap-cloud-wasm`)

### Custom External DDIC Tables (`crates/abap-cloud-hir/src/dmo_schema.rs`)

Register host-defined tables (such as CAP CSN entities) alongside or instead of `/DMO/*`:

- `ExternalTableDef` (`name`, `externalName`, `keyFields`, `columns: ExternalColumnDef[]`)
- `ExternalColumnDef` (`name`, `externalName`, `type`, `length`, `decimals`, `key`)
- `lower_workspace_with_tables(files, &ddic_schemas)` registers both struct type `<TABLE>` and table type `T_<TABLE>` into `global_types`, making them first-class targets for `DATA ls TYPE books`, `SELECT ... FROM books`, `UPDATE books SET ...`, `INSERT books FROM ...`, and `DELETE FROM books`.
- Preserves `external_name` and `external_field_names` (e.g., `BOOK_ID` ↔ `book_ID`, `TOTAL_PRICE` ↔ `totalPrice`) so `TableDelta` rows emit exact host/CAP property names.

### Host Context & Typed Method Invocation (`crates/abap-cloud-vm/src/script.rs`)

- **`RuntimeContext`**: Injects `uname`, `mandt`, `datum` (`YYYYMMDD`), `uzeit` (`HHMMSS`), `langu`, `sysid`, `system_url`, `uuid_seed`, and `seed_dmo` into `Vm::with_context(...)`. When omitted, deterministic playground defaults remain unchanged.
- **`Vm::invoke_script_method(class, method, params, key_mode)`**:
  - Automatically handles both static (`CLASS-METHODS`) and instance (`METHODS`) calls.
  - Matches incoming JSON parameter keys case- and underscore-insensitively, including SAP Hungarian prefix stripping (`iv_book_id` ↔ `bookId`, `is_order` ↔ `order`, `cv_note` ↔ `note`).
  - If a method declares a single `IMPORTING` structure parameter (e.g. `is_order TYPE ty_order_check`) and the caller passes a flat object (`req.data`), maps the top-level object directly into the structure.
  - Automatically injects `out TYPE REF TO if_oo_adt_classrun_out` if declared as a parameter.
  - Returns `ScriptInvokeResult { ok, returning, exporting, changing, table_deltas, console, plain_console, sy, fuel_used, runtime_error }`.

### `IF_HTTP_SERVICE_EXTENSION` (`crates/abap-cloud-vm/src/http_runtime.rs`)

Implements standard SAP BTP ABAP Cloud HTTP service extension interfaces:

- **`IF_WEB_HTTP_REQUEST`**: `get_method()`, `get_uri_path()`, `get_text()`, `get_binary()`, `get_header_field( i_name )`, `get_header_fields()`, `get_form_field( i_name )`, `get_form_fields()`.
- **`IF_WEB_HTTP_RESPONSE`**: `set_status( i_code, i_reason )`, `set_text( i_text )`, `set_binary( i_data )`, `set_header_field( i_name, i_value )`, `set_content_type( i_content_type )`, `get_status()`, `get_text()`.

### WASM Program Cache Exports (`crates/abap-cloud-wasm/src/lib.rs`)

| Export | Purpose |
|---|---|
| `compileScriptWorkspaceJson(reqJson)` | Lower & compile ABAP/CDS files + `extraTables` once; returns `{ ok, programId, diagnostics, classes (with static reads/writes per method), httpHandlers, tables }`. |
| `invokeScriptJson(reqJson)` | Execute a method against a cached `programId` (or inline `files`) with `params`, `tables`, `context`, and `keyMode`. |
| `handleHttpJson(reqJson)` | Execute `IF_HTTP_SERVICE_EXTENSION~HANDLE_REQUEST` against a cached `programId`. |
| `compileSqlJson(reqJson)` | Compile a workspace CDS View Entity into parameterized SQL + typed bind params for `sqlite`, `postgres`, or `hana`. |
| `compileDeltaSqlJson(reqJson)` | Compile `TableDelta` batches into dialect-native parameterized DML (`INSERT OR REPLACE` for SQLite, `ON CONFLICT DO UPDATE` for PostgreSQL, `UPSERT ... WITH PRIMARY KEY` for SAP HANA). |
| `handleOdataJson(reqJson)` | Execute OData V4 requests (`/$metadata`, CRUD, `$filter`/`$orderby`/`$select`/`$top`/`$skip`/`$count`, RAP bound actions) against a CDS `SRVD` with `DCL` enforcement. |
| `disposeProgramJson(reqJson)` | Free a cached `programId` from WASM memory. |

### Outbound HTTP Client (`CL_WEB_HTTP_CLIENT_MANAGER` / `IF_WEB_HTTP_CLIENT`) & Table Indexing (`http_client.rs`, `value.rs`)

- **Standard ABAP Cloud Outbound HTTP API:**
  - `cl_http_destination_provider=>create_by_url( i_url )` and `create_by_cloud_destination( i_name )` (resolving BTP / CAP destinations from `RuntimeContext.destinations`).
  - `cl_web_http_client_manager=>create_by_http_destination( lo_dest )`, `lo_client->get_http_request( )` (`set_uri_path`, `set_query`, `set_header_field`, `set_content_type`, `set_text`), `lo_client->execute( i_method = if_web_http_client=>get|post|... )`, and `lo_client->close( )`.
  - **SSRF-Safe by Default:** Unconfigured outbound requests raise `CX_WEB_HTTP_CLIENT_ERROR`.
  - **Node.js / CAP Non-Blocking Replay (`module.invokeAsync`):** Uses deterministic effect replay (`pendingHttpRequest`) to execute outbound calls via Node's native `fetch` (gated by `allowOutbound: [...]`) or a custom `httpHandler` (e.g. CAP `cds.connect.to(destination)`) without blocking the event loop or requiring Asyncify.
  - **Native `abap-cloud-serve`:** Pass `--allow-outbound <host>` and `--destination <NAME=URL>` for allowlisted HTTP/1.1 service-to-service calls.
- **$O(1)$ `HASHED TABLE` & $O(\log n)$ `SORTED TABLE` Indexing (`crates/abap-cloud-value/src/value.rs`):** Primary-key hash indexing with ABAP-equality canonical key fingerprinting (automatically synced on insert, sort, delete, and clear) and binary-search lookup on `SORTED TABLE`.

### CDS `SRVD` → OData V4 & `DCL` Authorization (`srvd_dcl_lower.rs`, `odata_runtime.rs`)

- **`SRVD` (`DEFINE SERVICE <name> { EXPOSE <entity> [AS <alias>]; }`)**: Automatically mounted at `/odata/v4/<ServiceName>/` in `abap-cloud-serve` and via `module.handleOdata(...)` / `module.odataMiddleware(...)` in Node.js/CAP.
  - Serves OData V4 Service Document (`/`), CSDL 4.0 XML (`/$metadata` including `<NavigationProperty>` for CDS associations), collection & single-entity `GET` (`$filter`, `$select`, `$orderby`, `$top`, `$skip`, `$count`, **`$expand`** over CDS associations with DCL enforcement on expanded children), `POST`, `PATCH`, `DELETE`, Managed RAP bound actions (`POST /<EntitySet>('<key>')/<Action>`), and **`POST /$batch`** (both OData V4 JSON `$batch` and SAP Fiori Elements `multipart/mixed` with nested `changeset`s).
  - Writes automatically route through the Managed RAP runtime (`ON MODIFY` determinations, `ON SAVE` validations, managed early numbering, `COMMIT ENTITIES`) when a `BDEF` exists for the entity, or fall back to direct table DML otherwise.
- **`DCL` (`DEFINE ROLE <name> { GRANT SELECT ON <entity> WHERE ...; }`)**: Evaluates `Compare`, `IsNull`, `aspect user` / `$session.user`, `$session.client`, `inheriting conditions from entity ...`, and `aspect pfcg_auth( OBJECT, FIELD, ACTVT = '03' )` against caller `RuntimeContext.roles` (extracted from `Authorization: Bearer <jwt>` claims, CAP `req.user.roles`, or `X-Roles` header).

### Static Table-Access Analysis & Parameterized SQL Compiler (`crates/abap-cloud-vm/src/sql_compiler.rs`)

- **`analyze_method_table_access(prog, class, method)`**: Statically walks compiled bytecode chunks (including nested `TRY`/`LOOP`/`SELECT` and expanding CDS View Entities recursively to their base tables) to return `MethodTableAccess { reads, writes }`. Exposed automatically on every method in `compileScriptWorkspaceJson` so CAP and `abap-cloud-serve` skip `SELECT` on write-only tables and auto-discover tables when `@abap.tables` is omitted.
- **`compile_query_plan_to_sql(plan, dialect, host_values)`** & **`compile_create_table_ddl(schema, dialect)`**: Pure-Rust compiler translating ABAP SQL / CDS `QueryPlan` and `DdicTableSchema` into parameterized SQL (`?` for SQLite/HANA, `$1/$2` for PostgreSQL) and dialect-specific DDL (`NUMERIC` / `DECIMAL` / `NVARCHAR` / `REAL`).

---

## 2. Node.js SDK & SAP CAP Plugin (`npm/cap-abap-cloud`)

### Declarative CAP Annotations (`cds-plugin.js`)

When `@sap-tutorials/cap-abap-cloud` is listed in a CAP project's `dependencies`, CAP automatically loads `cds-plugin.js` and wires any service annotated with `@abap.*`:

```cds
@abap.dir: 'srv/abap'
service BookshopService {
  entity Books as projection on db.Books actions {
    @abap.on: 'zcl_bookshop_rules=>restock_book'
    @abap.tables: ['Books[ID=$params.ID]']
    action restock(amount: Integer) returns {
      id    : String;
      title : String;
      stock : Integer;
    };
  };

  @abap.before.CREATE: 'zcl_bookshop_rules=>validate_order'
  @abap.tables: ['Books[ID=book_ID]']
  entity Orders as projection on db.Orders;

  @abap.on: 'zcl_bookshop_rules=>submit_order'
  @abap.tables: ['Books[ID=bookId]', 'Orders:write']
  action submitOrder(bookId: String, quantity: Integer) returns {
    orderId     : String;
    bookTitle   : String;
    quantity    : Integer;
    discountPct : Integer;
    totalPrice  : Decimal(10, 2);
    stockLeft   : Integer;
    orderedBy   : String;
    orderedOn   : Date;
  };
}
```

Supported annotations & Phase 2 selective pushdown:
- Service level: `@abap.dir: 'srv/abap'` (defaults to `cds.env.abap.dir`), `@abap.watch: true` (dev hot-reload via `watchAbapWorkspace`).
- Unbound actions/functions: `@abap.on: 'zcl_cls=>method'`, optional `@abap.tables: [...]`.
- Entities & bound actions: `@abap.before.<EVENT>`, `@abap.on.<EVENT>`, `@abap.after.<EVENT>` (`CREATE`, `READ`, `UPDATE`, `DELETE`, `*`), plus bound actions with automatic `req.params` key merging (`$params.<key>`).
- Selective `@abap.tables` scoping:
  - `'Books[ID=bookId]'` / `'Books[ID=$params.ID,currency="EUR"]'` — pushes `WHERE` filter directly into CAP `SELECT.from(entity).where(...)`. When the resolved parameter is an array (or batch `req.data` array), automatically emits an `IN` filter (`{ ID: { in: [...] } }`)!
  - `'Orders:write'` — write-only table (0 `SELECT` round-trips; only `INSERT`/`UPDATE`/`DELETE` deltas persisted).
  - `'Books'` (or omitting `@abap.tables` completely) — uses static WASM `reads`/`writes` analysis to auto-discover tables and automatically skip `SELECT` on write-only tables!
  - Object form `{ entity: 'Books', where: { ID: '$data.bookId' }, limit: 100, mode: 'readwrite' }`.
- **Automatic CAP Remote Service Bridge (`createCapHttpHandler`):** When an ABAP Cloud handler calls `cl_http_destination_provider=>create_by_cloud_destination( i_name = 'S4_API' )`, `createCapHandler` automatically routes the call through `await cds.connect.to('S4_API')` whenever `S4_API` is configured in `cds.env.requires` (inheriting SAP BTP Destination Service, OAuth2/JWT propagation, and CAP mocking).
- **CAP Role Forwarding:** `req.user.roles` is automatically forwarded into `RuntimeContext.roles` for CDS `DCL` checks.

### CAP CSN → ABAP Cloud Type Mapping (`src/csn-bridge.cjs`)

| CAP CSN Type | ABAP Cloud Column Type | Notes |
|---|---|---|
| `cds.UUID` | `CHAR(36)` (`uuid`) | Preserves hyphenated UUID string |
| `cds.String`, `cds.LargeString` | `STRING` | Variable-length UTF-8 text |
| `cds.Integer`, `cds.Int32`, `cds.Int16`, `cds.UInt8` | `I` (`int4`) | 32-bit signed integer |
| `cds.Integer64`, `cds.Int64` | `INT8` | 64-bit signed integer |
| `cds.Decimal(p, s)` | `P LENGTH ceil((p+1)/2) DECIMALS s` | Exact commercial rounding |
| `cds.Double` | `F` (`float`) | 64-bit IEEE float |
| `cds.Boolean` | `B` (`bool`) | Native ABAP boolean |
| `cds.Date` | `D` (`YYYYMMDD`) | ISO `YYYY-MM-DD` on JSON boundary |
| `cds.Time` | `T` (`HHMMSS`) | ISO `HH:MM:SS` on JSON boundary |
| `cds.DateTime`, `cds.Timestamp` | `STRING` (`utclong`) | ISO-8601 UTC string |
| `cds.Binary`, `cds.LargeBinary` | `XSTRING` | Byte sequence |
| `cds.Association`, `cds.Composition`, `@virtual` | *(skipped)* | Foreign-key scalar columns (e.g. `book_ID`) are mapped automatically |

### ABAP Exception → HTTP Status Mapping

When an ABAP Cloud handler raises an exception (`RAISE EXCEPTION ...`), `createCapHandler` calls `req.reject(status, message)`:

| ABAP Exception Pattern | HTTP Status |
|---|---|
| `CX_SY_ITAB_LINE_NOT_FOUND` or `*NOT_FOUND*` | `404` |
| `*AUTH*` or `*FORBIDDEN*` | `403` |
| `*CONFLICT*` or `*DUPLICATE*` | `409` |
| `*FUEL_LIMIT*` or `*HEAP_LIMIT*` | `503` |
| All other `CX_*` / `ZCX_*` exceptions | `400` |

### Programmatic Node.js & Express Middleware Usage

```js
const { compileAbapWorkspace } = require('@sap-tutorials/cap-abap-cloud');

const mod = compileAbapWorkspace({
  dir: './srv/abap',
  tables: [/* ExternalTableDef[] */],
});

// 1. Typed method invocation
const res = mod.invoke('zcl_bookshop_rules=>submit_order', {
  bookId: 'B1',
  quantity: 5,
}, {
  tables: { Books: [{ ID: 'B1', title: 'Clean ABAP', stock: 12, price: 50.00 }], Orders: [] },
  context: { uname: 'ALICE' },
});

// 2. Express / CAP cds.app middleware for IF_HTTP_SERVICE_EXTENSION
app.use('/abap', mod.expressMiddleware());

mod.dispose();
```

---

## 3. Standalone Pure-Rust HTTP Harness (`bins/abap-cloud-serve`)

Run any ABAP Cloud `IF_HTTP_SERVICE_EXTENSION` class, CDS `SRVD` OData V4 service, or static/instance RPC class as a multi-threaded HTTP/1.1 service backed by **in-memory/JSON**, **SQLite (`--sqlite`)**, **SAP HANA / SAP HANA Cloud (`--features hana`, `--hana`)**, or **PostgreSQL (`--features postgres`, `--postgres`)**:

```bash
# With ACID SQLite persistence (default build)
cargo run -p abap-cloud-serve -- \
  path/to/zcl_my_api.clas.abap \
  --bind 127.0.0.1:8080 \
  --tables tables.json \
  --data seed-data.json \
  --sqlite ./service-data.db \
  --workers 4

# With direct SAP HANA Cloud driver (`hdbconnect`) reading SAP BTP `VCAP_SERVICES` (or `HANA_URL`)
cargo run -p abap-cloud-serve --features hana -- \
  path/to/workspace/ \
  --bind 0.0.0.0:8080 \
  --tables tables.json \
  --hana vcap

# With PostgreSQL driver + HTTPS TLS outbound support
cargo run -p abap-cloud-serve --features postgres,tls-outbound -- \
  path/to/workspace/ \
  --postgres vcap \
  --allow-outbound api.example.com \
  --destination FX_API=https://api.example.com
```

Endpoints exposed:
- **`GET /_health`** — Returns `{ status: "ok", runtime, storage: "hana" | "postgres" | "sqlite" | "memory", classes, httpHandlers, services, tables }`.
- **`GET|POST|PATCH|DELETE /odata/v4/{ServiceName}/...`** — Auto-mounted OData V4 router for every CDS `DEFINE SERVICE` (`SRVD`) in the workspace, enforcing `DCL` roles from `Authorization: Bearer <jwt>` / `X-Roles` and persisting Managed RAP / table `tableDeltas` atomically via `StorageBackend`.
- **`POST /_rpc/{class}/{method}`** — Uses static `analyze_method_table_access` to load only tables read by the target method, invokes the ABAP Cloud method with JSON body as `params`, applies `tableDeltas` atomically via `StorageBackend`, and returns `ScriptInvokeResult` JSON.
- **All other paths/methods** — Dispatched to `IF_HTTP_SERVICE_EXTENSION~HANDLE_REQUEST` (passing `X-User`/JWT `sub` → `sy-uname`, `X-Tenant`/JWT `zid` → `sy-mandt`, real UTC `sy-datum`/`sy-uzeit`, and per-request UUID entropy).

---

## 4. Verification & Micro-Benchmark Commands

```bash
# Full Rust workspace tests & clippy (0 warnings)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Rebuild Node.js & Web WASM bundles and test
bash scripts/build-wasm.sh
npm --prefix npm/abap-cloud-wasm test
npm --prefix npm/cap-abap-cloud test

# Verify against real CAP CSN output (`@sap/cds-dk`)
cds compile examples/cap-abap-bookshop/srv/bookshop-service.cds --to json

# Run reproducible VM micro-benchmark suite (native & WASM, shared ABAP fixtures)
cargo bench -p abap-cloud-vm --bench vm_microbench -- --warmup 5 --iters 40
node scripts/bench-wasm.mjs --warmup 5 --iters 25
```

### Opt-In Live SAP HANA Cloud & PostgreSQL Integration Tests

`bins/abap-cloud-serve/tests/hana_live.rs` and `bins/abap-cloud-serve/tests/postgres_live.rs` stay offline and skip automatically during default `cargo test` runs unless an explicit database environment variable is provided. Each test creates uniquely named temporary tables (`ZLT...`) and drops them automatically on scope exit.

| Environment Variable | Target Test Suite | Description |
|---|---|---|
| `HANA_TEST_URL` | `hana_live` (`--features hana`) | Explicit SAP HANA / HANA Cloud connection URL (e.g. `hdbsqls://<user>:<pass>@<host>:443`, defaulting bare `hdbsqls://` URLs to Mozilla root CAs, or `hdbsql://...` for local HANA Express). |
| `POSTGRES_TEST_URL` | `postgres_live` (`--features postgres`) | Explicit PostgreSQL URI (e.g. `postgres://<user>:<pass>@127.0.0.1:5432/<db>`). |
| `VCAP_SERVICES` | `hana_live` / `postgres_live` | SAP BTP Cloud Foundry / Kyma `VCAP_SERVICES` JSON containing a `hana` / `hana-cloud` / `hanatrial` (HDI container) or `postgresql-db` binding; used as fallback when `HANA_TEST_URL` / `POSTGRES_TEST_URL` is unset. |

```bash
# Live SAP HANA Cloud integration tests (explicit URL)
HANA_TEST_URL="hdbsqls://<user>:<pass>@<host>:443" \
  cargo test -p abap-cloud-serve --features hana --test hana_live -- --nocapture

# Live SAP HANA Cloud integration tests (BTP HDI container via VCAP_SERVICES)
VCAP_SERVICES='<btp-vcap-services-json>' \
  cargo test -p abap-cloud-serve --features hana --test hana_live -- --nocapture

# Live PostgreSQL integration tests
POSTGRES_TEST_URL="postgres://<user>:<pass>@127.0.0.1:5432/<db>" \
  cargo test -p abap-cloud-serve --features postgres --test postgres_live -- --nocapture
```

Both suites verify:
- Auto-provisioning DDL (`CREATE COLUMN TABLE` on HANA / `CREATE TABLE` on PostgreSQL) with `NVARCHAR`/`VARCHAR`, `DECIMAL`/`NUMERIC`, `INTEGER`/`BIGINT`, `BOOLEAN`, and composite `PRIMARY KEY` (verified against `SYS.TABLES`/`SYS.TABLE_COLUMNS`/`SYS.CONSTRAINTS` and `information_schema`)
- Exact `TYPE p` decimal (including >15-digit `PackedDecimal`), `TYPE d` (`Date`), `TYPE t` (`Time`), and `abap_bool` round-trips across server restarts
- Multi-table transactional `TableDelta` rollback on database `CHECK` constraint errors
- Live OData V4 (`SRVD` + Managed RAP determinations/validations/bound actions + `DCL` + `$expand` + `$batch`) persistence across server restarts

### VM Bytecode & Indexed Local Slot Benchmarks (`#16`)

`crates/abap-cloud-vm/src/compiler.rs` & `vm.rs` lower hot `HirExpr` nodes (`Literal`, `Var`, `Field`/`sy-*`, `Binary` including short-circuit `AND`/`OR`, `Unary`, `IsInitial`/`IsBound`/`IsAssigned`/`Between`, `Cond`/`Switch`/`Conv`, pure built-ins, string templates, `TableExpr` lookups, `LET`, and `REDUCE`/`VALUE ... FOR` comprehensions) into flat stack bytecode operating on method-scoped indexed local variable slots (`Vec<Option<AbapValue>>`, `Op::LoadSlot(u16)` / `Op::StoreSlot` / `Op::LoadSlotField` / `Op::StoreSlotField`) with in-place COW-safe table mutations.

Shared fixtures live under `crates/abap-cloud-vm/benches/fixtures/` (`arith_loop.abap`, `string_templates.abap`, `loop_hashed_lookup.abap`, `reduce_value_for.abap`). Measurements below compare `origin/main` (`755fae0`, HIR-walking `Op::EvalExpr` + `HashMap<String, AbapValue>` locals) against the flat-bytecode + indexed-slot VM on the same host (Native: `x86_64-unknown-linux-gnu` release `opt-level = 3`, 40 runs; WASM: Node.js `v26.5.0`, `wasm-release` `opt-level = z`, 25 runs):

| Benchmark | Native Before (median) | Native After (median) | Native Speedup | WASM Before (median) | WASM After (median) | WASM Speedup |
|---|---:|---:|---:|---:|---:|---:|
| **`arith_loop`** (`DO 5000`, `COND`, `abs`, `MOD`/`DIV`) | `4.781 ms` | **`1.624 ms`** | **2.94×** | `9.281 ms` | **`2.359 ms`** | **3.93×** |
| **`string_templates`** (`DO 2000`, `SWITCH`, `\|...\|` width/pad, `to_upper`, `strlen`) | `2.154 ms` | **`0.764 ms`** | **2.82×** | `4.681 ms` | **`1.650 ms`** | **2.84×** |
| **`loop_hashed_lookup`** (1,500 rows `APPEND` + `LOOP AT` + `HASHED TABLE` lookup) | `93.212 ms` | **`1.325 ms`** | **70.35×** | `92.442 ms` | **`3.032 ms`** | **30.49×** |
| **`reduce_value_for`** (`VALUE tt( FOR 1..1500 )` + `REDUCE ... FOR ... WHERE`) | `2.229 ms` | **`0.911 ms`** | **2.45×** | `7.809 ms` | **`1.482 ms`** | **5.27×** |

*(Note: `loop_hashed_lookup` benefits both from flat bytecode + indexed local/struct-field slots and from eliminating $O(n^2)$ `Rc::make_mut` full-table clones during `APPEND`/`INSERT` into unaliased local table slots.)*

---

## 5. Roadmap Status

- **Phase 1 (Complete):** External DDIC tables, typed `invoke_script_method`, `IF_HTTP_SERVICE_EXTENSION`, WASM `ProgramCache`, `@sap-tutorials/cap-abap-cloud` plugin & CSN bridge, and `abap-cloud-serve`.
- **Phase 2 (Complete):** Static `reads`/`writes` table-access analyzer, pure-Rust `QueryPlan` → SQL compiler (SQLite/PostgreSQL/HANA), pluggable `StorageBackend` + ACID `--sqlite`, CAP selective `WHERE` pushdown (`Books[ID=bookId]`, `Orders:write`), bound actions, and `watchAbapWorkspace` hot-reload.
- **Phase 3 (Complete):** CDS `SRVD` → OData V4 router (`$metadata`, CRUD, `$filter`/`$orderby`/`$select`/`$top`/`$skip`/`$count`, Managed RAP actions) + CDS `DCL` row-level authorization (`aspect user`, `aspect pfcg_auth`, `inheriting conditions`) + JWT/`X-Roles` extraction.
- **Phase 4 (Complete):** Outbound HTTP (`CL_HTTP_DESTINATION_PROVIDER`, `CL_WEB_HTTP_CLIENT_MANAGER`, `IF_WEB_HTTP_CLIENT`) with SSRF allowlisting (`invokeAsync` native `fetch` replay & `--allow-outbound`), $O(1)$ `HASHED TABLE` + $O(\log n)$ `SORTED TABLE` indexing, and multi-dialect `compile_dml_delta_to_sql` (`ON CONFLICT` / `UPSERT ... WITH PRIMARY KEY`).
- **Phase 5 (Complete):** Direct **SAP HANA / HANA Cloud (`hdbconnect`, `--features hana`, BTP `VCAP_SERVICES` binding)** & **PostgreSQL (`postgres`, `--features postgres`)** `StorageBackend` drivers, native HTTPS TLS outbound (`--features tls-outbound`), Fiori Elements **OData V4 `$expand`** (with `<NavigationProperty>` & child DCL) + **`POST /$batch`** (JSON & `multipart/mixed` changesets), CAP **`cds.connect.to(...)` destination bridge**, `IN`-filter pushdown, and live `@sap/cds` E2E test (`examples/cap-abap-bookshop/test/live-cap.test.cjs`).
