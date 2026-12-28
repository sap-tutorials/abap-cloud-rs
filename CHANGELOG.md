# Changelog

All notable changes to `abap-cloud-rs`, `@sap-tutorials/abap-cloud-wasm`, and `@sap-tutorials/cap-abap-cloud` are documented here.

## `0.2.0` — 2026-12-28

### Added — ABAP Cloud Scripting & Microservice Runtime (Phases 1–5)
- **External DDIC Tables & Typed Scripting (`abap-cloud-hir`, `abap-cloud-vm`, `abap-cloud-wasm`):**
  - `ExternalTableDef` / `ExternalColumnDef` + `lower_workspace_with_tables` preserving CAP entity and camelCase/foreign-key field names (`BookshopService.Books`, `book_ID`, `totalPrice`).
  - `RuntimeContext` (real host UTC clock, user/tenant/locale/roles, UUID entropy, named BTP destinations) and `Vm::invoke_script_method` with exact per-table `TableDelta` diffing (`inserted` / `updated` / `deleted`).
  - Compiled bytecode `ProgramCache` exports in `@sap-tutorials/abap-cloud-wasm`: `compileScriptWorkspaceJson`, `invokeScriptJson`, `handleHttpJson`, `handleOdataJson`, `compileSqlJson`, `compileDeltaSqlJson`, and `disposeProgramJson`.
- **SAP CAP Plugin & Node.js SDK (`@sap-tutorials/cap-abap-cloud`):**
  - Declarative `cds-plugin.js` auto-wiring via `@abap.dir`, `@abap.watch`, `@abap.on`, `@abap.before.<EVENT>`, `@abap.after.<EVENT>`, and `@abap.tables`.
  - Automatic CAP CSN-to-DDIC bridge (`csnEntitiesToAbapTables`), selective `WHERE` & `IN`-filter pushdown (`Books[ID=bookId]`), write-only table skip (`Orders:write`), static WASM `reads`/`writes` auto-discovery, bound actions (`$params.*`), dev hot-reload (`watchAbapWorkspace`), and transactional `cds.ql` persistence.
  - Non-blocking outbound HTTP (`invokeAsync`) with automatic `cds.connect.to(...)` destination routing (`createCapHttpHandler`) and SSRF allowlisting.
  - Runnable CAP Bookshop sample and live `@sap/cds` E2E test (`examples/cap-abap-bookshop/`).
- **CDS `SRVD` → OData V4 & `DCL` Authorization (`srvd_dcl_lower.rs`, `odata_runtime.rs`):**
  - Auto-mounted OData V4 router (`/$metadata` CSDL 4.0 XML with `<NavigationProperty>` and bound `<Action>`, collection/single `GET` with `$filter`, `$select`, `$orderby`, `$top`, `$skip`, `$count`, `$expand`, Managed RAP CRUD & bound actions, plus JSON and Fiori Elements `multipart/mixed` `POST /$batch` with changesets).
  - Row-level CDS `DCL` evaluator (`aspect user`, `$session.user`/`client`, `aspect pfcg_auth`, `inheriting conditions from entity`) fed by JWT claims, CAP `req.user.roles`, or `X-Roles`.
- **Standalone HTTP Harness & Multi-Database Drivers (`bins/abap-cloud-serve`):**
  - Multi-threaded HTTP/1.1 harness (`GET /_health`, `/odata/v4/<Service>/`, `POST /_rpc/{class}/{method}`, `IF_HTTP_SERVICE_EXTENSION`).
  - Pluggable `StorageBackend`: in-memory/JSON, ACID `--sqlite`, direct **SAP HANA / SAP HANA Cloud** (`--features hana`, `hdbconnect`, `--hana vcap` reading BTP `VCAP_SERVICES` + `SYS.TABLES` DDL + transactional `UPSERT ... WITH PRIMARY KEY`), and **PostgreSQL** (`--features postgres`, `--postgres vcap`, `ON CONFLICT DO UPDATE`).
  - Outbound HTTP (`CL_HTTP_DESTINATION_PROVIDER`, `CL_WEB_HTTP_CLIENT_MANAGER`, `IF_WEB_HTTP_CLIENT`) with `--allow-outbound` SSRF allowlisting and optional `--features tls-outbound` (`ureq`) HTTPS support.
- **Performance (`crates/abap-cloud-value`):**
  - $O(1)$ primary-key hash indexing for `HASHED TABLE` and $O(\log n)$ binary search for `SORTED TABLE`.

## `0.1.1` — 2026-12-28
- Adopted SAP Developer License Agreement (Version 3.2) and compile-time sandbox ceilings (`CLOUD_SAP_NAMESPACE`, `HARD_MAX_FUEL`, `HARD_MAX_HEAP_OBJECTS`, `MAX_WORKSPACE_FILES`, `MAX_WORKSPACE_SOURCE_BYTES`, `MAX_DB_TABLE_ROWS`).
- Hardened ABAP typed literals and `COMPATIBLE WITH` parsing.

## `0.1.0` — 2026-12-28
- Initial npm OIDC release of `@sap-tutorials/abap-cloud-wasm` with ABAP Cloud (2611/2702), ABAP CDS View Entities, ABAP SQL, Managed RAP (compositions + Managed Draft), Time-Travel Debugger, and Fiori Horizon Web IDE.
