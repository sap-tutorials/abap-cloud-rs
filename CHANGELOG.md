# Changelog

All notable changes to `abap-cloud-rs`, `@sap-tutorials/abap-cloud-wasm`, `@sap-tutorials/cap-abap-cloud`, `abap-cloud-cli`, and `abap-cloud-mcp` are documented here.

## `0.6.0` (`wasm v0.6.0` / `cli v0.4.0` / `mcp v0.4.0` / `cap v0.3.0`) — 2026-12-31

### Added — Full-Stack Parity (`XCO_*` Suite, Web IDE, WASM, CAP, MCP, CLI & ADT)
- **Complete `XCO_*` ABAP Cloud Standard Library Suite (`crates/abap-cloud-vm/src/xco.rs`):**
  - `XCO_CP` (`sy->date/time/moment/unix_timestamp/user/language/tenant`, `current->tenant`, `string`, `strings`, `xstring`, `uuid` C32/C36/C36_LOWER/C22/X16, `message` with T100 resolution).
  - `XCO_CP_STRING` (`decomposition`/`composition` for `pascal_case`, `camel_case`, `underscore`, `grep`, `matches`, `as_xstring`) & `XCO_CP_STRINGS` (`join`, `reverse`, `grep`, `compose`).
  - `XCO_CP_TIME` & `XCO_CP_DATE` (`date`, `time`, `moment`, `unix_timestamp`, `interval->contains`, `add`/`subtract`/`overwrite`, `time_zone->utc/user`, ISO-8601/ABAP formats).
  - `XCO_CP_JSON` (`data->builder` fluent JSON document builder, `get`/`get_member`/`get_members`, `transformation->underscore_to_camel_case/camel_case_to_underscore/pascal_case_to_underscore/underscore_to_pascal_case/boolean_to_abap_bool/abap_bool_to_boolean`).
  - `XCO_CP_REGULAR_EXPRESSION` (`engine->pcre/posix`), `XCO_CP_CHARACTER` (`utf_8`/`utf_16le`/`utf_16be`), `XCO_CP_BINARY` (`base64`/`hex`), `XCO_CP_HASH` (`sha256`/`sha1`/`sha512`/`md5`), and `XCO_CP_LANGUAGE` (`iso_639`).
  - Live workspace repository introspection: `XCO_CP_ABAP` (`class`, `interface`, sections/methods), `XCO_CP_ABAP_DICTIONARY` (`database_table`, `field`, `structure`, `data_element`, `domain`), `XCO_CP_CDS` (`view_entity`, `behavior_definition`, `service_definition`), and `XCO_CP_ABAP_REPOSITORY`.
  - `XCO_CP_BAL` (in-memory Application Log), `XCO_CP_XLSX` (in-memory spreadsheet writer/reader round-trip), and `XCO_CP_CALL_STACK`.
- **Additional Tier-1 Cloud Stdlib & AFF Catalog Sync (`stdlib_cloud.rs`, `abap-cloud-aff`):**
  - Implemented `CL_ABAP_TX`, `CL_ABAP_PARALLEL`, `CL_BCS_MAIL_MESSAGE` (+ `TEXTPART`/`BINARYPART`/`ADDRESS_RECEIVER`), `CL_OSQL_TEST_ENVIRONMENT`, and `CL_CDS_TEST_ENVIRONMENT` (with full DB snapshot isolation & restore).
  - Synchronized `abap_cloud_aff::builtin_stdlib_catalog()` with every implemented stdlib class, interface, and `XCO_*` module.
- **Core HIR, SQL, RAP & OData V4 P2 Parity:**
  - Added `RuntimeContext.timezone`, filtered ABAP Unit execution (`Vm::execute_filtered`), `rap_events` on `ScriptInvokeResult`/`HttpInvokeResult`, and `locked_keys` + `rap_events` in debugger `RapBufferEntitySnapshot`.
  - Lowered `.doma.json`, `.dtel.json`, `.msag.json` (with T100 `&1`–`&4` message resolution), `.srvb.json`, and `.stru.abap`/`.stru.acds` in HIR.
  - Added rich CDS `hover_at` (`DDLS`, `BDEF`, `DDLX`, `DCLS`, `SRVD`), Gatekeeper Quick Fixes for `MOVE-CORRESPONDING`/`COMPUTE`/`OVERLAY`, `IF_RAP_QUERY_PROVIDER` filter/sort/paging/search pushdown, stacked CDS view CTE expansion in `sql_compiler.rs`, and `MULTIPLE PARENTS`/`SPANTREE`/`CYCLES BREAKUP` hierarchy policies.
  - Enforced RAP `is_interface`, `etag_dependent_by`, `auth_dependent_by`, `default_function`, and `CL_ABAP_BEHV_EVENT_HANDLER` (`FOR ENTITY EVENT`) dispatch; added OData V4 `$batch` Content-ID (`$1`) references, `$apply` (`groupby`/`aggregate`/`filter`), `$compute`, `Prefer: return=minimal` / `odata.continue-on-error`, and `DraftAdministrativeData`.
- **WASM Facade, CAP Plugin & Playground POC:**
  - Added `WasmRuntimeContext` (`user`/`roles`/`date`/`timezone`/`locale`/`tenant`) and `privilegedAccess` on run/debug/preview, `testClass`/`testMethod` filtering, `applyQuickFixesJson` & AFF object-type/validate/scaffold exports, LRU-bounded `ProgramCache` (cap 64), `rapEvents` on OData/script responses, and rebuilt all `.wasm` bundles.
  - Fixed `csn-bridge.cjs` `scale: 0`, string lengths, `localized`, structured elements, and association FKs; mapped ABAP warnings/info/RAP events to CAP `req.warn`/`req.info`; fixed mixed `dir`+`files` watching; completed `npm/cap-abap-cloud/index.d.ts`; brought `playground-poc` worker/timeouts/preflight limits to parity.
- **SAP Fiori Horizon Web IDE (`web-ide/`):**
  - Added all 13 AFF/CDS object types (`table_entity`, `cds_type`, `dtel`, `doma`, `stru`, `msag`, `srvb`) + pure-JS abapGit `.zip` import & export.
  - Added CodeMirror code folding, Document Symbols Outline & Breadcrumbs, Workspace Find & Replace (`Ctrl/Cmd+Shift+F`), multi-cursor (`Ctrl/Cmd+D`), and inline Quick Fix lightbulb (`Ctrl/Cmd+.`).
  - Upgraded Fiori Preview (real OData `$search`, `sap-messages` banner/popover, ETag/`If-Match` + 412 reload, `draftResume`, deep insert child rows, quantity units, RAP functions & static actions) and Services Panel (`sy-uname`, custom headers, `$batch`, `$metadata` explorer, RAP events, full history replay).
  - Upgraded Debugger (conditional breakpoints, watch expressions, 8-field `sy` strip, RAP locks/events), ABAP Unit (Expected vs Actual diffs, Run Class / Run Method), added XCO & CDS Table Entity/RAP starters, share-URL length guard, responsive/keyboard a11y, and expanded Vitest coverage.
- **MCP Server, CLI & ADT Server:**
  - MCP: Added `abap_playground_odata`, `abap_object_hover`, `abap_object_complete`, `RuntimeContext`/`privilegedAccess`/`testMethod`/`rapEvents`, 13-AFF-type schemas & dynamic `abap://` resources, `protocolVersion` negotiation, real `ConnectInfo` peer-IP rate limiting covering ADT routes.
  - CLI: Added `odata`, `hover`, `sig`, `completions`, `--user`/`--roles`/`--date`/`--timezone`/`--privileged`/`--method` flags, and `--remote check --static` passthrough.
  - ADT: Added full ADT lifecycle for all 13 AFF types, lock-handle enforcement (`423`/`403` `ExceptionResource` XML), Signature Help & OData V4 preview routes, session `sy-uname` propagation, recursive local `src/` loading + deleted-file cleanup, and resilient CAP remote persistence (transient 5xx protection & bounded retry).

### Added — Comprehensive ABAP Cloud, SQL, CDS, RAP, DCL & OData V4 Gap Closure (PR `#48`)
- **ABAP Cloud Language, Value System, Internal Tables & VM (`abap-cloud-value`, `abap-cloud-hir`, `abap-cloud-vm`):**
  - Wired `CORRESPONDING DEEP` (`is_deep`) for recursive nested structure and internal table mapping (`BASE`, `MAPPING`, `FROM ... USING`).
  - Retained `USING KEY` across `READ TABLE`, table expressions (`itab[ KEY <k> ... ]`), `DELETE`, and `DELETE ADJACENT DUPLICATES`, backed by sorted and hashed secondary key indices.
  - Enforced ABAP `APPEND` table constraints (`CX_SY_ITAB_DYN_LOOP` on `HASHED TABLE` or out-of-order `SORTED TABLE`; `CX_SY_ITAB_DUPLICATE_KEY` on duplicate unique keys).
  - Implemented dynamic `DataRef` compatibility checks on `CAST` (`CAST #(...)`, `CAST REF TO ...`, `?=`), raising `CX_SY_MOVE_CAST_ERROR` on invalid downcasts.
  - Parsed multi-token balanced `DEFAULT <expr>` expressions on `METHODS` and `EVENTS` signatures.
  - Recognized all 20 ABAP Cloud string-template formatting options, added runtime formatting for `DECIMALS`, `SIGN`, `ZERO`, and `ALPHA`, and emitted `TEMPLATE_UNKNOWN_FORMAT_OPTION` diagnostics for unknown options.
  - Preserved ABAP generic type distinctions (`AbapType::Generic(GenericKind)` for `ANY`, `DATA`, `SIMPLE`, `NUMERIC`, `CLIKE`, `CSEQUENCE`, `XSEQUENCE`, and generic table kinds) across lowering, static checks, compatibility checks, and RTTI.
  - Added lazy in-VM DB snapshotting for `COMMIT WORK` / `ROLLBACK WORK` DML transactions outside RAP behavior pools (preserving `CLOUD_RAP_NO_COMMIT_WORK` inside RAP classes).
  - Tightened Gregorian calendar/time validation (`datetime.rs`), exact decimal `f64` conversion (`decimal.rs`), and `-0` normalization + NaN/Infinity overflow checks (`decfloat.rs`).
  - Extended pure-Rust PCRE engine with positive/negative lookahead, numeric & named backreferences, named capture groups (`${name}`), and standalone/scoped inline flags (`(?i)`/`(?m)`/`(?s)`).
  - Raised `CX_SY_DYN_CALL_ILLEGAL_METHOD` on unknown `CL_ABAP_UNIT_ASSERT` and `/UI2/CL_JSON` methods instead of silent fallback returns.
- **ABAP SQL & CDS Relational Engine / SQL Compiler (`sql_ir.rs`, `sql_lower.rs`, `sql_exec.rs`, `sql_compiler.rs`):**
  - Added `FULL [OUTER] JOIN` end-to-end across SQL IR, lowering, in-VM execution, and HANA/PostgreSQL/SQLite SQL compilation, plus explicit lowering diagnostics for unrecognized `FROM`/`JOIN` tokens.
  - Implemented `DECIMAL_SHIFT` with ISO currency minor-unit scaling (`0`/`2`/`3` decimals) and error-handling modes.
  - Implemented ISO 3-valued SQL NULL logic (`TriBool`) across comparisons, boolean ops, `IS [NOT] NULL`, `BETWEEN`, `LIKE`, `IN`/`NOT IN` with `NULL`s, `EXISTS`, `WHERE`, `JOIN ON`, `CASE WHEN`, and `HAVING`.
  - Expanded built-in SQL scalar functions, raised `CX_SY_OPEN_SQL_DB` on unknown SQL functions, validated `CAST(... AS <type>)` targets, rejected `CUBE` > 8 columns explicitly, and populated `$session.user_date` & `$session.user_timezone`.
  - Unified `PathSegment.join_kind` across CDS and ABAP SQL, honored `inner:`/`left outer:`/`right outer:`/`full outer:` path joins, isolated multi-filtered paths on the same association, and added multi-hop association traversal.
  - Expanded HANA/PostgreSQL/SQLite SQL pushdown for `IN @range_table`, standard `NamedFuncCall`s, and `FULL OUTER JOIN`.
- **CDS (`DDLS`, `DDLX`, `DCL`, `SRVD`), DDIC & AFF (`abap-cloud-syntax`, `abap-cloud-hir`, `abap-cloud-aff`):**
  - Distinguished `DEFINE [ROOT] TABLE ENTITY` from DDIC `DEFINE TABLE`, lowering Table Entities to both `DdicTableSchema` and `CdsViewDef` with associations; added `define structure` and general `include <struct> [with suffix]` in `table_lower.rs`.
  - Added CDS `DEFINE TYPE` (simple, enumerated `enum { ... }`, and structured types) lowered into `global_types`.
  - Added `CLOUD_OBSOLETE_CDS_VIEW` diagnostic with 1-click Quick Fixes for classic DDIC-based `DEFINE VIEW` and `@AbapCatalog.sqlViewName`.
  - Added CDS `SELECT *` / `alias.*` wildcards and CDS window functions (`OVER ( PARTITION BY ... ORDER BY ... ROWS/RANGE ... )`).
  - Added association `[with] default filter`, `of exact one`/`to exact one` cardinality & join parsing, `right outer:` path attributes, `localized` elements, distinct `is_composition`/`is_to_parent` flags, `GROUP BY`/`HAVING` on set-operation branches, `EXTEND ABSTRACT/CUSTOM ENTITY`, and `CDS_EXTEND_TARGET_NOT_FOUND` diagnostics.
  - Enforced `@Metadata.layer` precedence (`#CUSTOMER` > `#PARTNER` > `#INDUSTRY` > `#LOCALIZATION` > `#CORE`), added `@Semantics.quantity.unitOfMeasure`, `@ObjectModel.text.element`, `@Aggregation.default`, `@Analytics.*`, `@Consumption.filter.*`, generic `raw_annotations` propagation across projections, and 4-way `AccessControlCheck` (`#CHECK`, `#NOT_REQUIRED`, `#NOT_ALLOWED`, `#PRIVILEGED_ONLY`).
  - Added DCL `DEFAULT TRUE|FALSE` + `REPLACING { ... }`, dotted association-path predicates, SRVD `leading entity`, BDEF `interface` keyword, and `Tabl`/`Dtel`/`Doma`/`Stru`/`Msag`/`Srvb` AFF types.
- **RAP (`BDEF`, Behavior Pools, EML & LUW Runtime) (`rap_ir.rs`, `bdef_lower.rs`, `eml_lower.rs`, `rap_exec.rs`):**
  - Added `interface` BDEF, `strict ( 1 / 2 )` validation rules, `is_unique`, `is_extensible`, `with_privileged_mode`, and `with_cross_associations`.
  - Added `RapFunctionDef` (BDEF lowering, derived types, `FOR FUNCTION` handler dispatch, EML `READ ENTITIES ... EXECUTE <func>`) and expanded `RapActionDef` (`is_static`, `is_internal`, `is_selective`, `result_entity`, `result_cardinality`, `authorization`, `default_function`).
  - Retained `lock_master`/`lock_dependent_by`, `etag_master`/`etag_dependent_by`/`total_etag`, `auth_dependent_by`, association `with_draft`, `mapping ... corresponding`, and enforced `readonly : update`, `mandatory : create`, and `suppress`.
  - Added `delete;` triggers and `%control`/field-list trigger filtering for determinations & validations; synthesized `%PATH`, `%ASSOC`, `%GLOBAL`, and wired `FOR GLOBAL FEATURES`.
  - Implemented `PRIVILEGED` / `FORWARDING PRIVILEGED` EML, dynamic EML (`OPERATIONS lt_ops`, `ENTITY (lv_entity)`), `COMMIT ENTITIES BEGIN ... END`, lock conflict enforcement & root delegation, ETag auto-stamping & conflict checks, draft-table snapshot/restore on `ROLLBACK ENTITIES`, `CLEANUP_FINALIZE`, DCL enforcement in RAP EML, and business event listener hooks.
- **OData V4 Protocol, DCL Evaluator & `abap-cloud-serve` (`odata_runtime.rs`, `bins/abap-cloud-serve`):**
  - Added OData V4 recursive deep insert (`CREATE` + `CREATE BY \_Assoc`), boolean/phrase `$search`, BDEF `etag_master`/`total_etag` ETag/`If-Match` (`412`)/`If-None-Match` (`304`) concurrency, and `sap-messages` response headers from `REPORTED`.
  - Added `draftResume` metadata, `<Function>` CSDL + GET dispatch for `RapFunctionDef`, collection-bound `<Action>` for `is_static` actions (omitting `is_internal`), unbound action/function routing, and per-property `Measures.ISOCurrency`, `Measures.Unit`, and `Common.v1.Text` annotations.
  - Extended `$filter` with `in`, string/date/math functions, navigation paths, and `_Assoc/any(...)`/`_Assoc/all(...)` collection lambdas.
  - Enforced `#PRIVILEGED_ONLY` across SQL, EML, and OData; evaluated dotted DCL association paths, `INHERITING CONDITIONS ... REPLACING { ... }` rewriting, and full CDS queries for custom `DEFINE ASPECT`s.
  - Auto-provisioned workspace `DEFINE TABLE` and BDEF `persistent table`/`draft table` schemas in `abap-cloud-serve` storage backends.

---

## `0.5.0` (`wasm v0.5.0` / `cli v0.3.0` / `mcp v0.3.0`) — 2026-12-31

### Added — Full ABAP Cloud Coverage, AUnit Mocking, Navigation & Signature Help (PRs `#45`–`#47`)
- **Language, Operators & Internal Tables:** `LOOP AT`/`FOR ... STEP`, `METHODS ... PREFERRED PARAMETER`, `INCLUDE TYPE ... AS ... RENAMING WITH SUFFIX` / `BOXED`, `DELETE itab FROM ... TO ...`, `SELECT ... INTO NEW @DATA(...)`, string/byte/bit operations (`FDPOS`, `GET/SET BIT`), interface composition & defaults, `CLEAR ... WITH`, `FREE`, `ASSIGN ... CASTING`, `MESSAGE ... INTO`, `MESH` types & mesh paths, `LET` in `COND`/`SWITCH`, `FIND`/`REPLACE PCRE` with submatches/tables, `REFERENCE INTO` live mutation, `MODIFY`/`INSERT`/`COLLECT`/`AT` control-level breaks, dynamic OO, and `RAISE SHORTDUMP`/`MESSAGE` + `CATCH BEFORE UNWIND`.
- **ABAP Unit & Test Doubles:** Completed `CL_ABAP_UNIT_ASSERT` (`assert_not_bound`, float tolerance, `CP`/`NP`, `assert_table_contains`, `assert_that`, skip/quit modes), added `CL_ABAP_TESTDOUBLE` stubbing/verification, and supported `TEST-SEAM` / `TEST-INJECTION`.
- **SQL, CDS, DCL & RAP:** DCL enforcement on `SELECT` + `WITH PRIVILEGED ACCESS` (with privileged ADT F8 data preview), `DEFINE ASPECT`, SQL cursors (`OPEN`/`FETCH`/`CLOSE CURSOR`), `UPDATE ... SET +=`/`-=`, `INSERT ... ACCEPTING DUPLICATE KEYS`, inline `FROM HIERARCHY(...)`, `STRING_AGG`, timestamp/hex SQL builtins, `OFFSET`, `CROSS JOIN`, window frames (`LEAD`/`LAG`/`FIRST_VALUE`/`LAST_VALUE`/`NTILE`), `GROUPING SETS`/`ROLLUP`/`CUBE`, `PACKAGE SIZE`, CDS Custom Entities (`IF_RAP_QUERY_PROVIDER`), `DEFINE HIERARCHY`, `EXTEND VIEW ENTITY`, virtual elements, unmanaged RAP, `additional`/`unmanaged save`, late numbering (`adjust_numbers`), business events, side effects, global/instance authorization, precheck, projection `AUGMENTING`, BDEF extensions, `SET LOCKS OF`, `GET PERMISSIONS OF`, and `UPDATE/DELETE BY \_Assoc`.
- **Static Checks & LV5 Gatekeeper:** Static checks for unknown struct fields, incompatible assignments, unknown named method params, and unhandled `CX_STATIC_CHECK`; expanded Gatekeeper rules and Quick Fixes for `RANGES`, `SEARCH`, `REDEFINITION`, and `FINAL` writes.
- **Released Cloud Standard Library:** `CL_SXML` XML/JSON reader & writer, `CL_ABAP_GZIP`, `CL_ABAP_RUNTIME`, `CL_ABAP_EXCEPTIONAL_VALUES`, `CL_ABAP_RANDOM_FLOAT`/`PACKED`/`DECFLOAT34`, `CL_ABAP_DATFM`/`TIMEFM`, `CL_ABAP_BEHV_AUX`, RTTI constants & factories, `CL_WEB_HTTP_UTILITY`, SHA/HMAC message digest, `CL_ABAP_ZIP`, and `CL_ABAP_CORRESPONDING`.
- **IDE, CLI, ADT & MCP Navigation:** Signature Help (`intel.rs`, WASM, Web IDE, MCP), F3/F12 Go-to-Definition and Shift+F12 Where-Used References across HIR, ADT, WASM, Web IDE, MCP, and CLI (`abap-cloud def` / `refs`).

---

## `0.4.0` (`wasm v0.4.0` / `cli v0.2.0` / `mcp v0.2.0`) — 2026-12-30

### Added — Clean-Room Parser, Exact Decfloat, OO Visibility & Tiers 1–3 Parity (PRs `#40`–`#44`)
- **Clean-Room Syntax Crate (`abap-cloud-syntax`):** Replaced vendored parser crates with a pure-Rust lossless `rowan` parser for ABAP Cloud and all 5 CDS dialects (`DDLS`, `DDLX`, `DCL`, `BDEF`, `SRVD`), backed by a full conformance and truncated-prefix fuzz battery.
- **Exact IEEE-754 Decfloat & OO Visibility:** Added exact `DECFLOAT16` / `DECFLOAT34` arithmetic (`decfloat.rs`) and full static OO visibility checking (`PUBLIC`/`PROTECTED`/`PRIVATE`, `READ-ONLY`, `CREATE PRIVATE`, `FRIENDS`, `FINAL`/`REDEFINITION`, abstract & interface completeness).
- **ABAP Cloud Language Tiers 1–3:** `IS INSTANCE OF`, `CASE TYPE OF`, `IS SUPPLIED`, `ALIASES`, `LIKE`, `EXACT`, substrings, bitwise ops, enums, `ASSIGN COMPONENT`, secondary table key declarations, `SHIFT`/`TRANSLATE`/`FIND`, OO `EVENTS`/`RAISE EVENT`/`SET HANDLER`, `STATICS` persistence, fixed `HEX`/`INT1`/`INT2`, timestamps, `RETRY`/`RESUME`, undeclared var & unknown method checks, `CL_ABAP_MATH`, `CL_ABAP_FORMAT`, `XCO_CP`, `CL_ABAP_STRING_UTILITIES`, and RTTI `CREATE DATA TYPE HANDLE`.

---

## `0.3.1` (`wasm v0.3.1` / `cli v0.1.1`) — 2026-12-29–2026-12-30

### Added — Bytecode Slots, Template Formatting, Eclipse ADT 3.56 & Provenance (PRs `#33`–`#39`)
- **VM Performance:** Compiled hot `HirExpr` nodes to flat bytecode with indexed local slots.
- **String Templates:** Added `DATE`, `TIME`, `TIMESTAMP`, `NUMBER`, `XSD`, and `COUNTRY` formatting options.
- **Eclipse ADT 3.56 Compatibility (`abap-cloud-adt`):** Added outline (`objectstructure` with `source/main` `xml:base` and `#start` fragments), F8 data preview, `ZLOCAL`, feeds, virtualhost, and pretty-printer settings.
- **Release Engineering:** Added SLSA build provenance attestations for CLI and MCP binaries, synced CLI `--version` with release tags, fixed bare `--remote` flag parsing, and bundled third-party FOSS notices across npm and GitHub Release artifacts.

---

## `0.3.0` (`wasm v0.3.0` / `cli v0.1.0`) — 2026-12-29

### Added — ADT Server, CLI, Fiori Elements Preview & RAP100 Parity (PRs `#20`–`#32`)
- **SAP ADT HTTP/XML Server (`abap-cloud-adt`):** Full ADT emulator for `SAPSE.adt-vscode` and Eclipse ADT (discovery, logon, Create New Object wizard, checkruns/reporters, activation, classrun, AUnit, Phase 2 code intel/ATC/quick fixes, and `RemoteCapBackend` per-user workspace persistence with HMAC verification & eviction).
- **ABAP Cloud CLI (`abap-cloud-cli`):** Clean Core lint (`check` with SARIF & CRLF-safe `--fix`), `fmt`, `run`, `test` (JUnit/JSON), `preview`, `debug`, `sql`, `new`, `symbols`, `search`, `schemas`, `expand`, `disasm`, `--remote` MCP client, and unified `abap-cloud mcp` server.
- **Fiori Elements Preview & RAP100 Parity:** Phase 1–3 Playground OData V4 & ICM HTTP Service Binding UI, persistent sandbox DB, full RAP100 Exercises 1–9 compiler & VM parity, OData V4 draft protocol, Fiori Elements previewer, and opt-in live SAP HANA Cloud & PostgreSQL driver test suites.

---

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
