# Design Specification: `abap-cloud` CLI (ABAP Cloud Playground & Clean Core Lint CLI)

**Status:** Implemented (Phases 1–3)  
**Tracking Issue:** [`sap-tutorials/tutorials-ims#3647`](https://github.com/sap-tutorials/tutorials-ims/issues/3647)  
**Repository:** `sap-tutorials/abap-cloud-rs` (`bins/abap-cloud-cli`)  
**License:** SAP Developer License Agreement, Version 3.2  

---

## 1. Purpose & Positioning

`abap-cloud` is a single-binary, pure-Rust command-line tool that exposes the existing `abap-cloud-rs` engine directly in local terminals, CI pipelines, and AI coding workflows:

- **Clean Core Linting & Formatting:** Enforce `abap_for_cloud_development` (Language Version 5) rules (`CLOUD_NO_WRITE`, `CLOUD_NO_SUBROUTINES`, `CLOUD_OBSOLETE_MOVE`, `CLOUD_SAP_NAMESPACE`, etc.), auto-apply deterministic Quick Fixes (`--fix`), emit GitHub Code Scanning **SARIF 2.1.0** annotations, and format ABAP + CDS sources (`Shift+F1` Pretty Printer).
- **Local Educational Execution & Unit Testing:** Run Scratchpad or strict `if_oo_adt_classrun` classes, execute `FOR TESTING` ABAP Unit suites (with JUnit XML / JSON CI output), preview CDS View Entities / `/DMO/*` tables (`F8`), inspect deterministic `/h` execution traces + uncommitted RAP buffers, and compile CDS View Entities to parameterized HANA / PostgreSQL / SQLite SQL.
- **AFF Scaffolding & Introspection:** Scaffold all 13 ABAP File Format types (`CLAS`, `INTF`, `DDLS`, `BDEF`, `DDLX`, `DCLS`, `SRVD`, `TABL`, `DTEL`, `DOMA`, `STRU`, `MSAG`, `SRVB`), invoke OData V4 endpoints (`odata`), inspect Go-to-Definition (`def`), Where-Used (`refs`), Hover cards (`hover`), Signature Help (`sig`), document symbols (`symbols`), search workspace + `/DMO/*` + released stdlib APIs, inspect `/DMO/*` schemas, and generate shell completions (`completions`).
- **Optional Remote MCP Mode & Unified MCP Server:** Target `https://developers.sap.com/mcp/abap` or a local `SAPSE.adt-vscode`-compatible MCP endpoint via `--remote [url]`, and optionally launch the embedded MCP server directly via `abap-cloud mcp`.

### Explicit Non-Goals & Governance Guardrails

- **Not a standalone ABAP Application Server:** All runtime execution paths (`run`, `test`, `preview`, `debug`) continue to enforce compile-time hard ceilings (`MAX_WORKSPACE_FILES = 20`, `MAX_WORKSPACE_SOURCE_BYTES = 256 KiB`, `HARD_MAX_FUEL = 1_000_000`, `HARD_MAX_HEAP_OBJECTS = 100_000`, `MAX_DB_TABLE_ROWS = 5_000`, `HARD_MAX_TRACE_STEPS = 5_000`, `HARD_MAX_PREVIEW_ROWS = 500`) and `CLOUD_SAP_NAMESPACE` restrictions.
- **No Classic R/3, RFC/BAPI, Dynpro, or Unmanaged ABAP I/O:** The embedded VM remains a stateless in-memory sandbox seeded only with the `/DMO/*` Flight Reference dataset.
- **Zero WASM Bundle Regression:** CLI-only concerns (filesystem discovery, SARIF/JUnit formatters, HTTP client, scaffolding) must not bloat `crates/abap-cloud-wasm`.
- **Pure-Rust Static Portability:** Preserve `#![forbid(unsafe_code)]` and zero C/OpenSSL dependencies so `x86_64-unknown-linux-musl`, `aarch64-apple-darwin`, and `x86_64-pc-windows-msvc` release builds remain self-contained.

---

## 2. Execution Architecture

| Mode | Trigger | How It Executes | Best For |
|---|---|---|---|
| **Embedded Native (Default)** | *(default)* | Links `abap-cloud-hir` and `abap-cloud-vm` directly in-process (same Rust engine & limits as browser WASM, no WASM host overhead). | Local dev, offline CI linting/formatting, ABAP Unit tests, zero CF compute cost, no rate limits. |
| **Remote MCP (`--remote`)** | `--remote [URL]` or `ABAP_CLOUD_REMOTE` | Sends Streamable HTTP JSON-RPC 2.0 `tools/call` / `resources/read` requests to `https://developers.sap.com/mcp/abap` (default when `--remote` is given without a value), `http://localhost:2236/mcp`, or any `SAPSE.adt-vscode`-compatible MCP endpoint. | Smoke-testing `/mcp/abap`, targeting a running local `abap-cloud-mcp` or ADT MCP server with the same CLI UX. |

> **Why not hit `/abap-playground/`?** The browser Studio SPA executes `abap-cloud-wasm` entirely client-side. `/mcp/abap` is already the hosted server-side execution endpoint.

---

## 3. Crate & Module Architecture

To share AFF parsing/scaffolding cleanly between `bins/abap-cloud-mcp` and `bins/abap-cloud-cli` without adding bytes to `abap-cloud-wasm`:

```text
crates/
├── abap-cloud-value/       # (unchanged) ABAP runtime values & types
├── abap-cloud-hir/         # + lint_file() + apply_quick_fixes() (tiny, pure, benefits WASM + MCP + CLI)
├── abap-cloud-vm/          # (unchanged) Bytecode VM, SQL/CDS compiler, RAP runtime, /h debugger
├── abap-cloud-wasm/        # (unchanged) Browser & Node.js WASM bindings
└── abap-cloud-aff/         # NEW (non-WASM, publish = false): shared AFF types & helpers extracted from
                            # bins/abap-cloud-mcp/src/workspace.rs:
                            #   - AffObjectType, AffFileInfo, parse_aff_file_name, is_supported_source_file
                            #   - validate_object_creation, scaffold_object
                            #   - builtin_stdlib_catalog, format_builtin_dmo_ddl, wildcard_match

bins/
├── abap-cloud-mcp/         # Uses abap-cloud-aff; keeps standalone binary for CF deployment & scripts
├── abap-cloud-serve/       # (unchanged)
└── abap-cloud-cli/         # Upgraded `abap-cloud` binary
    └── src/
        ├── main.rs         # Clap entrypoint & exit code dispatch
        ├── cli.rs          # Global flags & subcommand definitions
        ├── discovery.rs    # File / directory / stdin (`-`) AFF workspace loader
        ├── remote.rs       # Optional Streamable HTTP MCP client (`ureq` v3 + rustls)
        ├── output/
        │   ├── mod.rs
        │   ├── text.rs     # Human diagnostics (source snippet, caret, Quick Fix hint)
        │   ├── sarif.rs    # SARIF 2.1.0 serializer for GitHub Code Scanning / PR annotations
        │   └── junit.rs    # JUnit XML serializer for `abap-cloud test`
        └── commands/
            ├── check.rs    # check [--fix] [--dry-run] [--static] [--format text|json|sarif]
            ├── fmt.rs      # fmt [--check] [--write]
            ├── run.rs      # run [--max-fuel] [--json]
            ├── test.rs     # test [--max-fuel] [--format text|json|junit]
            ├── preview.rs  # preview <entity> [--max-rows] [--format table|json|csv]
            ├── debug.rs    # debug [--max-steps] [--breakpoints-only] [--json]
            ├── sql.rs      # sql <entity> [--dialect hana|postgres|sqlite]
            ├── new.rs      # new <type> <name> [--dir] [--acds] [--with-tests]
            ├── symbols.rs  # symbols [paths...] [--json]
            ├── search.rs   # search <query> [--type] [--json]
            ├── schemas.rs  # schemas [table] [--json]
            ├── expand.rs   # expand <file> [--class-name]
            ├── disasm.rs   # disasm [paths...]
            └── mcp.rs      # mcp [--stdio | --port 2236 | --stateless ...] (delegates to abap-cloud-mcp)
```

### Additions to `crates/abap-cloud-hir`

1. **`lint_file(file_name: &str, content: &str) -> Vec<CloudDiagnostic>`**
   - Extracts the single-file parse + Gatekeeper loop already in `crates/abap-cloud-hir/src/lower.rs`:
     - DDIC table files (`is_ddic_table_file`): syntax & `CLOUD_SAP_NAMESPACE` checks.
     - CDS dialects (`detect_cds_dialect_with_content`): `abap_cloud_syntax::cds::parse` (`CDS_SYNTAX_ERROR`) + DDLS `CLOUD_SAP_NAMESPACE` check.
     - ABAP sources: `abap_cloud_syntax::abap::parse` (`SYNTAX_ERROR`) + `check_abap_cloud_rules`.
   - Zero workspace file-count or 256 KiB cap because no HIR lowering or VM execution occurs.

2. **`apply_quick_fixes(content: &str, diagnostics: &[CloudDiagnostic], filter_codes: &[String]) -> (String, Vec<AppliedQuickFix>)`**
   - Normalizes input via `SourceText::from_normalized` (matching how spans were computed), sorts non-overlapping `QuickFix` entries descending by `qf.start_utf16` (using `qf.start_utf16..qf.end_utf16`, falling back to `diag.loc`), applies splices safely, and restores original CRLF line endings if the input file used `\r\n`.
   - Replaces the duplicated inline splice logic in `bins/abap-cloud-mcp/src/tools.rs` (`handle_atc_quickfixes_apply`) so CLI and MCP produce byte-identical Quick Fixes.

---

## 4. Command Surface & UX

### Global Flags

| Flag | Env Var | Default | Description |
|---|---|---|---|
| `--remote [URL]` | `ABAP_CLOUD_REMOTE` | *(off — local)* | Execute against a remote MCP endpoint (`https://developers.sap.com/mcp/abap` if flag passed without value). |
| `--token <SECRET>` | `ABAP_CLOUD_TOKEN` | *(none)* | Optional `Authorization: Bearer <token>` header for `--remote` (never logged). |
| `--timeout <SECS>` | `ABAP_CLOUD_TIMEOUT` | `30` | HTTP timeout in seconds for `--remote`. |
| `-q`, `--quiet` | — | `false` | Suppress informational stderr notices (e.g., mode notes, clamp notes). |

### Subcommands

#### Clean Core Linting & Formatting

- **`abap-cloud check [paths...]`** (defaults to `.` if omitted; supports `-` for stdin)
  - `--fix`: Auto-apply available Gatekeeper Quick Fixes in place.
  - `--dry-run`: With `--fix`, show unified diff / summary without modifying files.
  - `--codes <CODE,...>`: Restrict `--fix` (or reporting) to specific diagnostic codes (e.g., `CLOUD_NO_WRITE,CLOUD_OBSOLETE_MOVE`).
  - `--static`: Force per-file static Gatekeeper mode (skip cross-file HIR lowering).
  - `--format <text|json|sarif>`: Output format (default: `text`).
  - `--strict`: Treat `warning` diagnostics as non-zero exit failures.
  - **Auto-scaling rule:** If discovered files fit within `MAX_WORKSPACE_FILES` (20) and `MAX_WORKSPACE_SOURCE_BYTES` (256 KiB) and `--static` is not set, `check` runs full `lower_workspace` (syntax + Gatekeeper v5 + cross-file CDS/BDEF/type checks). If a repo exceeds either limit, `check` automatically switches to per-file `lint_file` across all discovered AFF files and emits a single stderr note (`note: 47 files discovered; running per-file static ABAP Cloud v5 checks`).

- **`abap-cloud fmt [paths...]`** (defaults to `.`; supports `-` for stdin)
  - `--check`: Exit `1` if any file would change (CI mode, prints list of unformatted files).
  - `--write` / `-w`: Rewrite files in place (default for directories; for a single file or `-`, prints formatted source to stdout unless `--write` is passed).

#### Execution, Unit Testing, Data Preview & OData V4

Shared `RuntimeContext` flags on `run`, `test`, `preview`, `debug`, and `odata`:
- `--user <NAME>`: ABAP user name (`sy-uname` / `$session.user`).
- `--roles <ROLE,...>`: Comma-separated caller authorization roles/scopes evaluated by CDS DCL `pfcg_auth(...)`.
- `--date <YYYYMMDD>`: System/user date (`sy-datum` / `cl_abap_context_info=>get_user_date`).
- `--timezone <TZ>`: User timezone (e.g., `UTC`, `CET`, `EST`) for `cl_abap_context_info=>get_user_time_zone`.

- **`abap-cloud run [paths...]`** (supports `-` for stdin)
  - `--max-fuel <N>` (default `250000`, hard-clamped to `1_000_000`)
  - `--user`, `--roles`, `--date`, `--timezone`
  - `--json`: Emit full `ExecutionResult` JSON (including `rapEvents`).

- **`abap-cloud test [paths...]`** (defaults to `.`)
  - `--max-fuel <N>` (default `250000`, hard-clamped to `1_000_000`)
  - `--method <NAME>`: Filter test methods by case-insensitive substring match.
  - `--user`, `--roles`, `--date`, `--timezone`
  - `--format <text|json|junit>`: Human summary, structured JSON, or JUnit XML (`<testsuites>` / `<testsuite>` / `<testcase>`) for CI pipelines.

- **`abap-cloud preview <entity> [paths...]`**
  - `--max-rows <N>` (default `50`, hard-clamped to `500`)
  - `--param <KEY=VALUE>` (repeatable, for parameterized CDS View Entities)
  - `--privileged <true|false>` (default `true`; pass `--privileged false` to enforce CDS DCL row authorization using `--user`/`--roles`)
  - `--user`, `--roles`, `--date`, `--timezone`
  - `--format <table|json|csv>` (default: `table`).

- **`abap-cloud debug [paths...]`**
  - `--max-steps <N>` (default `500`, hard-clamped to `5_000`)
  - `--breakpoints-only`: Show only explicit `BREAK-POINT.` stops.
  - `--unit-tests`: Trace `FOR TESTING` ABAP Unit methods instead of `if_oo_adt_classrun~main`.
  - `--user`, `--roles`, `--date`, `--timezone`
  - `--json`: Emit full `DebugSessionTrace` JSON (steps, stack, `sy`, variables, uncommitted RAP buffer).

- **`abap-cloud odata <path_or_workspace> <odata_path>`**
  - `--method <GET|POST|PATCH|PUT|DELETE>` (default: `GET`)
  - `--body <STRING>`: Request body payload.
  - `--header <K:V>` (repeatable): HTTP request headers (e.g., `If-Match:*`).
  - `--service <NAME>`: Optional explicit `SRVD` service name override.
  - `--key-mode <camelCase|lower|upper>` (default: `camelCase`).
  - `--user`, `--roles`, `--date`, `--timezone`
  - `--format <text|json>` (or `--json`): Human-readable HTTP response or full structured JSON (`status`, `headers`, `body`, `json?`, `tableDeltas`, `rapEvents`).

#### CDS, Navigation, Introspection, Scaffolding & Completions

- **`abap-cloud sql <entity> [paths...]`**
  - `--dialect <hana|postgres|sqlite>` (default: `hana`)
  - `--param <KEY=VALUE>` (repeatable)
  - Compiles a CDS View Entity into parameterized SQL via `compile_query_plan_with_string_params`.

- **`abap-cloud new <type> <name>`**
  - `<type>`: All 13 AFF object types — `clas`, `intf`, `ddls`, `bdef`, `ddlx`, `dcls`, `srvd`, `tabl`, `dtel`, `doma`, `stru`, `msag`, `srvb`
  - `--dir <PATH>` (default: `.`)
  - `--acds`: Use `.acds` extension for CDS/DDIC files (matching `SAPSE.adt-vscode`)
  - `--with-tests`: Also scaffold `<name>.clas.testclasses.abap` for `clas`
  - `--description <TEXT>`
  - `--force`: Overwrite existing file(s)
  - Validates naming via `validate_object_creation` (enforces `Z*`/`Y*`/`LCL_*` namespace rules).

- **`abap-cloud symbols [paths...]`**
  - `--json`: Outline classes, interfaces, methods, attributes, CDS views, and BDEF actions/determinations/validations via `document_symbols`.

- **`abap-cloud def [paths...]`** / **`abap-cloud refs [paths...]`**
  - Supports `<FILE>:<LINE>:<COL>` shorthand or `--file <FILE> --line <N> --column <N>` and `--json`.
  - Resolves workspace-wide Go-to-Definition (`F3`) and Where-Used references (`Ctrl+Shift+G`).

- **`abap-cloud hover <file> <line> <col>`**
  - `--workspace <PATH>`: Optional workspace directory for cross-file symbol resolution.
  - `--format <text|json>` (or `--json`): Displays hover signature, category, documentation, and structure / RAP derived-type fields.

- **`abap-cloud sig <file> <line> <col>`**
  - `--workspace <PATH>`: Optional workspace directory for cross-file callable resolution.
  - `--format <text|json>` (or `--json`): Displays Signature Help (label, parameter list, active parameter index).

- **`abap-cloud search <query> [paths...]`**
  - `--type <CLAS|INTF|DDLS|BDEF|DDLX|DCLS|SRVD|TABL|DTEL|DOMA|STRU|MSAG|SRVB>`
  - `--json`: Wildcard (`*`, `?`) search across workspace AFF files, `/DMO/*` schemas, and released stdlib classes.

- **`abap-cloud schemas [entity]`**
  - `--json`: Lists all built-in `/DMO/*` Flight Reference tables/views, or prints generated DDL for a specific entity (e.g., `abap-cloud schemas /dmo/travel`).

- **`abap-cloud expand <file>`**
  - `--class-name <NAME>` (default: `zcl_playground_demo`)
  - Expands a Scratchpad snippet into a full `if_oo_adt_classrun` global class.

- **`abap-cloud disasm [paths...]`**
  - Prints compiled VM bytecode disassembly.

- **`abap-cloud completions <bash|zsh|fish|powershell>`**
  - Emits a self-contained shell completion script for Bash, Zsh, Fish, or PowerShell.

#### Embedded MCP Server

- **`abap-cloud mcp [flags...]`**
  - Exposes the exact same server flags as `abap-cloud-mcp` (`--stdio`, `--workspace`, `--enable-edit-file`, `--port`, `--host`, `--token`, `--no-auth`, `--stateless`, `--max-concurrent`, `--rate-limit-rpm`) by reusing `abap_cloud_mcp::{McpState, build_router, handle_rpc_request}`.
  - Developers only need to install **one** binary (`abap-cloud`), while `bins/abap-cloud-mcp` stays intact for the Cloud Foundry MTA (`mta/abap-cloud-mcp/mta.yaml`) and existing scripts.

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success (0 errors, all unit tests passed, all files formatted). |
| `1` | Domain failure (lint errors, unformatted files under `fmt --check`, failed unit test, ABAP runtime error). |
| `2` | Usage / I/O / remote transport error (invalid CLI args, unreadable path, HTTP 401/429/5xx, invalid JSON-RPC response). |

---

## 5. File Discovery Rules (`discovery.rs`)

When given a mix of files, directories, or no paths:
1. If no paths are provided, scan `.` (for `check`, `fmt`, `test`, `symbols`, `search`). For `run`/`expand`, accept `-` (stdin) or require explicit paths / auto-discover if AFF files exist in `.`.
2. When a path is a directory, recursively walk it while skipping `.git`, `node_modules`, `target`, `dist`, `.vscode`, and hidden directories.
3. Include files matching `is_supported_source_file` (`.abap`, `.clas.abap`, `.clas.testclasses.abap`, `.clas.locals_def.abap`, `.clas.locals_imp.abap`, `.intf.abap`, `.ddls.asddls`, `.ddls.acds`, `.bdef.asbdef`, `.bdef.acds`, `.ddlx.asddlx`, `.ddlx.acds`, `.dcls.asdcls`, `.dcls.acds`, `.srvd.assrvd`, `.srvd.acds`, `.tabl.abap`, `.astabl`, `.acds`).
4. Sort discovered paths deterministically (lexicographic POSIX-normalized relative path) so outputs, SARIF reports, and tests are reproducible across OSes.
5. Track both the **display/workspace name** (relative POSIX path or basename for single files) and the **on-disk `PathBuf`** so `--fix` and `fmt --write` write back to the exact file even in nested package directories (`src/zpkg/zcl_demo.clas.abap`).

---

## 6. Output Formats

### SARIF 2.1.0 (`check --format sarif`)

Emits a valid SARIF 2.1.0 log compatible with `github/codeql-action/upload-sarif@v3` and VS Code SARIF Viewer:
- `runs[0].tool.driver.name = "abap-cloud"`
- `runs[0].tool.driver.rules`: populated with unique rule IDs (`CLOUD_NO_WRITE`, `CLOUD_SAP_NAMESPACE`, `SYNTAX_ERROR`, `CDS_SYNTAX_ERROR`, etc.) + concise `shortDescription` and `helpUri`.
- `runs[0].results`: maps each `CloudDiagnostic` to `ruleId`, `level` (`error` / `warning` / `note`), `message.text`, and `locations[0].physicalLocation` (`artifactLocation.uri` as POSIX relative path + 1-based `region.startLine`, `startColumn`, `endLine`, `endColumn`).
- Includes `fixes` entries when `quick_fix` is present.

### JUnit XML (`test --format junit`)

Emits standard JUnit XML grouped by ABAP Unit test class:
- `<testsuites tests="N" failures="F">`
- `<testsuite name="LTCL_DEMO" tests="..." failures="...">`
- `<testcase classname="LTCL_DEMO" name="TEST_ADD">` (with `<failure message="...">` on assertion failure).

---

## 7. Remote MCP Transport (`--remote`)

Implemented with `ureq` v3 (already in `bins/abap-cloud-serve/Cargo.toml`, pure-Rust TLS via `rustls` + `ring`, zero OpenSSL) behind Cargo feature `remote` (enabled by default on `abap-cloud-cli`).

### Command → MCP Tool Mapping

| CLI Command | MCP Method / Tool | Notes |
|---|---|---|
| `check` | `tools/call` → `abap_object_check` | Sends inline `files` array (with `staticOnly: true` & batching when `--static` is passed); parses returned diagnostics into `text`/`json`/`sarif`. |
| `check --fix` | `tools/call` → `abap_atc_quickfixes_apply` | `writeToDisk: false`; CLI writes returned patched file contents locally (respecting `--dry-run`). |
| `fmt` | `tools/call` → `abap_object_run_action` (`action: "format"`) | Returns formatted source; CLI handles `--check` / `--write`. |
| `run` | `tools/call` → `abap_playground_run` | Passes `user`/`roles`/`date`/`timezone`; returns console output, fuel, `rapEvents`, runtime error. |
| `test` | `tools/call` → `abap_unit_run_tests` | Passes `testMethod` + `RuntimeContext`; maps unit test results to `text`/`json`/`junit`. |
| `preview` | `tools/call` → `abap_playground_preview_entity` | Passes `privilegedAccess` + `RuntimeContext`; maps columns/rows to `table`/`json`/`csv`. |
| `debug` | `tools/call` → `abap_playground_debug_trace` | Passes `RuntimeContext`; returns trace steps & RAP buffer snapshots. |
| `sql` | `tools/call` → `abap_playground_compile_cds_sql` | Returns dialect SQL & bound parameters. |
| `odata` | `tools/call` → `abap_playground_odata` | Invokes OData V4 endpoint with method/headers/body/`RuntimeContext`; returns status, JSON, table deltas & RAP events. |
| `def` / `refs` | `tools/call` → `abap_object_find_definition` / `abap_object_find_references` | Resolves Go-to-Definition and Where-Used across uploaded files. |
| `hover` / `sig` | `tools/call` → `abap_object_hover` / `abap_object_signature_help` | Displays Hover card and Signature Help at `(line, col)`. |
| `expand` | `tools/call` → `abap_playground_expand_to_class` | Returns expanded ADT class source. |
| `symbols` | `tools/call` → `abap_object_get_document_symbols` | Returns flat symbol outline. |
| `search` | `tools/call` → `abap_repository_search_object` | Searches remote workspace + `/DMO/*` + stdlib. |
| `schemas` | `resources/read` (`abap://dmo/schemas`) | Reads built-in `/DMO/*` schema catalog. |
| `new`, `disasm`, `completions`, `mcp` | *(local only)* | Returns clear exit-code `2` message if combined with `--remote`. |

### Protocol Details

- Sends `POST <url>` with `Content-Type: application/json`, `Accept: application/json, text/event-stream`, and optional `Authorization: Bearer <token>`.
- Parses both plain JSON-RPC 2.0 responses and `text/event-stream` (`data: {...}`) frames (for full Streamable HTTP MCP compatibility).
- Surfaces `401 Unauthorized` (hinting `--token` / `ABAP_CLOUD_TOKEN`) and `429 Too Many Requests` (showing `Retry-After` seconds) cleanly to stderr with exit code `2`.

---

## 8. Distribution & Release Pipeline

Add `.github/workflows/release-cli-binary.yml`, mirroring `.github/workflows/release-mcp-binary.yml`:

- **Triggers:** `workflow_dispatch` (`tag`) and `push` tags matching `abap-cloud-cli/v*`.
- **Target Matrix:**
  - `x86_64-unknown-linux-musl` → `abap-cloud-linux-x64-musl`
  - `aarch64-apple-darwin` → `abap-cloud-darwin-arm64`
  - `x86_64-pc-windows-msvc` → `abap-cloud-win32-x64.exe`
- **Artifacts:** Binaries + `SHA256SUMS.txt` published to GitHub Releases under `sap-tutorials/abap-cloud-rs`.
- **Future packaging follow-ups (out of scope for v0.1):** Homebrew tap / Scoop manifest, thin `npx @sap-tutorials/abap-cloud` launcher, and optional discovery hook in `SAP-samples/sap-devs-cli` (`sap-devs doctor`).

---

## 9. Phased Implementation Plan

### Phase 1 — Core Linter, Formatter, Shared AFF Crate & CI Outputs
1. Add `lint_file` and `apply_quick_fixes` (CRLF-safe) to `crates/abap-cloud-hir` with unit tests.
2. Extract shared AFF utilities into `crates/abap-cloud-aff` and rewire `bins/abap-cloud-mcp` to use it (verify zero regressions in existing `abap-cloud-mcp` tests).
3. Modularize `bins/abap-cloud-cli` with recursive AFF discovery, stdin (`-`), `check` (`--fix`, `--dry-run`, `--static`, `--format text|json|sarif`), `fmt` (`--check`, `--write`), `test` (`--format text|json|junit`), `preview` (`--param`, `--format table|json|csv`), `debug`, `sql`, `new`, `symbols`, `search`, `schemas`, `expand`, and `disasm`.
4. Add end-to-end CLI integration tests (`bins/abap-cloud-cli/tests/cli_integration.rs`) covering multi-file repos (>20 files static fallback), CRLF Quick Fixes, SARIF schema structure, JUnit XML, and sandbox ceiling enforcement.

### Phase 2 — Unified `mcp` Subcommand & `--remote` MCP Client
1. Add `abap-cloud mcp` delegating to `abap-cloud-mcp` library entrypoints (`--stdio` + HTTP modes).
2. Implement `remote.rs` using `ureq` v3 (`rustls`) supporting Streamable HTTP JSON & SSE responses, Bearer auth, and rate-limit errors.
3. Add integration tests spinning up an in-process `abap_cloud_mcp::build_router` on an ephemeral localhost port and running `abap-cloud --remote http://127.0.0.1:<port>/mcp ...` across `check`, `check --fix`, `fmt`, `run`, `test`, `preview`, `sql`, and `schemas`.

### Phase 3 — Release Automation & Documentation
1. Add `.github/workflows/release-cli-binary.yml` and update `ci.yml` to verify `abap-cloud-cli` tests + clippy.
2. Update `abap-cloud-rs/README.md` and `docs/ADT_MCP_COMPATIBILITY.md` with CLI quickstart, CI SARIF example, and licensing scope notes.
3. Optional follow-up PR in `sap-tutorials/tutorials-ims` linking the CLI alongside `/mcp/abap` in `docs/end-users/mcp-quickstart.md` and `/abap-playground/`.

---

## 10. Verification Checklist

- `cargo test --workspace` passes (including new HIR, AFF, CLI local, and CLI `--remote` integration tests).
- `cargo clippy --workspace --all-targets -- -D warnings` passes cleanly.
- `bash scripts/build-wasm.sh` produces no unexpected `.wasm` size regression.
- Verified with a synthetic 25-file AFF directory that:
  - `abap-cloud check <dir>` automatically uses per-file static Gatekeeper mode without failing on `SANDBOX_LIMIT_FILES`.
  - `abap-cloud run <dir>` still enforces `SANDBOX_LIMIT_FILES` (hard sandbox ceiling intact).
- Verified `abap-cloud check --format sarif` validates against SARIF 2.1.0 structure.
