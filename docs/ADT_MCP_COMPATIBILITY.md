# ABAP Cloud Playground MCP Server & `SAPSE.adt-vscode` Compatibility

`bins/abap-cloud-mcp` exposes the pure-Rust `abap-cloud-rs` engine over the **Model Context Protocol (MCP `2025-03-26` / `2024-11-05`)** for both:
1. **Public Cloud (`https://developers.sap.com/mcp/abap`)** — stateless, zero-binding Cloud Foundry microservice (`cflinuxfs5`, `binary_buildpack`, `128M`).
2. **Local Developer & AI-Agent Workflows** — Streamable HTTP (`http://localhost:2236/mcp` + Bearer token) and `--stdio` over a local ABAP File Format (AFF) directory.

Its tool surface is intentionally aligned with SAP's official **[ABAP Development Tools for VS Code (`SAPSE.adt-vscode`)](https://marketplace.visualstudio.com/items?itemName=SAPSE.adt-vscode)** ADT MCP Server so prompts, skills, and custom agents (such as `abap-developer.agent.md`) transfer cleanly between the zero-friction educational playground and a licensed SAP BTP ABAP Environment or SAP S/4HANA Cloud system.

---

## Quick Start

### 1. Local HTTP Mode (Drop-In Match for `SAPSE.adt-vscode`)

```bash
cargo run -p abap-cloud-mcp -- --workspace ./my-abap-src --port 2236 --enable-edit-file
```

On startup, `abap-cloud-mcp` auto-generates a Bearer token (or accepts `--token <secret>`) and prints a ready-to-paste VS Code MCP snippet matching `SAPSE.adt-vscode`:

```json
{
  "servers": {
    "abap-cloud-playground": {
      "type": "http",
      "url": "http://localhost:2236/mcp",
      "headers": {
        "Authorization": "Bearer <printed-token>"
      }
    }
  }
}
```

### 2. Local Stdio Mode (Claude Code, OpenCode, Cursor, VS Code)

```json
{
  "mcpServers": {
    "abap-cloud-playground": {
      "command": "abap-cloud-mcp",
      "args": ["--stdio", "--workspace", "./my-abap-src", "--enable-edit-file"]
    }
  }
}
```

### 3. Stateless Public Mode (`developers.sap.com/mcp/abap`)

```bash
abap-cloud-mcp --stateless --host 0.0.0.0 --port 8080 --max-concurrent 8 --rate-limit-rpm 120 --trust-proxy
```

Endpoints served:
- `GET /health/ready` — Cloud Foundry readiness check (exempt from rate limiting)
- `POST /mcp/abap` — Public approuter target (`https://developers.sap.com/mcp/abap`)
- `POST /mcp` — Local/standard MCP endpoint
- `/sap/bc/adt/*` — Optional SAP ADT HTTP/XML emulator (rate-limited uniformly with MCP routes)

Security & protocol hardening:
- Negotiates `protocolVersion` during `initialize` (`2025-03-26`, `2024-11-05`) and handles `notifications/cancelled` & `notifications/initialized` cleanly.
- Keys per-IP rate limiting on the real socket peer IP (`ConnectInfo<SocketAddr>`) by default; only consults `X-Forwarded-For` (rightmost trusted proxy hop) when `--trust-proxy` (`ABAP_MCP_TRUST_PROXY=true`) is explicitly enabled.
- Evicts stale/oldest rate-limit buckets when `MAX_RATE_BUCKETS` (`10_000`) is reached instead of clearing the entire map.

### 4. Unified `abap-cloud` CLI (`abap-cloud mcp` & `--remote`)

The `abap-cloud` CLI (`bins/abap-cloud-cli`, see [`docs/CLI_DESIGN.md`](CLI_DESIGN.md)) embeds both the local engine and the MCP server in a single binary, and can also act as a Streamable HTTP client against `/mcp/abap` or a local `http://localhost:2236/mcp` endpoint:

```bash
# Start the exact same MCP server from the unified CLI
abap-cloud mcp --stdio --workspace ./my-abap-src --enable-edit-file
abap-cloud mcp --workspace ./my-abap-src --port 2236

# Target the hosted developers.sap.com MCP endpoint or a local MCP server from the CLI
abap-cloud --remote check ./src --format sarif
abap-cloud --remote check ./src --static
abap-cloud --remote http://localhost:2236/mcp --token <secret> test ./src --format junit
```

---

## Surface Compatibility Matrix (`SAPSE.adt-vscode`)

### Supported AFF Object Types (All 13)

`CLAS`, `INTF`, `DDLS`, `BDEF`, `DDLX`, `DCLS`, `SRVD`, `TABL`, `DTEL`, `DOMA`, `STRU`, `MSAG`, `SRVB`.

### ADT-Compatible Tools (`abap_*`)

| Tool | `SAPSE.adt-vscode` Equivalent | `abap-cloud-mcp` Behavior |
|---|---|---|
| `abap_destination_list` | `abap_destination_list` | Returns virtual `ABAP_PLAYGROUND` destination (`$TMP`, Language Version 5, 2611/2702). |
| `abap_repository_search_object` | `abap_repository_search_object` | Wildcard (`*`, `?`) search across workspace AFF files (all 13 types), built-in `/DMO/*` tables/views, and released stdlib classes. |
| `abap_repository_list_creatable_types` | `abap_repository_list_creatable_types` | Lists all 13 supported AFF types (`CLAS`, `INTF`, `DDLS`, `BDEF`, `DDLX`, `DCLS`, `SRVD`, `TABL`, `DTEL`, `DOMA`, `STRU`, `MSAG`, `SRVB`). |
| `abap_object_get_creatable_type_detail` | `abap_object_get_creatable_type_detail` | Naming rules (`Z*`/`Y*`), `$TMP`, AFF patterns, and includes for all 13 AFF types. |
| `abap_object_validate_creation` | `abap_object_validate_creation` | Enforces `CLOUD_SAP_NAMESPACE` and duplicate detection. |
| `abap_object_create` | `abap_object_create` | Scaffolds clean ABAP Cloud AFF files for all 13 types (including optional `.clas.testclasses.abap` and `.acds` extensions). |
| `abap_object_get_file_uri` / `abap_object_list_file_uris` | Same | Resolves main file + includes (`testclasses`, `locals_def`, `locals_imp`) to `file://` or `abap://` URIs. |
| `abap_object_read_file` | `abap_object_read_file` | Reads local AFF file, inline file, or generated DDL for `/DMO/*` schemas. |
| `abap_object_edit_file` | `abap_object_edit_file` | Disabled by default; enabled only with `--workspace` + `--enable-edit-file` (mirrors `adt.mcpServer.enableEditFileToolForABAPObjects`). |
| `abap_object_get_aff_specification` | `abap_object_get_aff_specification` | Returns AFF filename, alternate extensions, and include conventions for all 13 types. |
| `abap_object_get_document_symbols` | `abap_object_get_document_symbols` | Flat outline of classes, interfaces, methods, attributes, constants, types, CDS views, and BDEF actions/determinations/validations. |
| `abap_object_find_definition` | Go-to-Definition (`F3`) | Workspace-wide Go-to-Definition at 1-based `(line, column)` across ABAP, CDS, BDEF, and DDIC tables. |
| `abap_object_find_references` | Where-Used (`Ctrl+Shift+G`) | Workspace-wide Where-Used references at 1-based `(line, column)` (method-scoped for locals/params, ignoring comments & string literals). |
| `abap_object_signature_help` | Signature Help | Active callable signature, parameter list, and `activeParameter` index at 1-based `(line, column)`. |
| `abap_object_hover` | Hover (`F2`) | Rich type & documentation card (`signature`, `category`, `documentation`, struct & RAP derived-type `fields`) at 1-based `(line, column)`. |
| `abap_object_complete` | Code Completion (`Ctrl+Space`) | Context-aware ABAP Cloud & CDS completion items (methods, fields, variables, stdlib classes, snippets) at 1-based `(line, column)`. |
| `abap_object_check` | `abap_object_check` | Syntax + ABAP Cloud Gatekeeper v5 diagnostics + Quick Fix metadata (supports optional `staticOnly: true` for per-file checks). |
| `abap_object_activate` | `abap_object_activate` | Full cross-file HIR lowering + VM bytecode compilation verification. |
| `abap_unit_run_tests` | `abap_unit_run_tests` | Executes `FOR TESTING` ABAP Unit classes (`cl_abap_unit_assert`) with optional `objectName`/`testMethod` filters and `RuntimeContext` (`user`, `roles`, `date`, `timezone`). |
| `abap_atc_run_start` / `abap_atc_run_get_result` | Same | Runs ABAP Cloud Gatekeeper rules as ATC findings. |
| `abap_atc_quickfixes_apply` | `abap_atc_quickfixes_apply` | Applies deterministic 1-click Quick Fix replacements in reverse UTF-16 offset order. |
| `abap_object_list_actions` / `abap_object_run_action` | Same | Exposes `run_classrun`, `run_unit_tests`, `data_preview` (`F8`), `format`, and `debug_trace`. |

### Playground Convenience Tools (`abap_playground_*`)

Namespaced separately so they never collide with future `SAPSE.adt-vscode` tools:
- `abap_playground_run` — One-shot execution of Scratchpad or strict ADT class workspaces (supports `user`, `roles`, `date`, `timezone`; returns `plainConsole`, `unitTests`, and committed `rapEvents`).
- `abap_playground_preview_entity` — Direct `F8` Data Preview on CDS View Entities or `/DMO/*` tables (supports `user`, `roles`, `date`, `timezone`, and `privilegedAccess` defaulting to `true`; set `privilegedAccess: false` to enforce CDS DCL row authorization).
- `abap_playground_debug_trace` — Deterministic statement-level trace (stack, locals, `sy`, uncommitted RAP buffer; supports `user`, `roles`, `date`, `timezone`).
- `abap_playground_expand_to_class` — Expand Scratchpad snippet into an `if_oo_adt_classrun` ADT class.
- `abap_playground_compile_cds_sql` — Compile a CDS View Entity to parameterized `hana` / `postgres` / `sqlite` SQL.
- `abap_playground_odata` — Execute an OData V4 request (`GET`/`POST`/`PATCH`/`PUT`/`DELETE`) against a workspace `SRVD`/`SRVB`/`DDLS`/`BDEF` (`path` with inline query string or `query` map, `serviceName`, `headers`, `body`, `keyMode`, `user`, `roles`, `date`, `timezone`), returning `{ ok, status, headers, body, json?, tableDeltas, rapEvents }`.

### MCP Resources

- `abap://dmo/schemas` — Column schemas and keys for all built-in `/DMO/*` tables & views.
- `abap://sandbox/capabilities` — Supported ABAP Cloud 2611/2702 features, all 13 AFF object types, dynamic stdlib list, and hard limits.
- `abap://aff/conventions` — AFF file patterns, includes, and `.acds` / `.json` conventions for all 13 AFF object types.
- `abap://stdlib/catalog` — Dynamic catalog of Tier-1 released ABAP Cloud standard library classes & interfaces rendered directly from `abap_cloud_aff::builtin_stdlib_catalog()`.

---

## Future Alignment Notes (`SAPSE.adt-vscode` Shape)

When adding new features to `abap-cloud-rs` or `abap-cloud-mcp`, keep these `SAPSE.adt-vscode` conventions in mind:
1. **AFF Multi-File Layout:** Keep unit tests in `<name>.clas.testclasses.abap` and local helper classes in `<name>.clas.locals_def.abap` / `<name>.clas.locals_imp.abap`; support `.as*`, `.acds`, and AFF `.json` (`DTEL`, `DOMA`, `MSAG`, `SRVB`) extensions.
2. **Editor / IDE Integrations:** `abap-cloud-hir` (`highlight_source`, `complete_at`, `hover_at`, `signature_help_at`, `find_definition_at`, `find_references_at`, `format_source`, `document_symbols`) maps directly to LSP (`abap` & `acds` language IDs), `abap-cloud-vm::debug` maps to DAP (`abap-debugger`), and `preview_entity` maps to `abap-sql-notebook` (`*.abapsql`).
3. **Educational Sandbox Boundaries:** Do not add transport management (`abap_transport_*`), ST22/Gateway feeds (`abap_feed_*`), or classic R/3 APIs. Keep every public cloud execution strictly stateless under compile-time ceilings and the SAP Developer License Agreement v3.2.
