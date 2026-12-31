# ABAP Development Tools (Eclipse ADT & `SAPSE.adt-vscode`) Support

`crates/abap-cloud-adt` provides a pure-Rust **SAP ADT HTTP/XML emulator** (`/sap/bc/adt/*`, `/sap/public/bc/icf/virtualhost`, and `/sap/public/bc/icf/logoff`) backed directly by `abap-cloud-hir` and `abap-cloud-vm`, allowing developers to connect both **ABAP Development Tools (ADT) in Eclipse** and SAP's **[ABAP Development Tools for VS Code (`SAPSE.adt-vscode`)](https://marketplace.visualstudio.com/items?itemName=SAPSE.adt-vscode)** directly to the lightweight ABAP Cloud Playground.

> **Educational Sandbox Notice:** All existing compile-time sandbox ceilings (`CLOUD_SAP_NAMESPACE`, `MAX_WORKSPACE_FILES = 20`, `MAX_WORKSPACE_SOURCE_BYTES = 256 KiB`, `HARD_MAX_FUEL = 1,000,000`, `/DMO/*` Flight dataset only, Language Version 5 only) are strictly enforced on every ADT request under the [SAP Developer License Agreement v3.2](../LICENSE).

---

## Connecting from Eclipse (ABAP Development Tools / ADT)

1. Install **ABAP Development Tools (ADT)** in Eclipse (`https://tools.hana.ondemand.com/latest`).
2. Open **`File` → `New` → `Other…` → `ABAP` → `ABAP Cloud Project`**.
3. Choose **SAP BTP ABAP Environment** → **Use a Service Instance URL**.
4. Enter **`https://developers.sap.com`** (or your deployed HTTPS host) and click **Next**.
5. Click **Open Logon Page in Browser**, then **Next** → **Finish**.
   - When connected through the `developers.sap.com` portal AppRouter, `/sap/public/bc/icf/virtualhost` automatically routes browser logon (`reentranceticket`) through `developers.sap.com` (preserving SAP Universal ID persistent workspaces) while directing ADT API traffic (`GET`/`POST`/`PUT`/`DELETE`) straight to the Cloud Foundry `abap-cloud-mcp` endpoint.
6. Expand **`Favorite Packages` → `ZLOCAL`** (aliased to `ZPLAYGROUND`) or **`System Library` → `ZPLAYGROUND`** / **`/DMO/FLIGHT`**:
   - Open `ZCL_DEMO_HELLO` (Outline view, edit, `Ctrl+S` Save, `Ctrl+F2` Check, `Shift+F1` Format, `Ctrl+Space` Code Completion, `F2` Element Info, `Ctrl+F3` Activate).
   - Press **`F9`** (Run as ABAP Application — Console), **`Ctrl+Shift+F10`** (ABAP Unit), or run **ATC** checks with **`Ctrl+1`** Quick Fixes.
   - Open `ZI_DEMO_FLIGHT` or `/DMO/FLIGHT` and press **`F8`** (Data Preview via `/sap/bc/adt/datapreview/cds` & `/sap/bc/adt/datapreview/ddic`).
   - Create new ABAP Cloud objects via **`Ctrl+N`** across all 13 AFF object types (Classes `CLAS`, Interfaces `INTF`, CDS Data Definitions `DDLS`, Behavior Definitions `BDEF`, Service Definitions `SRVD`, Metadata Extensions `DDLX`, Access Controls `DCLS`, Database Tables `TABL`, Data Elements `DTEL`, Domains `DOMA`, Structures `STRU`, Message Classes `MSAG`, and Service Bindings `SRVB`).

---

## Connecting from VS Code (`SAPSE.adt-vscode`)

> **Important:** `SAPSE.adt-vscode`'s embedded ADT language server (`HttpDestinationRegistry`) strictly requires an **`https://`** System URL (plain `http://` is rejected after browser logon).

### Option 1: Hosted Cloud Foundry HTTPS Endpoint (Zero-Config)

When `abap-cloud-mcp` is deployed to BTP Cloud Foundry (`mta/abap-cloud-mcp/mta.yaml`, `ABAP_ADT_ENABLED=true`), its CF HTTPS route already has a publicly trusted TLS certificate:

1. In VS Code, open the Command Palette (`Ctrl+Shift+P` / `Cmd+Shift+P`) and run **`ABAP: New Destination...`**.
2. Choose **`HTTP`**.
3. Enter the HTTPS System URL (e.g. `https://<abap-cloud-mcp-cf-host>`).
4. Enter a Destination ID (e.g. `ABAP_PLAYGROUND`).
5. Run **`ABAP: Add Destination as Folder to Workspace...`** and select **`Open with Default Browser`** when prompted for logon.
6. Expand **`System Library` → `ZPLAYGROUND` → `Source Code Library` → `Classes` → `ZCL_DEMO_HELLO`**, open `zcl_demo_hello.clas.abap`, edit, save, and press **`F9`** (Run ABAP Application) or run ABAP Unit tests!

Each anonymous browser logon automatically provisions an isolated, ephemeral in-memory sandbox pre-seeded with `ZCL_DEMO_HELLO` (with ABAP Unit tests) and `ZI_DEMO_FLIGHT` over `/DMO/FLIGHT` + `/DMO/CARRIER` (30-minute idle TTL).

### Option 1b: Persistent Authenticated VS Code Mode (via CAP / `developers.sap.com`)

When `abap-cloud-mcp` runs in `--stateless` mode with both `ABAP_WORKSPACE_API_URL` and `ABAP_WORKSPACE_API_KEY` configured (alongside optional `ABAP_WORKSPACE_DEBOUNCE_MS`, default `4000`, and `ABAP_ADT_MAX_SESSIONS_PER_USER`, default `2`), authenticated users logging on through the `developers.sap.com` AppRouter get **per-user persistent ABAP Cloud workspaces** stored in SAP HANA via CAP:

- **Authenticated logon & `sy-uname`**: AppRouter signs `X-Abap-User-Id`, `X-Abap-User-Ts`, and `X-Abap-User-Sig` (HMAC-SHA256, ±300s replay window) on `GET /sap/bc/adt/core/http/reentranceticket`. Missing or invalid headers fail open to an anonymous ephemeral sandbox (`sy-uname = 'DEVELOPER'`); authenticated sessions automatically inject their user ID into `sy-uname` (via `RuntimeContext`) for F9 ClassRun, ABAP Unit, Data Preview, and OData V4 Preview.
- **Hydration, write-behind & outage resilience**: Redeeming a user-bound ticket hydrates all 13 AFF object types (including active/inactive buffers and class includes `.clas.testclasses.abap`, `.clas.locals_def.abap`, `.clas.locals_imp.abap`) from CAP `GET /internal/abap-workspace/{userId}`. Genuine empty/404 workspaces initialize at revision `0`, whereas transient upstream `5xx`/network fetch failures fail open to a local starter session with remote flushing suspended so an existing persisted workspace is never overwritten with revision `0`. Edits (`PUT`, create, delete, quick fixes) flush via debounced SHA-256-deduplicated write-behind with bounded retries (up to 2 retries with backoff) on transient `5xx` errors and non-panicking logging on `409 Conflict`, while activation (`POST /sap/bc/adt/activation`), session close/logoff, per-user cap eviction, and idle-TTL eviction flush immediately.
- **Cross-client coherence**: CAP can invalidate cached in-RAM ADT sessions without overwriting newer web-playground edits via HMAC-authenticated `POST /internal/adt/evict-user`.

### Option 2: Local Workspace Mode (Synced to Local AFF Files)

1. Start `abap-cloud-mcp` against a local AFF directory:
   ```bash
   cargo run -p abap-cloud-mcp -- --workspace ./my-abap-src --port 2236
   ```
   Subdirectories (such as `src/` and `src/ddic/`) are discovered recursively while skipping `.git`, `target`, and `node_modules`.
2. Terminate local HTTPS in front of `http://127.0.0.1:2236` using an OS-trusted local certificate (e.g., `mkcert` + Caddy/Nginx). Because `SAPSE.adt-vscode`'s `adt-ls.ini` enables `-Declipse.platform.mergeTrust=true`, OS-trusted `mkcert` certificates are accepted automatically.
3. Point **`ABAP: New Destination → HTTP`** at `https://localhost:<tls-port>`. Edits saved in VS Code sync in-place to their AFF source files (`*.clas.abap`, `*.ddls.asddls`, `*.tabl.abap`, `*.dtel.json`, etc.), and deleting an object in ADT removes its tracked AFF file(s) from disk while leaving non-AFF files untouched.

---

## Supported ADT Endpoints

| Category | Endpoints | Engine Backing |
|---|---|---|
| **Auth & Session** | `GET /sap/public/bc/icf/virtualhost`, `GET /sap/bc/adt/core/http/reentranceticket`, `GET/DELETE /sap/bc/adt/core/http/sessions`, `GET /sap/bc/adt/core/http/systeminformation`, `GET /sap/public/bc/icf/logoff` | Host discovery, loopback-only `redirect-url` validation (`http://localhost:<port>/adt/redirect`), per-session `SAP_SESSIONID` cookie + `x-csrf-token`, authenticated `sy-uname` propagation |
| **Discovery & Feeds** | `GET /sap/bc/adt/core/discovery`, `GET /sap/bc/adt/discovery`, `GET /sap/bc/adt/compatibility/graph`, `GET /sap/bc/adt/feeds` | AtomPub service document advertising all 13 AFF object collections, Signature Help, and OData V4 preview + empty Atom feed |
| **Repository & Search** | `POST /sap/bc/adt/repository/nodestructure`, `POST /sap/bc/adt/repository/nodepath`, `POST /sap/bc/adt/repository/typestructure`, `GET /sap/bc/adt/packages/{name}`, `GET /sap/bc/adt/repository/informationsystem/search`, `POST /sap/bc/adt/cts/transportchecks` | `ZPLAYGROUND` (`ZLOCAL` & `$TMP` aliases) + read-only `/DMO/FLIGHT` package; local-only (`RECORDING=N`) |
| **Object CRUD & Lock Enforcement** | All 13 AFF types: `CLAS` (`/oo/classes` + `includes/{testclasses,definitions,implementations}`), `INTF`, `DDLS`, `BDEF`, `SRVD`, `DDLX`, `DCLS`, `TABL` (`/ddic/tables`, full CRUD for `Z*`/`Y*` + read-only `/DMO/*` fallback), `DTEL` (`/ddic/dataelements`), `DOMA` (`/ddic/domains`), `STRU` (`/ddic/structures`), `MSAG` (`/messageclass`), `SRVB` (`/businessservices/bindings`) | `abap_cloud_aff::scaffold_object`, active/inactive working buffers, `ETag`, `CLOUD_SAP_NAMESPACE` enforcement, strict `lockHandle` validation (`423 Locked` / `403 Forbidden` ADT `ExceptionResource` XML on locked objects) |
| **Code Intelligence, Navigation & Outline** | `POST /sap/bc/adt/abapsource/codecompletion/{proposal,insertion,elementinfo}`, `POST /sap/bc/adt/abapsource/signaturehelp`, `POST /sap/bc/adt/navigation/target`, `POST /sap/bc/adt/repository/informationsystem/usageReferences`, `GET .../objectstructure` (all 13 types) | `abap_cloud_hir::{complete_at, hover_at, signature_help_at, find_definition_at, find_references_at, document_symbols}` |
| **ATC & 1-Click Quick Fixes** | `GET /sap/bc/adt/atc/{customizing,variants}`, `POST /sap/bc/adt/atc/runs`, `GET /sap/bc/adt/atc/worklists/{id}`, `POST /sap/bc/adt/quickfixes/{evaluation,mutation}` | ABAP Cloud Language Version 5 Gatekeeper diagnostics & deterministic Quick Fixes |
| **Check & Activate** | `GET /sap/bc/adt/checkruns/reporters`, `POST /sap/bc/adt/checkruns`, `POST .../source/main?_action=CHECK`, `POST /sap/bc/adt/activation`, `GET /sap/bc/adt/activation/inactiveobjects` | `abap_cloud_hir::lower_workspace` (ABAP Cloud v5 Gatekeeper) + `abap_cloud_vm::compile_workspace` |
| **Run & Test** | `POST /sap/bc/adt/oo/classrun/{NAME}` (`F9`), `POST /sap/bc/adt/abapunit/testruns` | `abap_cloud_vm::Vm::with_context` (with session `sy-uname`) + `execute(false / true)` |
| **Format, Data Preview & OData V4 Preview** | `POST /sap/bc/adt/abapsource/prettyprinter`, `GET/PUT .../prettyprinter/settings`, `POST /sap/bc/adt/datapreview/freestyle`, `GET/POST /sap/bc/adt/datapreview/{cds,ddic}`, `GET /sap/bc/adt/playground/odata`, `ANY /sap/bc/adt/playground/odata/{*path}` | `abap_cloud_hir::format_source`, `abap_cloud_vm::Vm::preview_entity`, `abap_cloud_vm::Vm::handle_odata_request` |
