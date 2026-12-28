# ABAP Cloud & CDS WebAssembly Playground — Session Handoff & Roadmap

**Last updated:** 2026-12-27  
**Status:** Core Rust/WASM engine, ABAP 2611 / 2702 syntax, Fiori Horizon Web IDE, and all 3 `developers.sap.com` platform surfaces (`tutorials-ims` + `tutorials-rs`) are built, verified, and committed locally (nothing pushed or deployed yet).

---

## 1. Repository & Worktree State

| Repository | Local Path | Branch | Commit | Status |
|---|---|---|---|---|
| **`abap-cloud-rs`** | `D:\projects\abap-cloud-rs` | `main` | `8517e72` (+ handoff doc) | Clean local git repo (no GitHub remote created yet). **138/138** Rust tests, **10/10** Node WASM suites, **3/3** Web IDE Vitest suites passing; `.wasm` size **`509 KB` gzipped**. |
| **`tutorials-ims` worktree** | `D:\projects\tutorials-poc\.claude\worktrees\feat-abap-cloud-playground` | `feat/abap-cloud-playground` (tracks `origin/DEV`) | `fc97c79ab` | Clean worktree with `/abap-playground/` Studio app, `:::playground` directive + shortcode + lazy WASM runner, and `[CODECHECK_N]` ABAP Unit WASM grader (**64/64** scoped Vitest tests passing). Note: `D:\projects\tutorials-ims-dw-dev` was left untouched for `deploy-watcher`. |
| **`tutorials-rs`** | `D:\projects\tutorials-rs` | `feat/abap-cloud-playground` | `ebd39a7` | Clean feature branch with `:::playground` / `tut-playground` parser & zero-Hugo renderer parity (**23/23** parser/renderer tests + `clippy` passing). |

---

## 2. What Has Been Built

### A. Core Engine (`D:\projects\abap-cloud-rs`)
- **Crates:** `abap-cloud-value` (PackedDecimal commercial rounding, proleptic Gregorian dates, COW `Rc<ItabData>`, `PolymorphicStruct`, cycle-free `NamedDataType`), `abap-cloud-hir` (Gatekeeper Quick Fixes, Scratchpad/ADT dual mode, `Shift+F1` Pretty Printer, semantic highlighting, hover, autocomplete, SQL/CDS/BDEF/EML lowering), `abap-cloud-vm` (fuel-capped bytecode VM, `/DMO/` Flight DB, relational SQL/CDS engine, Managed RAP transactional buffer, Time-Travel `/h` Debugger), `abap-cloud-wasm`, and `npm/abap-cloud-wasm` (`@sap-tutorials/abap-cloud-wasm`).
- **ABAP 2611 / 2702 / 2027 Coverage:**
  1. `READ ENTITY ... WITH CHANGES` (`TYPE TABLE/STRUCTURE FOR READ CHANGES`, `%chg`, `%control`, `if_abap_behv=>cop`, deleted-instance visibility in `RESULT`).
  2. Polymorphic Structures (`TYPES ... TYPE ANY STRUCTURE CONTAINING ...`), `IS [NOT] COMPATIBLE WITH`, and `CASE DATA TYPE OF ... WHEN COMPATIBLE WITH ... [ASSIGNING <fs>]`.
  3. Typed Literals in ABAP & SQL (``string`...` ``, ``d`20271231` ``, ``t`1253` ``, ``b`true` ``, ``int8`...` ``, ``p`19.95` ``, ``xstring`...` ``).
  4. Native Boolean `TYPE b` (`true` / `false`) + first-class Boolean Value Expressions in all expression positions without `xsdbool( )`.
  5. `DELETE DUPLICATES FROM itab` without sorting (preserving encounter order).
  6. Self-recursive & superordinate structure references (`next TYPE REF TO ty_struc`, `NEW ty_struc( ... )`, `lr->next->data`).
  7. Circular structure references (`ty_team` ↔ `ty_member` mutual `TYPE REF TO` cycles).
  8. `CALL TRANSFORMATION id OPTIONS name_handling = 'lower_camel_case' | 'upper_camel_case' | 'lower_case' | 'default'`.
  9. `CL_CSV_WRITER` / `CL_CSV_FACTORY` RFC 4180 kernel CSV API.
- **Cloud Stdlib & SQL:** `/ui2/cl_json`, `xco_cp_json`, `cl_system_uuid`, `cl_abap_typedescr` RTTI, `cl_abap_regex` / `cl_abap_matcher` + PCRE built-ins, `cl_abap_random_int`, `cl_abap_conv_codepage`, `utclong_*`, `LET ... IN`, `RANGE OF`, `LOOP AT ... GROUP BY` / `LOOP AT GROUP`, SQL `WITH +cte`, Window Functions (`ROW_NUMBER`, `RANK`, `DENSE_RANK`, `SUM/AVG OVER`), correlated `EXISTS` / `IN ( SELECT ... )`, `FOR ALL ENTRIES`, `INTERSECT` / `EXCEPT`, `CURRENCY_CONVERSION`, `UNIT_CONVERSION`, and `UPDATE ... SET`.

### B. Standalone Fiori Horizon Web IDE (`web-ide/` & `app/abap-playground/`)
- React 19 + `@ui5/webcomponents-react` `~2.29.0` + CodeMirror 6 + Zustand + Vite 6.
- Synced Light (`sap_horizon`) / Dark (`sap_horizon_dark`) / Auto theme via `sap-tutorials-admin-theme`.
- ADT `Package $TMP` Project Explorer, 10 Starter Templates (including ABAP 2611/2702 & SQL CTE/Window), `Shift+F1` Pretty Printer, `F8` Data Preview, Time-Travel Debugger (`/h`), `Ctrl+K` Command Palette, IndexedDB auto-save, `#ws=z...` compressed permalinks, and abapGit `.zip` export.

### C. `developers.sap.com` Integration (`tutorials-ims` + `tutorials-rs`)
1. **Standalone `/abap-playground/` Route:** `app/abap-playground/` (`base: '/abap-playground-ui/'`), `approuter/xs-app.json`, `.deploy/mta.yaml`, `mta.yaml`, and `package.json` (`build:abap-playground`).
2. **Inline `:::playground` Directive & Lazy-WASM Island:** `scripts/parsers/directives/tut-playground.ts`, `hugo/layouts/shortcodes/tut-playground.html`, `hugo/assets/js/abap-playground-embed.ts`, `scripts/vendor-abap-wasm.mjs`, plus Rust parity in `crates/tutorials-parser` & `crates/tutorials-renderer`. Zero `.wasm` download until user clicks `Run (F9)`, `Data Preview (F8)`, or `Pretty Printer`, plus 1-click `Open in Full IDE ↗`.
3. **Deterministic Zero-LLM `[CODECHECK_N]` ABAP Unit Grader:** `srv/lib/abap-codecheck-grader.js` wired into `srv/lib/code-check-tool.js` (`0` HANA DDL changes; runs Gatekeeper Clean-Core checks + hidden `FOR TESTING` ABAP Unit classes from `CodeCheckSpecs.referenceSolution` in `< 5 ms` with `0` LLM tokens).

---

## 3. Environment Notes for Tomorrow's Session

- **WDAC Windows + WSL Rust:** `link.exe` is not on `pwsh` PATH; run all `cargo` / `wasm-bindgen` commands via WSL:
  ```powershell
  wsl bash -lc 'export PATH="$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin:$PATH" CARGO_TARGET_DIR=/tmp/abap-cloud-rs-target; cd /mnt/d/projects/abap-cloud-rs && cargo test --workspace && bash scripts/build-wasm.sh'
  ```
- **Scoped Vitest Rule (`tutorials-ims`):** Never run unscoped `npm test` (blocked by local hook). Always run scoped paths:
  ```powershell
  npx vitest run test/unit/abap-codecheck-grader.test.js test/unit/code-check-tool.test.js scripts/parsers/__tests__/playground-directive.test.ts
  ```

---

## 4. Remaining To-Dos (Pickup Checklist)

- [ ] **1. Publish `sap-tutorials/abap-cloud-rs` on GitHub:**
  - Create repository `sap-tutorials/abap-cloud-rs` (`gh repo create sap-tutorials/abap-cloud-rs --public --source "D:\projects\abap-cloud-rs" --push`) and optionally run `.github/workflows/release-wasm.yml` (`dry_run: true` first) to verify `@sap-tutorials/abap-cloud-wasm` packaging.
- [ ] **2. Push & Open Feature PRs (`DEV`-first workflow):**
  - **`tutorials-rs`:** Push `feat/abap-cloud-playground`, open PR to `main`, and rebuild/bump `@sap-tutorials/sage-wasm` + `tutorials-publisher-rs` if desired so SAGE VS Code Preview also renders `:::playground` blocks.
  - **`tutorials-ims`:** From `D:\projects\tutorials-poc\.claude\worktrees\feat-abap-cloud-playground`, add a post-deploy Playwright smoke spec (`test/e2e/abap-playground.spec.ts` — self-skipping when `SMOKE_BASE_URL` is unset, per `e2e-coverage-pattern.md`), push `feat/abap-cloud-playground`, and open PR with `--base DEV` (never `main`).
- [ ] **3. Deploy & Verify on `DEV` via `deploy-watcher`:**
  - After PR review/merge into `DEV`, load the `deploy-watcher` skill on fresh `origin/DEV` in `D:\projects\tutorials-ims-dw-dev` (`plan` → `run --confirm`) and verify `/abap-playground/`, inline `:::playground`, and `POST /api/codecheck` live on `DEV`.
- [ ] **4. Author a Flagship Interactive ABAP Cloud / 2611 Tutorial (`sap-tutorials`):**
  - Create a hands-on QA tutorial in the appropriate `sap-tutorials/*-Contribution` repo showcasing `:::playground` (ABAP SQL CTEs/Window Functions, CDS View Entities, Managed RAP `WITH CHANGES`, and ABAP 2611/2702 Typed Literals + Polymorphic Structures) paired with a `rules.vr` `[CODECHECK_N]` step graded deterministically by ABAP Unit, and preview on `/tutorials-qa/<slug>`.
- [ ] **5. Optional Engine & Bundle Polish:**
  - Code-split non-English `@ui5/webcomponents` locale bundles or lazy-load CodeMirror in `app/abap-playground/vite.config.ts` to shrink initial JS chunk size.
  - Add parent–child RAP `composition of` (`Travel` → `Booking`, `CREATE BY \_Booking`, `READ BY \_Booking`) and RAP Draft actions (`Edit`, `Activate`, `Discard`, `Prepare`) if needed for advanced RAP tutorials.
