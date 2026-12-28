# ABAP Cloud & CDS WebAssembly Playground — Session Handoff & Roadmap

**Last updated:** 2026-12-28  
**Status:** Public repository [`sap-tutorials/abap-cloud-rs`](https://github.com/sap-tutorials/abap-cloud-rs) is live with green CI, Web IDE bundle optimization (`#2` / PR `#4`), and Phase 2 RAP Composition & Managed Draft (`#3`). Companion platform and tutorial PRs are open across `tutorials-rs`, `tutorials-ims`, and `Tutorials`.

---

## 1. Repository, Pull Request & Issue Status

| Repository | PR / Issue | Target | Status |
|---|---|---|---|
| **`sap-tutorials/abap-cloud-rs`** | Repo + `#2` (PR `#4`) + `#3` | `main` | Public repo live; Web IDE UI5 bundle cut by **46%** (`342 kB` → `185 kB` gzipped, `#4` merged); Phase 2 RAP Composition & Managed Draft (`#3`) implemented (**141/141** Rust tests, **10/10** Node WASM checks, **3/3** Web IDE Vitest suites passing; `.wasm` **`511 KB` gzipped**). |
| **`sap-tutorials/abap-cloud-rs`** | [Issue `#1`](https://github.com/sap-tutorials/abap-cloud-rs/issues/1) | `main` | Open — configure npm Trusted Publishing (OIDC) or `NPM_TOKEN` and publish `@sap-tutorials/abap-cloud-wasm@0.1.0`. |
| **`sap-tutorials/tutorials-rs`** | [PR `#21`](https://github.com/sap-tutorials/tutorials-rs/pull/21) (closes `#20`) | `main` | **3/3 CI checks green** (`check`, `musl-release`, `sage-wasm`) — ready to review & merge. |
| **`sap-tutorials/tutorials-ims`** | [PR `#3642`](https://github.com/sap-tutorials/tutorials-ims/pull/3642) (closes `#3640`) | `DEV` | **20/20 CI checks green** (`unit-cap 1..3`, `unit-scripts`, `unit-hugo`, `unit-hugo-apps`, `check-cp-list`, `guards`, `gitleaks`, `api-docs`) — ready to review, merge to `DEV`, and deploy via `deploy-watcher`. |
| **`sap-tutorials/Tutorials`** | [Draft PR `#24336`](https://github.com/sap-tutorials/Tutorials/pull/24336) (tracks `tutorials-ims#3641`) | `main` | Draft PR open (`tutorials/abap-cloud-playground-2611`, 6 steps with runnable `:::playground` blocks + `[VALIDATE_1..5]` + WASM ABAP Unit `[CODECHECK_6]`). Mark Ready & Squash-Merge after `tutorials-ims#3642` promotes to `main`. |

---

## 2. What Has Been Built

### A. Core Engine (`sap-tutorials/abap-cloud-rs`)
- **Crates:** `abap-cloud-value` (PackedDecimal commercial rounding, proleptic Gregorian dates, COW `Rc<ItabData>`, `PolymorphicStruct`, cycle-free `NamedDataType`), `abap-cloud-hir` (Gatekeeper Quick Fixes, Scratchpad/ADT dual mode, `Shift+F1` Pretty Printer, semantic highlighting, hover, autocomplete, SQL/CDS/BDEF/EML lowering), `abap-cloud-vm` (fuel-capped bytecode VM, `/DMO/` Flight DB, relational SQL/CDS engine, Managed RAP transactional & Draft buffer, Time-Travel `/h` Debugger), `abap-cloud-wasm`, and `npm/abap-cloud-wasm` (`@sap-tutorials/abap-cloud-wasm`).
- **ABAP 2611 / 2702 / 2027 Coverage (9/9):**
  1. `READ ENTITY ... WITH CHANGES` (`TYPE TABLE/STRUCTURE FOR READ CHANGES`, `%chg`, `%control`, `if_abap_behv=>cop`, deleted-instance visibility in `RESULT`, discarded-draft `FAILED` semantics).
  2. Polymorphic Structures (`TYPES ... TYPE ANY STRUCTURE CONTAINING ...` including multi-component `LENGTH` / `DECIMALS`), `IS [NOT] COMPATIBLE WITH`, and `CASE DATA TYPE OF ... WHEN COMPATIBLE WITH ... [ASSIGNING <fs>]`.
  3. Typed Literals in ABAP & SQL (``string`...` ``, ``d`20271231` ``, ``t`1253` ``, ``b`true` ``, ``int8`...` ``, ``p`19.95` ``, ``xstring`...` ``).
  4. Native Boolean `TYPE b` (`true` / `false`) + first-class Boolean Value Expressions in all expression positions without `xsdbool( )`.
  5. `DELETE DUPLICATES FROM itab` without sorting (preserving encounter order).
  6. Self-recursive & superordinate structure references (`next TYPE REF TO ty_struc`, `NEW ty_struc( ... )`, `lr->next->data`).
  7. Circular structure references (`ty_team` ↔ `ty_member` mutual `TYPE REF TO` cycles).
  8. `CALL TRANSFORMATION id OPTIONS name_handling = 'lower_camel_case' | 'upper_camel_case' | 'lower_case' | 'default'`.
  9. `CL_CSV_WRITER` / `CL_CSV_FACTORY` RFC 4180 kernel CSV API.
- **Managed RAP Phase 1 + Phase 2:**
  - Root & child `define behavior for ...`, `composition [0..*] of ...` / `association to parent ...`, `CREATE BY \_Booking` (resolving same-statement `%cid_ref` & auto-numbering child keys), `READ BY \_Booking ... RESULT ... LINK ...`, and `with draft` (`%is_draft` / `if_abap_behv=>mk`, `Edit`, `Prepare`, `Activate`, `Discard`, `Resume`).
- **Cloud Stdlib & SQL:** `/ui2/cl_json`, `xco_cp_json`, `cl_system_uuid`, `cl_abap_typedescr` RTTI, `cl_abap_regex` / `cl_abap_matcher` + PCRE built-ins, `cl_abap_random_int`, `cl_abap_conv_codepage`, `utclong_*`, `LET ... IN`, `RANGE OF`, `LOOP AT ... GROUP BY` / `LOOP AT GROUP`, SQL `WITH +cte`, Window Functions (`ROW_NUMBER`, `RANK`, `DENSE_RANK`, `SUM/AVG OVER`), correlated `EXISTS` / `IN ( SELECT ... )`, `FOR ALL ENTRIES`, `INTERSECT` / `EXCEPT`, `CURRENCY_CONVERSION`, `UNIT_CONVERSION`, and `UPDATE ... SET`.

### B. Standalone Fiori Horizon Web IDE (`web-ide/` & `app/abap-playground/`)
- React 19 + `@ui5/webcomponents-react` `~2.29.0` (tree-shaken subpath imports + Horizon-only theme registration) + CodeMirror 6 + Zustand + Vite 6.
- 11 Starter Templates (including Managed RAP Composition & Draft, ABAP 2611/2702, and SQL CTE/Window), `Shift+F1` Pretty Printer, `F8` Data Preview, Time-Travel Debugger (`/h`), `Ctrl+K` Command Palette, IndexedDB auto-save, `#ws=z...` compressed permalinks, and abapGit `.zip` export.

---

## 3. Environment Notes

- **WDAC Windows + WSL Rust:** `link.exe` is not on `pwsh` PATH; run all `cargo` / `wasm-bindgen` commands via WSL:
  ```powershell
  wsl bash -lc 'export PATH="$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin:$PATH" CARGO_TARGET_DIR=/tmp/abap-cloud-rs-target; cd /mnt/d/projects/abap-cloud-rs && cargo test --workspace && bash scripts/build-wasm.sh'
  ```
- **Scoped Vitest Rule (`tutorials-ims`):** Never run unscoped `npm test` (blocked by local hook). Always run scoped paths:
  ```powershell
  npx vitest run test/unit/abap-codecheck-grader.test.js test/unit/code-check-tool.test.js scripts/parsers/__tests__/playground-directive.test.ts scripts/parsers/__tests__/guard-unexpanded-directives.test.ts
  ```

---

## 4. Remaining Rollout Steps

- [ ] **1. Merge `sap-tutorials/tutorials-rs#21`** (`3/3` green) and optionally bump `@sap-tutorials/sage-wasm`.
- [ ] **2. Merge `sap-tutorials/tutorials-ims#3642` into `DEV`** (`20/20` green) and deploy/smoke-test `DEV` via `deploy-watcher` (`SMOKE_BASE_URL=... npx vitest run --project e2e test/e2e/abap-playground.spec.ts`).
- [ ] **3. Promote `DEV` → `main` on `tutorials-ims`**, then mark [`sap-tutorials/Tutorials#24336`](https://github.com/sap-tutorials/Tutorials/pull/24336) Ready for Review and Squash & Merge to publish `/tutorials/abap-cloud-playground-2611`.
- [ ] **4. Configure npm OIDC Trusted Publishing (`sap-tutorials/abap-cloud-rs#1`)** and trigger `.github/workflows/release-wasm.yml` to publish `@sap-tutorials/abap-cloud-wasm@0.1.0`.
