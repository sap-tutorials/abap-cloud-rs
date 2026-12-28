# ABAP Cloud & CDS WebAssembly Playground — Session Handoff & Rollout Status

**Last updated:** 2026-12-28  
**Status:** All engineering issues (`abap-cloud-rs#1..#3`, `tutorials-rs#20`, `tutorials-ims#3640`), npm OIDC release (`abap-cloud-wasm/v0.1.0`), and feature PRs (`tutorials-rs#21` → `main`, `tutorials-ims#3642` → `DEV`) are **merged & closed**. Only `DEV` deployment (`deploy-watcher`), `DEV` → `main` promotion, and Squash & Merge of flagship tutorial [`Tutorials#24336`](https://github.com/sap-tutorials/Tutorials/pull/24336) remain.

---

## 1. Completed Milestones

| Repository | PR / Issue / Release | Status |
|---|---|---|
| **`sap-tutorials/abap-cloud-rs`** | [`#1`](https://github.com/sap-tutorials/abap-cloud-rs/issues/1), [`#2`](https://github.com/sap-tutorials/abap-cloud-rs/issues/2) (PR [`#4`](https://github.com/sap-tutorials/abap-cloud-rs/pull/4)), [`#3`](https://github.com/sap-tutorials/abap-cloud-rs/issues/3) (PR [`#5`](https://github.com/sap-tutorials/abap-cloud-rs/pull/5)), Release [`abap-cloud-wasm/v0.1.0`](https://github.com/sap-tutorials/abap-cloud-rs/releases/tag/abap-cloud-wasm%2Fv0.1.0) | **Closed & Released** (`141/141` Rust tests passing, `.wasm` `511 KB` gzipped, UI5 Web IDE bundle `-46%`, Phase 2 RAP Composition & Managed Draft, `@sap-tutorials/abap-cloud-wasm` published via npm OIDC). |
| **`sap-tutorials/tutorials-rs`** | [PR `#21`](https://github.com/sap-tutorials/tutorials-rs/pull/21) (closed [`#20`](https://github.com/sap-tutorials/tutorials-rs/issues/20)) | **Merged to `main`** (`0d4e67e`) — `:::playground` / `tut-playground` parser & renderer parity. |
| **`sap-tutorials/tutorials-ims`** | [PR `#3642`](https://github.com/sap-tutorials/tutorials-ims/pull/3642) (closed [`#3640`](https://github.com/sap-tutorials/tutorials-ims/issues/3640)) | **Merged to `DEV`** — `/abap-playground/` Studio SPA, `:::playground` lazy-WASM directive, `srv/lib/abap-codecheck-grader.js` `[CODECHECK_N]` ABAP Unit grader, and `test/e2e/abap-playground.spec.ts`. |
| **`sap-tutorials/Tutorials`** | [Draft PR `#24336`](https://github.com/sap-tutorials/Tutorials/pull/24336) (tracks [`tutorials-ims#3641`](https://github.com/sap-tutorials/tutorials-ims/issues/3641)) | **Open (Draft)** — `tutorials/abap-cloud-playground-2611` (6 steps, runnable `:::playground` islands + `[VALIDATE_1..5]` + WASM ABAP Unit `[CODECHECK_6]`; `rules.vr` staged in HANA & sanitized to `@stored-in-ims`). |

---

## 2. Next-Agent Deployment & Publish Checklist

1. **Deploy & Verify `origin/DEV` on `tutorials-ims` (`deploy-watcher` skill):**
   - Load the `deploy-watcher` skill in `D:\projects\tutorials-ims-dw-dev` (sync to fresh `origin/DEV`, run `plan` → `run --confirm`).
   - Run the post-deploy Playwright smoke test against `DEV`:
     ```powershell
     $env:SMOKE_BASE_URL = "https://<dev-approuter-host>"
     npx vitest run --project e2e test/e2e/abap-playground.spec.ts
     ```
2. **Promote `DEV` → `main` on `sap-tutorials/tutorials-ims`:**
   - Open and merge the `DEV` → `main` promotion PR and deploy Production after approval.
3. **Publish Flagship Tutorial (`sap-tutorials/Tutorials#24336`):**
   - Mark [`sap-tutorials/Tutorials#24336`](https://github.com/sap-tutorials/Tutorials/pull/24336) Ready for Review (`gh pr ready 24336 --repo sap-tutorials/Tutorials`), verify `/tutorials-qa/abap-cloud-playground-2611`, and Squash & Merge to publish `/tutorials/abap-cloud-playground-2611` (then close `tutorials-ims#3641`).
4. *(Optional)* Release an updated `@sap-tutorials/sage-wasm` from `sap-tutorials/tutorials-rs` (`release-wasm.yml`) if you want SAGE VS Code Preview to render `:::playground` blocks locally.
