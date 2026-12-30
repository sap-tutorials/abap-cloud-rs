# `@sap-tutorials/abap-cloud-wasm`

Educational ABAP Cloud (`abap_for_cloud_development`, Language Version 5) WebAssembly sandbox for SAP Developers tutorials (`developers.sap.com`) and the Fiori Horizon Web IDE:
- **CAP Server-Side `[CODECHECK_N]` ABAP Unit Grading** (`require('@sap-tutorials/abap-cloud-wasm')`)
- **Browser Inline Tutorial Islands & Fiori Horizon Web IDE** (`import init, { runWorkspaceJson } from '@sap-tutorials/abap-cloud-wasm/web'`)
- **Experimental Node.js / CAP Scripting Cache Exports** (`compileScriptWorkspaceJson`, `invokeScriptJson`, `handleHttpJson`, `disposeProgramJson` — used by [`@sap-tutorials/cap-abap-cloud`](../cap-abap-cloud/))

## Sandbox Boundaries & Licensing

This package is an **educational, in-memory, `/DMO/` sample-data-only sandbox** with hard compile-time fuel, heap, workspace, database row, and namespace limits. It is **not** a production ABAP runtime and cannot execute SAP S/4HANA standard code.

Licensed under the **SAP Developer License Agreement (Version 3.2)** — see [`LICENSE`](LICENSE). Use is strictly limited to non-production learning, tutorial execution, and development for SAP platforms (such as SAP BTP ABAP Environment and SAP S/4HANA Cloud). Bypassing SAP license restrictions, redistributing or building derivative runtimes, or executing proprietary SAP S/4HANA source code outside a licensed SAP system is prohibited.

Vendored parser crates (`abap-syntax`, `kirigami-parser`, Copyright 2026 Nils Lutz, MIT License) and other compiled third-party Rust dependencies remain governed by their respective open-source licenses — see [`THIRD_PARTY_LICENSES.txt`](THIRD_PARTY_LICENSES.txt) for full copyright notices and license texts.

## Community Acknowledgments

Informal thanks to **Lars Hvam** for his foundational work on [abaplint](https://github.com/abaplint/abaplint) and his many contributions to the ABAP open-source community, and to **Nils Lutz** for building and sharing `abap-syntax` and `kirigami-parser`.
