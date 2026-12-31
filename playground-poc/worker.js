// Web Worker hosting the pure-Rust ABAP Cloud WASM engine (`abap-cloud-wasm`).
// Zero `eval()` / `new AsyncFunction()` — all ABAP code executes as bytecode data inside linear WASM memory.

import init, * as wasmApi from "./pkg/abap_cloud_wasm.js";

let readyPromise = null;

function ensureReady() {
  if (!readyPromise) {
    readyPromise = init();
  }
  return readyPromise;
}

const ACTION_EXPORTS = {
  check: "checkWorkspaceJson",
  run: "runWorkspaceJson",
  expand: "expandScratchpadJson",
  disasm: "disassembleWorkspaceJson",
  highlight: "highlightSourceJson",
  complete: "completeAtJson",
  hover: "hoverAtJson",
  preview: "previewEntityJson",
  debug: "debugWorkspaceJson",
  format: "formatSourceJson",
  findDefinition: "findDefinitionAtJson",
  findReferences: "findReferencesAtJson",
  signatureHelp: "signatureHelpAtJson",
  applyQuickFixes: "applyQuickFixesJson",
  handleOdata: "handleOdataJson",
  listObjectTypes: "listObjectTypesJson",
  validateObjectCreation: "validateObjectCreationJson",
  scaffoldObject: "scaffoldObjectJson",
};

function callWasmExport(action, payload) {
  const exportName = ACTION_EXPORTS[action];
  if (!exportName) {
    throw new Error(`Unknown worker action: ${action}`);
  }
  const fn = wasmApi[exportName];
  if (typeof fn !== "function") {
    throw new Error(
      `Optional WASM export '${exportName}' (action '${action}') is not available in this WASM build`
    );
  }
  if (action === "listObjectTypes") {
    return fn();
  }
  return fn(JSON.stringify(payload ?? {}));
}

self.onmessage = async (ev) => {
  const { id, action, payload } = ev.data;
  try {
    await ensureReady();
    const t0 = performance.now();
    const rawJson = callWasmExport(action, payload);
    const elapsedMs = +(performance.now() - t0).toFixed(2);
    self.postMessage({ id, ok: true, elapsedMs, data: JSON.parse(rawJson) });
  } catch (err) {
    self.postMessage({ id, ok: false, error: String(err?.message || err) });
  }
};
