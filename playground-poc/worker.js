// Web Worker hosting the pure-Rust ABAP Cloud WASM engine (`abap-cloud-wasm`).
// Zero `eval()` / `new AsyncFunction()` — all ABAP code executes as bytecode data inside linear WASM memory.

import init, {
  checkWorkspaceJson,
  runWorkspaceJson,
  expandScratchpadJson,
  disassembleWorkspaceJson,
  highlightSourceJson,
  completeAtJson,
  hoverAtJson,
  previewEntityJson,
  debugWorkspaceJson,
} from "./pkg/abap_cloud_wasm.js";

let readyPromise = null;

function ensureReady() {
  if (!readyPromise) {
    readyPromise = init();
  }
  return readyPromise;
}

self.onmessage = async (ev) => {
  const { id, action, payload } = ev.data;
  try {
    await ensureReady();
    const t0 = performance.now();
    let rawJson;
    switch (action) {
      case "check":
        rawJson = checkWorkspaceJson(JSON.stringify(payload));
        break;
      case "run":
        rawJson = runWorkspaceJson(JSON.stringify(payload));
        break;
      case "expand":
        rawJson = expandScratchpadJson(JSON.stringify(payload));
        break;
      case "disasm":
        rawJson = disassembleWorkspaceJson(JSON.stringify(payload));
        break;
      case "highlight":
        rawJson = highlightSourceJson(JSON.stringify(payload));
        break;
      case "complete":
        rawJson = completeAtJson(JSON.stringify(payload));
        break;
      case "hover":
        rawJson = hoverAtJson(JSON.stringify(payload));
        break;
      case "preview":
        rawJson = previewEntityJson(JSON.stringify(payload));
        break;
      case "debug":
        rawJson = debugWorkspaceJson(JSON.stringify(payload));
        break;
      default:
        throw new Error(`Unknown worker action: ${action}`);
    }
    const elapsedMs = +(performance.now() - t0).toFixed(2);
    self.postMessage({ id, ok: true, elapsedMs, data: JSON.parse(rawJson) });
  } catch (err) {
    self.postMessage({ id, ok: false, error: String(err?.message || err) });
  }
};
