import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const abapWasm = require('../index.cjs');

assert.ok(fs.existsSync(abapWasm.wasmBinaryPath));
assert.ok(fs.existsSync(abapWasm.webWasmBinaryPath));

const runRes = JSON.parse(
  abapWasm.runWorkspaceJson(
    JSON.stringify({
      files: [
        {
          name: 'smoke.abap',
          content: `
FINAL(lv_title) = string\`ABAP 2611 WASM OK\`.
FINAL(lv_flag)  = 42 > 10.
out->write( |{ lv_title }:{ lv_flag }| ).
`,
        },
      ],
      runUnitTests: false,
    })
  )
);

assert.deepEqual(runRes.diagnostics, []);
assert.equal(runRes.execution.runtimeError, undefined);
assert.equal(runRes.execution.console.entries[0].text, 'ABAP 2611 WASM OK:X');
console.log('@sap-tutorials/abap-cloud-wasm smoke test passed!');
