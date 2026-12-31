import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const abapWasm = require('../index.cjs');

assert.ok(fs.existsSync(abapWasm.wasmBinaryPath));
assert.ok(fs.existsSync(abapWasm.webWasmBinaryPath));
assert.ok(fs.existsSync(new URL('../LICENSE', import.meta.url)));
assert.ok(fs.existsSync(new URL('../THIRD_PARTY_LICENSES.txt', import.meta.url)));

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

// Verify v0.2.0+ scripting, HTTP, OData V4, SQL compiler, Quick Fix, and AFF exports
for (const fn of [
  'compileScriptWorkspaceJson',
  'invokeScriptJson',
  'handleHttpJson',
  'handleOdataJson',
  'compileSqlJson',
  'compileDeltaSqlJson',
  'disposeProgramJson',
  'applyQuickFixesJson',
  'listObjectTypesJson',
  'validateObjectCreationJson',
  'scaffoldObjectJson',
]) {
  assert.equal(typeof abapWasm[fn], 'function', `Expected export ${fn}`);
}

const compiled = JSON.parse(
  abapWasm.compileScriptWorkspaceJson(
    JSON.stringify({
      files: [
        {
          name: 'zcl_smoke.clas.abap',
          content: `
CLASS zcl_smoke DEFINITION PUBLIC FINAL CREATE PUBLIC.
  PUBLIC SECTION.
    CLASS-METHODS add IMPORTING iv_a TYPE i iv_b TYPE i RETURNING VALUE(rv) TYPE i.
ENDCLASS.
CLASS zcl_smoke IMPLEMENTATION.
  METHOD add.
    rv = iv_a + iv_b.
  ENDMETHOD.
ENDCLASS.
`,
        },
      ],
    })
  )
);
assert.equal(compiled.ok, true);
const inv = JSON.parse(
  abapWasm.invokeScriptJson(
    JSON.stringify({
      programId: compiled.programId,
      className: 'zcl_smoke',
      methodName: 'add',
      params: { a: 19, b: 23 },
    })
  )
);
assert.equal(inv.ok, true);
assert.equal(inv.result.returning, 42);
const disposed = JSON.parse(
  abapWasm.disposeProgramJson(JSON.stringify({ programId: compiled.programId }))
);
assert.equal(disposed.disposed, true);

console.log('@sap-tutorials/abap-cloud-wasm smoke test passed!');
