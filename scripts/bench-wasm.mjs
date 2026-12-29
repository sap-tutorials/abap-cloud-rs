#!/usr/bin/env node
/**
 * Reproducible Node.js WebAssembly micro-benchmark suite for `abap-cloud-wasm`.
 *
 * Uses the exact same ABAP fixtures as `crates/abap-cloud-vm/benches/vm_microbench.rs`.
 *
 * Usage:
 *   node scripts/bench-wasm.mjs [--filter <name>] [--warmup 3] [--iters 20] [--json]
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const fixturesDir = path.join(rootDir, 'crates', 'abap-cloud-vm', 'benches', 'fixtures');

const require = createRequire(import.meta.url);
const abapWasm = require(path.join(rootDir, 'npm', 'abap-cloud-wasm', 'index.cjs'));

const BENCHMARKS = [
  { name: 'arith_loop', className: 'ZCL_BENCH_ARITH', file: 'arith_loop.abap' },
  { name: 'string_templates', className: 'ZCL_BENCH_TEMPLATES', file: 'string_templates.abap' },
  { name: 'loop_hashed_lookup', className: 'ZCL_BENCH_HASHED', file: 'loop_hashed_lookup.abap' },
  { name: 'reduce_value_for', className: 'ZCL_BENCH_COMPREHENSION', file: 'reduce_value_for.abap' },
];

const args = process.argv.slice(2);
let filter = null;
let warmup = 3;
let iters = 20;
let jsonOut = false;

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--filter') filter = args[++i];
  else if (args[i] === '--warmup') warmup = Number(args[++i]);
  else if (args[i] === '--iters') iters = Number(args[++i]);
  else if (args[i] === '--json') jsonOut = true;
}

if (!jsonOut) {
  console.log(
    `${'benchmark'.padEnd(22)} ${'median_ms'.padStart(10)} ${'mean_ms'.padStart(10)} ${'min_ms'.padStart(10)} ${'p95_ms'.padStart(10)} ${'fuel'.padStart(10)} ${'result'.padStart(14)}`
  );
  console.log('-'.repeat(92));
}

const jsonRows = [];

for (const spec of BENCHMARKS) {
  if (filter && !spec.name.includes(filter)) continue;

  const content = fs.readFileSync(path.join(fixturesDir, spec.file), 'utf8');
  const compiled = JSON.parse(
    abapWasm.compileScriptWorkspaceJson(
      JSON.stringify({
        files: [{ name: spec.file, content }],
      })
    )
  );
  assert.equal(compiled.ok, true, `Failed to compile ${spec.name}: ${JSON.stringify(compiled.diagnostics)}`);

  const invokePayload = JSON.stringify({
    programId: compiled.programId,
    className: spec.className,
    methodName: 'RUN',
    params: {},
    maxFuel: 1_000_000,
    context: { seedDmo: false },
  });

  let expectedRet = null;
  let fuelUsed = 0;
  for (let w = 0; w < Math.max(1, warmup); w++) {
    const res = JSON.parse(abapWasm.invokeScriptJson(invokePayload));
    assert.equal(res.ok, true, `Warmup failed for ${spec.name}: ${JSON.stringify(res.result?.runtimeError)}`);
    assert.equal(res.result.runtimeError, undefined);
    fuelUsed = res.result.fuelUsed;
    if (expectedRet === null) expectedRet = res.result.returning;
    else assert.deepEqual(res.result.returning, expectedRet);
  }

  const samples = [];
  for (let n = 0; n < iters; n++) {
    const t0 = performance.now();
    const res = JSON.parse(abapWasm.invokeScriptJson(invokePayload));
    const dt = performance.now() - t0;
    assert.equal(res.ok, true);
    samples.push(dt);
  }

  abapWasm.disposeProgramJson(JSON.stringify({ programId: compiled.programId }));

  samples.sort((a, b) => a - b);
  const medianMs = samples[Math.floor(samples.length / 2)];
  const meanMs = samples.reduce((a, b) => a + b, 0) / samples.length;
  const minMs = samples[0];
  const p95Ms = samples[Math.min(samples.length - 1, Math.floor(samples.length * 0.95))];
  const retStr = String(expectedRet ?? '');

  if (jsonOut) {
    jsonRows.push({
      name: spec.name,
      medianMs,
      meanMs,
      minMs,
      p95Ms,
      fuelUsed,
      result: retStr,
      iters,
    });
  } else {
    console.log(
      `${spec.name.padEnd(22)} ${medianMs.toFixed(3).padStart(10)} ${meanMs.toFixed(3).padStart(10)} ${minMs.toFixed(3).padStart(10)} ${p95Ms.toFixed(3).padStart(10)} ${String(fuelUsed).padStart(10)} ${retStr.padStart(14)}`
    );
  }
}

if (jsonOut) {
  console.log(JSON.stringify(jsonRows, null, 2));
}
