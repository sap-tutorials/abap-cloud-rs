'use strict';

const path = require('node:path');
const wasm = require('./pkg-node/abap_cloud_wasm.js');

module.exports = {
  ...wasm,
  wasmBinaryPath: path.join(__dirname, 'pkg-node', 'abap_cloud_wasm_bg.wasm'),
  webWasmBinaryPath: path.join(__dirname, 'pkg-web', 'abap_cloud_wasm_bg.wasm'),
};
