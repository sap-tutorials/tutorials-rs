'use strict';

const path = require('path');
const wasm = require('./pkg/tutorials_sage_wasm.js');

module.exports = {
  ...wasm,
  wasmBinaryPath: path.join(__dirname, 'pkg', 'tutorials_sage_wasm_bg.wasm'),
};
