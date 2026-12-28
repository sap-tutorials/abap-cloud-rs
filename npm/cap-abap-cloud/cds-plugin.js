'use strict';

const cds = require('@sap/cds');
const { registerCapPlugin } = require('./src/cap-plugin.cjs');

registerCapPlugin(cds);
