#!/usr/bin/env node
/**
 * Deterministically generates THIRD_PARTY_LICENSES.txt (for the repository and
 * native CLI/MCP GitHub Release binaries) and npm/abap-cloud-wasm/THIRD_PARTY_LICENSES.txt
 * (for the published @sap-tutorials/abap-cloud-wasm npm package) from `cargo metadata`.
 *
 * Usage:
 *   node scripts/generate-third-party-licenses.mjs
 *   node scripts/generate-third-party-licenses.mjs --check
 */

import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const CHECK_ONLY = process.argv.includes('--check');

const meta = JSON.parse(
  execSync('cargo metadata --format-version 1', {
    cwd: ROOT_DIR,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  })
);

const workspaceIds = new Set(meta.workspace_members);
const pkgById = new Map(meta.packages.map((p) => [p.id, p]));
const resolveNodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));

function isVendored(pkg) {
  const rel = path.relative(ROOT_DIR, pkg.manifest_path).replace(/\\/g, '/');
  return rel.startsWith('vendor/');
}

function collectRuntimeDeps(rootNames, targetFilter) {
  const visited = new Set();
  const stack = [];
  for (const pkg of meta.packages) {
    if (rootNames.includes(pkg.name)) {
      stack.push(pkg.id);
    }
  }
  while (stack.length > 0) {
    const id = stack.pop();
    if (visited.has(id)) continue;
    visited.add(id);
    const node = resolveNodes.get(id);
    if (!node) continue;
    for (const dep of node.deps) {
      const matches = dep.dep_kinds.some((k) => {
        if (k.kind !== null) return false;
        return targetFilter ? targetFilter(k.target) : true;
      });
      if (matches) {
        stack.push(dep.pkg);
      }
    }
  }
  return [...visited]
    .map((id) => pkgById.get(id))
    .filter((pkg) => !workspaceIds.has(pkg.id) || isVendored(pkg))
    .sort((a, b) => {
      const va = isVendored(a) ? 0 : 1;
      const vb = isVendored(b) ? 0 : 1;
      if (va !== vb) return va - vb;
      const cmp = a.name.localeCompare(b.name);
      return cmp !== 0 ? cmp : a.version.localeCompare(b.version);
    });
}

function normalizeText(text) {
  return text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim();
}

/**
 * Selects the applicable license and notice files from a crate directory.
 * For dual-licensed MIT OR Apache-2.0 crates, we elect MIT (preserving its exact
 * copyright & permission notice) while always including any mandatory companion
 * notices (NOTICE*, LICENSE-THIRD-PARTY, Unicode, BoringSSL, httprouter, etc.).
 */
function readCrateLicenseTexts(pkg) {
  const dir = path.dirname(pkg.manifest_path);
  const allFiles = fs.readdirSync(dir).sort((a, b) => a.localeCompare(b));
  const candidates = allFiles.filter((f) => {
    const full = path.join(dir, f);
    if (!fs.statSync(full).isFile()) return false;
    return /^(license|copying|notice|unlicense)/i.test(f);
  });

  if (candidates.length === 0) {
    throw new Error(`No license file found for ${pkg.name} ${pkg.version} in ${dir}`);
  }

  const expr = pkg.license || '';
  const isOrDualMitApache =
    !/\bAND\b/.test(expr) &&
    /(MIT\s+OR\s+Apache-2\.0|Apache-2\.0\s+OR\s+MIT|MIT\/Apache-2\.0|Apache-2\.0\/MIT|0BSD\s+OR\s+MIT|MIT\s+OR\s+Zlib\s+OR\s+Apache-2\.0|Apache-2\.0\s+OR\s+ISC\s+OR\s+MIT|Apache-2\.0\s+WITH\s+LLVM-exception\s+OR\s+Apache-2\.0\s+OR\s+MIT)/i.test(
      expr
    );

  const mitFile = candidates.find((f) => /^license[-._]?mit/i.test(f));
  const selected = [];

  if (isOrDualMitApache && mitFile) {
    selected.push(mitFile);
    for (const f of candidates) {
      if (
        f !== mitFile &&
        !/^license[-._]?(apache|0bsd|zlib|isc|boost)/i.test(f) &&
        !/^license$/i.test(f)
      ) {
        selected.push(f);
      }
    }
  } else if (/\(MIT\s+OR\s+Apache-2\.0\)\s+AND\s+/i.test(expr) && mitFile) {
    selected.push(mitFile);
    for (const f of candidates) {
      if (f !== mitFile && !/^license[-._]?apache/i.test(f)) {
        selected.push(f);
      }
    }
  } else if (/Unlicense\s+OR\s+MIT/i.test(expr) && mitFile) {
    selected.push(mitFile);
  } else if (/Apache-2\.0\s+OR\s+BSL-1\.0/i.test(expr)) {
    const boost = candidates.find((f) => /^license[-._]?boost/i.test(f));
    selected.push(boost || candidates[0]);
  } else {
    selected.push(...candidates);
  }

  return selected.map((fileName) => ({
    fileName,
    text: normalizeText(fs.readFileSync(path.join(dir, fileName), 'utf8')),
  }));
}

function renderDocument({ title, scopeDescription, packages }) {
  const vendored = packages.filter((p) => isVendored(p));
  const external = packages.filter((p) => !isVendored(p));

  const lines = [];
  lines.push(title);
  lines.push('='.repeat(title.length));
  lines.push('');
  lines.push(scopeDescription);
  lines.push('');
  lines.push(
    'Per Section 4 of the SAP Developer License Agreement (Version 3.2), the third-party'
  );
  lines.push(
    'Free and Open Source Software (FOSS) components listed below remain governed by their'
  );
  lines.push(
    'respective licenses. For dual-licensed Rust crates (e.g. "MIT OR Apache-2.0"), the'
  );
  lines.push(
    'selected permissive license text and any companion third-party notices are included.'
  );
  lines.push('');
  lines.push('Regenerate with: node scripts/generate-third-party-licenses.mjs');
  lines.push('');

  const renderSection = (heading, list) => {
    lines.push('--------------------------------------------------------------------------------');
    lines.push(heading);
    lines.push('--------------------------------------------------------------------------------');
    lines.push('');
    for (const pkg of list) {
      const licTexts = readCrateLicenseTexts(pkg);
      lines.push(`Component:  ${pkg.name} ${pkg.version}`);
      lines.push(`License:    ${pkg.license || pkg.license_file || 'See below'}`);
      if (pkg.repository) {
        lines.push(`Repository: ${pkg.repository}`);
      }
      if (isVendored(pkg)) {
        const relDir = path.relative(ROOT_DIR, path.dirname(pkg.manifest_path)).replace(/\\/g, '/');
        lines.push(`Location:   ${relDir}/`);
      }
      lines.push('');
      for (const { fileName, text } of licTexts) {
        if (licTexts.length > 1) {
          lines.push(`[${fileName}]`);
        }
        lines.push(text);
        lines.push('');
      }
      lines.push('--------------------------------------------------------------------------------');
      lines.push('');
    }
  };

  if (vendored.length > 0) {
    renderSection('1. Vendored Third-Party FOSS Crates', vendored);
    renderSection('2. Compiled Third-Party Rust Dependencies', external);
  } else {
    renderSection('Compiled Third-Party Rust Dependencies', external);
  }

  return lines.join('\n').replace(/\n+$/, '\n');
}

const wasmPackages = collectRuntimeDeps(
  ['abap-cloud-wasm'],
  (t) => !t || t.includes('wasm32')
);

const binPackages = collectRuntimeDeps(
  ['abap-cloud-cli', 'abap-cloud-mcp'],
  (t) =>
    !t ||
    (!t.includes('wasm32') &&
      !t.includes('uefi') &&
      !t.includes('redox') &&
      !t.includes('hermit') &&
      !t.includes('wasi'))
);

// Root file covers all distributed targets (CLI, MCP, and WASM)
const allDistributedMap = new Map();
for (const pkg of [...wasmPackages, ...binPackages]) {
  allDistributedMap.set(`${pkg.name}@${pkg.version}`, pkg);
}
const allDistributedPackages = [...allDistributedMap.values()].sort((a, b) => {
  const va = isVendored(a) ? 0 : 1;
  const vb = isVendored(b) ? 0 : 1;
  if (va !== vb) return va - vb;
  const cmp = a.name.localeCompare(b.name);
  return cmp !== 0 ? cmp : a.version.localeCompare(b.version);
});

const outputs = [
  {
    filePath: path.join(ROOT_DIR, 'THIRD_PARTY_LICENSES.txt'),
    content: renderDocument({
      title: 'THIRD-PARTY LICENSES — abap-cloud-rs',
      scopeDescription:
        'This file lists the third-party Free and Open Source Software (FOSS) components compiled into distributed binaries (abap-cloud CLI, abap-cloud-mcp, and @sap-tutorials/abap-cloud-wasm).',
      packages: allDistributedPackages,
    }),
  },
  {
    filePath: path.join(ROOT_DIR, 'npm', 'abap-cloud-wasm', 'THIRD_PARTY_LICENSES.txt'),
    content: renderDocument({
      title: 'THIRD-PARTY LICENSES — @sap-tutorials/abap-cloud-wasm',
      scopeDescription:
        'This file lists the third-party Free and Open Source Software (FOSS) components compiled into the @sap-tutorials/abap-cloud-wasm WebAssembly package.',
      packages: wasmPackages,
    }),
  },
];

let stale = false;
for (const { filePath, content } of outputs) {
  const rel = path.relative(ROOT_DIR, filePath).replace(/\\/g, '/');
  if (CHECK_ONLY) {
    const existing = fs.existsSync(filePath)
      ? fs.readFileSync(filePath, 'utf8').replace(/\r\n/g, '\n')
      : null;
    if (existing !== content) {
      console.error(`Out of date: ${rel}`);
      stale = true;
    } else {
      console.log(`Up to date:  ${rel}`);
    }
  } else {
    fs.writeFileSync(filePath, content, 'utf8');
    console.log(`Wrote ${rel} (${content.split('\n').length} lines)`);
  }
}

if (CHECK_ONLY && stale) {
  console.error('Run `node scripts/generate-third-party-licenses.mjs` to update.');
  process.exit(1);
}
