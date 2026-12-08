// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0
// Runs the answer rules from site/assets/learn.js over norm_cases.json, which
// build.py writes with the Python rules' results, and fails on any difference.
// Usage: node tools/learn/normcheck.mjs
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
// A Windows checkout may have Windows line endings (CRLF).
const js = readFileSync(join(here, '..', '..', 'site', 'assets', 'learn.js'), 'utf8').replace(/\r\n/g, '\n');
const start = js.indexOf('  function base(v)');
const end = js.indexOf('\n  };\n', js.indexOf('  const norm = {'));
if (start < 0 || end < 0) {
  console.error('normcheck: could not find base() and norm in learn.js');
  process.exit(1);
}
const norm = new Function(`${js.slice(start, end)}\n  };\n  return norm;`)();
const cases = JSON.parse(readFileSync(join(here, 'norm_cases.json'), 'utf8'));
let bad = 0;
for (const c of cases) {
  const got = norm[c.kind](c.input);
  if (got !== c.want) {
    bad += 1;
    console.error(`${c.kind}(${JSON.stringify(c.input)}): JavaScript gives ${JSON.stringify(got)}, Python ${JSON.stringify(c.want)}`);
  }
}
if (bad) process.exit(1);
console.log(`normcheck: ${cases.length} cases agree`);
