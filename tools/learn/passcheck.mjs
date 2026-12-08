// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0
// Runs the course pass check from site/assets/learn-gate.js over passes made
// here the way the sign-up server makes them, and over broken ones.
// Usage: node tools/learn/passcheck.mjs
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { webcrypto, createHash } from 'node:crypto';

const here = dirname(fileURLToPath(import.meta.url));
const js = readFileSync(join(here, '..', '..', 'site', 'assets', 'learn-gate.js'), 'utf8').replace(/\r\n/g, '\n');
const start = js.indexOf('  const DAY = ');
const end = js.indexOf('  // End of pass checking');
if (start < 0 || end < 0) {
  console.error('passcheck: could not find the pass checking part of learn-gate.js');
  process.exit(1);
}
const { readPass, checkPass } = new Function(`${js.slice(start, end)}\n  return { readPass, checkPass };`)();

const subtle = webcrypto.subtle;
const b64u = (b) => Buffer.from(b).toString('base64url');
async function newKey() {
  const pair = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const raw = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
  return { priv: pair.privateKey, pub: { kid: createHash('sha256').update(raw).digest('hex').slice(0, 16), x: b64u(raw) } };
}
async function sign(key, head, body) {
  const input = `${b64u(typeof head === 'string' ? head : JSON.stringify(head))}.${b64u(typeof body === 'string' ? body : JSON.stringify(body))}`;
  return `${input}.${b64u(await subtle.sign({ name: 'Ed25519' }, key.priv, Buffer.from(input)))}`;
}

const now = 1800000000;
const year = 365 * 86400;
const a = await newKey();
const other = await newKey();
const keys = [a.pub];
const head = { alg: 'EdDSA', kid: a.pub.kid, typ: 'signalith-course-pass' };
const body = { iat: now - 10, exp: now - 10 + year };
const good = await sign(a, head, body);
const flip = (s) => s.slice(0, -2) + (s.endsWith('AA') ? 'BB' : 'AA');

const cases = [
  ['a pass as the server signs it', good, keys, 'ok'],
  ['a second listed key', await sign(other, { ...head, kid: other.pub.kid }, body), [a.pub, other.pub], 'ok'],
  ['a changed signature', flip(good), keys, 'bad'],
  ['a changed body', await (async () => { const p = good.split('.'); p[1] = b64u(JSON.stringify({ iat: now - 10, exp: now + 366 * 86400 - 20 })); return p.join('.'); })(), keys, 'bad'],
  ['signed by a key that is not listed', await sign(other, { ...head, kid: other.pub.kid }, body), keys, 'bad'],
  ['another key claiming a listed id', await sign(other, head, body), keys, 'bad'],
  ['expired', await sign(a, head, { iat: now - year - 5, exp: now - 5 }), keys, 'bad'],
  ['issued in the future', await sign(a, head, { iat: now + 3600, exp: now + year }), keys, 'bad'],
  ['a lifetime over a year', await sign(a, head, { iat: now - 10, exp: now + 5 * year }), keys, 'bad'],
  ['another token type', await sign(a, { ...head, typ: 'JWT' }, body), keys, 'bad'],
  ['another algorithm name', await sign(a, { ...head, alg: 'none' }, body), keys, 'bad'],
  ['an extra header field', await sign(a, { ...head, jwk: a.pub }, body), keys, 'bad'],
  ['an extra body field', await sign(a, head, { ...body, email: 'x' }), keys, 'bad'],
  ['times as text', await sign(a, head, { iat: String(now - 10), exp: String(now + year) }), keys, 'bad'],
  ['a header that is a list', await sign(a, '["EdDSA"]', body), keys, 'bad'],
  ['two parts', good.split('.').slice(0, 2).join('.'), keys, 'bad'],
  ['padding characters', `${good}=`, keys, 'bad'],
  ['empty', '', keys, 'bad'],
  ['very long', 'A'.repeat(700), keys, 'bad'],
  ['not text', null, keys, 'bad'],
];
let bad = 0;
for (const [name, pass, list, want] of cases) {
  const got = await checkPass(pass, list, now, subtle);
  if (got !== want) {
    bad += 1;
    console.error(`${name}: got ${got}, want ${want}`);
  }
}
// No Ed25519 in the browser: the answer must be 'unsupported', never 'ok'.
const none = { importKey: async () => { throw new Error('NotSupportedError'); }, verify: async () => true };
if ((await checkPass(good, keys, now, none)) !== 'unsupported') {
  bad += 1;
  console.error('a browser without Ed25519 must answer unsupported');
}
if (readPass(good, [], now) !== null) {
  bad += 1;
  console.error('a pass was read with an empty key list');
}
if (bad) process.exit(1);
console.log(`passcheck: ${cases.length + 2} cases pass`);
