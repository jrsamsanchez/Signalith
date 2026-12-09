// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0
// Runs the badge check from site/assets/learn-badge.js over badges made here
// the way the sign-up server makes them, and over many broken ones.
// Usage: node tools/learn/badgecheck.mjs
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { webcrypto, createHash, generateKeyPairSync, sign as edSign, randomBytes } from 'node:crypto';

const here = dirname(fileURLToPath(import.meta.url));
const js = readFileSync(join(here, '..', '..', 'site', 'assets', 'learn-badge.js'), 'utf8').replace(/\r\n/g, '\n');
const start = js.indexOf('  // Badge checking');
const end = js.indexOf('  // End of badge checking');
if (start < 0 || end < 0) {
  console.error('badgecheck: could not find the badge checking part of learn-badge.js');
  process.exit(1);
}
const core = new Function(`${js.slice(start, end)}\n  return { readBadge, checkBadge, listState, parseList, staticState, lookup, verdict, parseKeys, nameOK, statementFor };`)();
const { checkBadge, listState, parseList, staticState, lookup, verdict, parseKeys, nameOK, statementFor } = core;

const subtle = webcrypto.subtle;
const b64u = (b) => Buffer.from(b).toString('base64url');

// A key as the server makes one: Ed25519, kid = first 16 hex of SHA-256 of
// the raw 32-byte public key.
function newKey(status = 'active', notBefore = 1700000000, notAfter = null) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'jwk' }).x;
  const bytes = Buffer.from(raw, 'base64url');
  return {
    priv: privateKey,
    pub: { kid: createHash('sha256').update(bytes).digest('hex').slice(0, 16), x: b64u(bytes), status, not_before: notBefore, not_after: notAfter },
  };
}
const text = (v) => (typeof v === 'string' ? v : JSON.stringify(v));
function signRaw(key, head, body) {
  const input = `${b64u(text(head))}.${b64u(text(body))}`;
  return `${input}.${b64u(edSign(null, Buffer.from(input), key.priv))}`;
}
const header = (key) => ({ alg: 'EdDSA', kid: key.pub.kid, typ: 'JWT' });
function payload(name, iat, extra = {}) {
  return { badge_id: b64u(randomBytes(16)), course: 'signalith-fundamentals', course_version: '1', iat, name, statement: statementFor(name, iat), ...extra };
}
const now = 1800000000;
const iat = now - 86400;
const a = newKey();
const keys = [a.pub];
const good = signRaw(a, header(a), payload('Ada Lovelace', iat));
// Changes the signature's first character, which is always fully used, so
// the result is still canonical base64url and only the signature check can catch it.
const flip = (s) => { const i = s.lastIndexOf('.') + 1; return s.slice(0, i) + (s[i] === 'A' ? 'B' : 'A') + s.slice(i + 1); };
const swapPart = (jws, i, v) => { const p = jws.split('.'); p[i] = v; return p.join('.'); };

// The statement is exactly the spec's text.
if (statementFor('Ada Lovelace', 1765152000) !== 'The holder states their name is Ada Lovelace. An attempt of the Signalith Fundamentals final, tied to a verified email address, passed on 2025-12-08. This is a completion badge, not a certification of identity.') {
  console.error('statementFor does not make the agreed statement');
  process.exit(1);
}

const other = newKey();
const retired = newKey('retired', 1700000000, now - 30 * 86400);
const comp = newKey('compromised', 1700000000, iat - 3600);
const future = newKey('active', now + 86400, null);
const p0 = payload('Ada Lovelace', iat);
// A payload with iat spelt as given and a statement that cannot be rebuilt
// from it (the date is out of Date's range or below zero).
const handIat = (iatText) => `{"badge_id":"${b64u(randomBytes(16))}","course":"signalith-fundamentals","course_version":"1","iat":${iatText},"name":"Ada Lovelace","statement":${JSON.stringify(statementFor('Ada Lovelace', iat))}}`;
// Four combining marks on one letter, and three (still NFKC: none of them
// compose with the letter).
const marks4 = 'Ada Lova\u0346\u034a\u034b\u034clace';
const marks3 = 'Ada Lova\u0346\u034a\u034blace';
const hand = (name, extra = '') => `{"badge_id":"${b64u(randomBytes(16))}","course":"signalith-fundamentals","course_version":"1","iat":${iat},"name":${JSON.stringify(name)},"statement":${JSON.stringify(statementFor(name, iat))}${extra}}`;

// [what, badge, keys, want state from checkBadge, want why (optional)]
const cases = [
  ['a badge as the server signs it', good, keys, 'signed'],
  ['a second listed key', signRaw(other, header(other), payload('Ada Lovelace', iat)), [a.pub, other.pub], 'signed'],
  ['a retired key, dated inside its window', signRaw(retired, header(retired), payload('Grace Hopper', now - 40 * 86400)), [retired.pub], 'signed'],
  ['a compromised key, dated before not_after', signRaw(comp, header(comp), payload('Grace Hopper', iat - 7200)), [comp.pub], 'signed'],
  ['a name in another script plus Latin', signRaw(a, header(a), payload('Zoë Παπαδοπούλου', iat)), keys, 'signed'],
  ['a Japanese name', signRaw(a, header(a), payload('山田 はなこ', iat)), keys, 'signed'],
  ['three combining marks on one letter', signRaw(a, header(a), payload(marks3, iat)), keys, 'signed'],
  ['a name with . \' and -', signRaw(a, header(a), payload("Seán O'Neil-Smith Jr.", iat)), keys, 'signed'],
  ['JSON whitespace the server might add', signRaw(a, header(a), JSON.stringify(payload('Ada Lovelace', iat), null, 1)), keys, 'signed'],

  ['a changed signature', flip(good), keys, 'notours', 'signature'],
  ['a signature of another key', swapPart(good, 2, signRaw(other, header(a), p0).split('.')[2]), keys, 'notours', 'signature'],
  ['a changed payload (name swapped, signature kept)', swapPart(good, 1, b64u(JSON.stringify(payload('Mallory Smith', iat)))), keys, 'notours', 'signature'],
  ['a changed payload (iat moved)', (() => { const o = JSON.parse(Buffer.from(good.split('.')[1], 'base64url')); o.iat += 1; return swapPart(good, 1, b64u(JSON.stringify(o))); })(), keys, 'notours'],
  ['signed by a key that is not listed', signRaw(other, header(other), p0), keys, 'notours', 'key'],
  ['another key claiming a listed kid', signRaw(other, header(a), p0), keys, 'notours', 'signature'],
  ['a wrong kid', signRaw(a, { ...header(a), kid: '0123456789abcdef' }, p0), keys, 'notours', 'key'],
  ['a kid in capitals', signRaw(a, { ...header(a), kid: a.pub.kid.toUpperCase() }, p0), keys, 'notours', 'header'],
  ['no keys published', good, [], 'notours', 'nokeys'],
  ['a listed key whose kid is not its hash', signRaw(a, { ...header(a), kid: 'fedcba9876543210' }, p0), [{ ...a.pub, kid: 'fedcba9876543210' }], 'notours', 'key'],

  ['an extra header key', signRaw(a, { ...header(a), cty: 'x' }, p0), keys, 'notours', 'header'],
  ['a jwk in the header', signRaw(a, { ...header(a), jwk: { kty: 'OKP', crv: 'Ed25519', x: a.pub.x } }, p0), keys, 'notours', 'header'],
  ['a jku in the header', signRaw(a, { ...header(a), jku: 'https://evil.example/k' }, p0), keys, 'notours', 'header'],
  ['an x5u in the header', signRaw(a, { ...header(a), x5u: 'https://evil.example/c' }, p0), keys, 'notours', 'header'],
  ['an x5c in the header', signRaw(a, { ...header(a), x5c: ['MII'] }, p0), keys, 'notours', 'header'],
  ['crit in the header', signRaw(a, { ...header(a), crit: ['exp'] }, p0), keys, 'notours', 'header'],
  ['header keys out of order', signRaw(a, { kid: a.pub.kid, alg: 'EdDSA', typ: 'JWT' }, p0), keys, 'notours', 'header'],
  ['a header key missing', signRaw(a, { alg: 'EdDSA', kid: a.pub.kid }, p0), keys, 'notours', 'header'],
  ['alg none', signRaw(a, { ...header(a), alg: 'none' }, p0), keys, 'notours', 'header'],
  ['alg HS256', signRaw(a, { ...header(a), alg: 'HS256' }, p0), keys, 'notours', 'header'],
  ['alg Ed25519', signRaw(a, { ...header(a), alg: 'Ed25519' }, p0), keys, 'notours', 'header'],
  ['another typ', signRaw(a, { ...header(a), typ: 'signalith-course-pass' }, p0), keys, 'notours', 'header'],
  ['a duplicate header key', signRaw(a, `{"alg":"EdDSA","kid":"${a.pub.kid}","typ":"JWT","typ":"JWT"}`, p0), keys, 'notours', 'header'],
  ['a duplicate alg', signRaw(a, `{"alg":"none","alg":"EdDSA","kid":"${a.pub.kid}","typ":"JWT"}`, p0), keys, 'notours', 'header'],
  ['an escaped header key', signRaw(a, `{"\\u0061lg":"EdDSA","kid":"${a.pub.kid}","typ":"JWT"}`, p0), keys, 'notours', 'header'],
  ['a header that is a list', signRaw(a, '["EdDSA"]', p0), keys, 'notours', 'header'],
  ['a header with a BOM', signRaw(a, `﻿${JSON.stringify(header(a))}`, p0), keys, 'notours', 'header'],

  ['a duplicate payload key', signRaw(a, header(a), hand('Ada Lovelace').replace('"name":', '"name":"Eve Smith","name":')), keys, 'notours', 'payload'],
  ['a payload key repeated at the end', signRaw(a, header(a), hand('Ada Lovelace', ',"name":"Eve Smith"')), keys, 'notours', 'payload'],
  ['an extra payload key', signRaw(a, header(a), { ...p0, email: 'a@example.com' }), keys, 'notours', 'payload'],
  ['a missing payload key', signRaw(a, header(a), (({ badge_id, ...r }) => r)(p0)), keys, 'notours', 'payload'],
  ['payload keys out of order', signRaw(a, header(a), (({ badge_id, ...r }) => ({ ...r, badge_id }))(p0)), keys, 'notours', 'payload'],
  ['iat as text', signRaw(a, header(a), { ...p0, iat: String(iat) }), keys, 'notours', 'payload'],
  ['iat as a fraction', signRaw(a, header(a), hand('Ada Lovelace').replace(`"iat":${iat}`, `"iat":${iat}.0`)), keys, 'notours', 'payload'],
  ['iat in exponent form', signRaw(a, header(a), hand('Ada Lovelace').replace(`"iat":${iat}`, '"iat":1.7e9')), keys, 'notours', 'payload'],
  ['course_version as a number', signRaw(a, header(a), { ...p0, course_version: 1 }), keys, 'notours', 'payload'],
  ['another course', signRaw(a, header(a), { ...p0, course: 'signalith-advanced' }), keys, 'notours', 'payload'],
  ['another course version', signRaw(a, header(a), { ...p0, course_version: '2' }), keys, 'notours', 'payload'],
  ['a short badge_id', signRaw(a, header(a), { ...p0, badge_id: b64u(randomBytes(8)) }), keys, 'notours', 'payload'],
  ['a padded badge_id', signRaw(a, header(a), { ...p0, badge_id: `${b64u(randomBytes(16))}==` }), keys, 'notours', 'payload'],
  ['a name that is an object', signRaw(a, header(a), { ...p0, name: { a: 1 } }), keys, 'notours', 'payload'],
  ['a payload with a nested object', signRaw(a, header(a), hand('Ada Lovelace').replace('"course":"signalith-fundamentals"', '"course":{"x":"signalith-fundamentals"}')), keys, 'notours', 'payload'],
  ['a payload with true', signRaw(a, header(a), hand('Ada Lovelace').replace('"course_version":"1"', '"course_version":true')), keys, 'notours', 'payload'],
  ['trailing text after the payload', signRaw(a, header(a), `${JSON.stringify(p0)}x`), keys, 'notours', 'payload'],
  ['not UTF-8', `${b64u(text(header(a)))}.${b64u(Buffer.from([0x7b, 0xff, 0x7d]))}.${b64u(randomBytes(64))}`, keys, 'notours', 'form'],

  ['a wrong statement', signRaw(a, header(a), { ...p0, statement: 'The holder is a certified analyst.' }), keys, 'notours', 'statement'],
  ['a statement with another date', signRaw(a, header(a), { ...p0, statement: statementFor('Ada Lovelace', iat - 86400) }), keys, 'notours', 'statement'],
  ['a statement with another name', signRaw(a, header(a), { ...p0, statement: statementFor('Ada Byron', iat) }), keys, 'notours', 'statement'],
  ['a name with HTML', signRaw(a, header(a), payload('<img src=x onerror=alert(1)>', iat)), keys, 'notours', 'name'],
  ['a name with a digit', signRaw(a, header(a), payload('Agent 007', iat)), keys, 'notours', 'name'],
  ['a name with a URL', signRaw(a, header(a), payload('evil.example/x', iat)), keys, 'notours', 'name'],
  ['a name with @', signRaw(a, header(a), payload('ada@example', iat)), keys, 'notours', 'name'],
  ['a one-letter name', signRaw(a, header(a), payload('A', iat)), keys, 'notours', 'name'],
  ['a 65-letter name', signRaw(a, header(a), payload('A'.repeat(65), iat)), keys, 'notours', 'name'],
  ['a name not in NFKC', signRaw(a, header(a), payload('Ａｄａ Lovelace', iat)), keys, 'notours', 'name'],
  ['a name with a right-to-left override', signRaw(a, header(a), payload('Ada ‮ecalevoL', iat)), keys, 'notours', 'name'],
  ['a name in three scripts', signRaw(a, header(a), payload('Ada Αδα Ада', iat)), keys, 'notours', 'name'],
  ['a name claiming to be staff', signRaw(a, header(a), payload('Signalith Support', iat)), keys, 'notours', 'name'],
  ['a name with a lookalike of admin', signRaw(a, header(a), payload('Ada Аdmin', iat)), keys, 'notours', 'name'],
  ['four combining marks on one letter', signRaw(a, header(a), payload(marks4, iat)), keys, 'notours', 'name'],
  ['a name with a line break', signRaw(a, header(a), payload('Ada\nLovelace', iat)), keys, 'notours', 'name'],

  ['dated in the future', signRaw(a, header(a), payload('Ada Lovelace', now + 3600)), keys, 'notours', 'future'],
  ['dated past what a date can hold (iat 9e12)', signRaw(a, header(a), handIat('9000000000000')), keys, 'notours', 'future'],
  ['iat 1e20', signRaw(a, header(a), handIat('100000000000000000000')), keys, 'notours', 'payload'],
  ['iat 1e20 in exponent form', signRaw(a, header(a), handIat('1e20')), keys, 'notours', 'payload'],
  ['a negative iat', signRaw(a, header(a), handIat('-86400')), keys, 'notours', 'payload'],
  ['iat zero', signRaw(a, header(a), handIat('0')), keys, 'notours', 'payload'],
  ['dated before its key was in use', signRaw(future, header(future), payload('Ada Lovelace', iat)), [future.pub], 'notours', 'window'],
  ['a retired key, dated after not_after', signRaw(retired, header(retired), payload('Grace Hopper', iat)), [retired.pub], 'notours', 'window'],
  ['a compromised key, dated after not_after', signRaw(comp, header(comp), payload('Grace Hopper', iat)), [comp.pub], 'notvalid'],
  ['a compromised key without not_after', signRaw(comp, header(comp), payload('Grace Hopper', iat - 7200)), [{ ...comp.pub, not_after: null }], 'notvalid'],

  ['oversize payload', signRaw(a, header(a), payload('Ada Lovelace', iat, { statement: statementFor('Ada Lovelace', iat) + ' '.repeat(2100) })), keys, 'notours', 'size'],
  ['oversize badge', `${good}${'A'.repeat(4100)}`, keys, 'notours', 'size'],
  ['two parts', good.split('.').slice(0, 2).join('.'), keys, 'notours', 'form'],
  ['four parts', `${good}.AAAA`, keys, 'notours', 'form'],
  ['an empty signature', `${good.split('.').slice(0, 2).join('.')}.`, keys, 'notours', 'form'],
  ['a short signature', swapPart(good, 2, b64u(randomBytes(63))), keys, 'notours', 'form'],
  ['padding characters', `${good}=`, keys, 'notours', 'form'],
  ['standard base64 characters', swapPart(good, 1, Buffer.from(JSON.stringify(p0)).toString('base64').replace(/=+$/, '')), keys, 'notours'],
  ['a non-canonical base64url spelling', (() => { const s = good.split('.')[2]; const last = s[s.length - 1]; const alt = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'; const i = alt.indexOf(last); return swapPart(good, 2, s.slice(0, -1) + alt[i ^ 1]); })(), keys, 'notours', 'form'],
  ['the JSON form of a JWS', JSON.stringify({ payload: good.split('.')[1], protected: good.split('.')[0], signature: good.split('.')[2] }), keys, 'notours', 'form'],
  ['spaces around it', ` ${good} `, keys, 'notours', 'form'],
  ['empty', '', keys, 'notours', 'form'],
  ['not text', null, keys, 'notours', 'form'],
];

let bad = 0;
for (const [name, jws, list, want, why] of cases) {
  let got;
  try {
    got = await checkBadge(jws, list, now, subtle);
  } catch (e) {
    got = { state: `threw ${e}` };
  }
  if (got.state !== want || (why && got.why !== why)) {
    bad += 1;
    console.error(`${name}: got ${got.state}${got.why ? ` (${got.why})` : ''}, want ${want}${why ? ` (${why})` : ''}`);
  }
}

// A good badge: what it reports, and the hash the lists check is asked for.
const ok = await checkBadge(good, keys, now, subtle);
const wantHash = createHash('sha256').update(Buffer.from(good.split('.')[1], 'base64url')).digest('hex');
if (ok.hash !== wantHash || ok.iat !== iat || ok.kid !== a.pub.kid || ok.badge.name !== 'Ada Lovelace' || ok.badge.date !== new Date(iat * 1000).toISOString().slice(0, 10)) {
  bad += 1;
  console.error('a good badge reports the wrong hash, key or fields', ok);
}

// No Ed25519 in the browser: the answer must be 'unsupported', never 'signed'.
const none = { digest: subtle.digest.bind(subtle), importKey: async () => { throw new Error('NotSupportedError'); }, verify: async () => true };
if ((await checkBadge(good, keys, now, none)).state !== 'unsupported') {
  bad += 1;
  console.error('a browser without Ed25519 must answer unsupported');
}

// A compromised key's badge, backdated before not_after: the signature
// checks, but nothing about it may be shown without the issued list.
const backdated = await checkBadge(signRaw(comp, header(comp), payload('Mallory Smith', iat - 7200)), [comp.pub], now, subtle);
if (backdated.state !== 'signed' || backdated.keyStatus !== 'compromised' || verdict(backdated, null) !== 'keyunchecked') {
  bad += 1;
  console.error('a backdated badge of a compromised key with no list answer must not show as signature valid', backdated);
}

// The lists check answer, and the one state the page shows.
const lists = [
  [200, '{"state":"issued"}', 'issued'],
  [200, '{"state":"revoked"}', 'revoked'],
  [200, '{"state":"unknown"}', 'unknown'],
  [200, '{"state":"unavailable"}', 'unavailable'],
  [200, '{"state":"Unavailable"}', null],
  [200, '{"state":"unavailable","retry":60}', null],
  [503, '{"state":"unavailable"}', null],
  [200, '{ "state" : "issued" }\n', 'issued'],
  [200, '{"state":"Issued"}', null],
  [200, '{"state":"issued","extra":1}', null],
  [200, '{"state":"revoked","state":"issued"}', null],
  [200, '{"state":1}', null],
  [200, '<html>', null],
  [200, '', null],
  [200, `{"state":"issued"}${' '.repeat(300)}`, null],
  [404, '{"state":"issued"}', null],
  [500, '{"state":"issued"}', null],
];
for (const [status, body, want] of lists) {
  if (listState(status, body) !== want) {
    bad += 1;
    console.error(`listState(${status}, ${JSON.stringify(body.slice(0, 40))}) = ${listState(status, body)}, want ${want}`);
  }
}
const verdicts = [
  [{ state: 'signed' }, 'issued', 'valid'],
  [{ state: 'signed' }, 'revoked', 'revoked'],
  [{ state: 'signed' }, 'unknown', 'notours'],
  [{ state: 'signed', keyStatus: 'active' }, null, 'unchecked'],
  [{ state: 'signed', keyStatus: 'active' }, 'unavailable', 'unchecked'],
  [{ state: 'signed', keyStatus: 'retired' }, null, 'unchecked'],
  [{ state: 'signed', keyStatus: 'compromised' }, 'issued', 'valid'],
  [{ state: 'signed', keyStatus: 'compromised' }, 'revoked', 'revoked'],
  [{ state: 'signed', keyStatus: 'compromised' }, 'unknown', 'notours'],
  [{ state: 'signed', keyStatus: 'compromised' }, null, 'keyunchecked'],
  [{ state: 'signed', keyStatus: 'compromised' }, 'unavailable', 'keyunchecked'],
  [{ state: 'signed' }, null, 'keyunchecked'],
  [{ state: 'notours' }, 'issued', 'notours'],
  [{ state: 'notvalid' }, 'issued', 'notvalid'],
  [{ state: 'unsupported' }, 'issued', 'unsupported'],
];
for (const [check, list, want] of verdicts) {
  if (verdict(check, list) !== want) {
    bad += 1;
    console.error(`verdict(${check.state}, ${list}) = ${verdict(check, list)}, want ${want}`);
  }
}

// The published lists (issued.json, revoked.json) as learn-lists.py
// writes them, and broken copies.
const hx = (i) => i.toString(16).padStart(64, '0');
const lf = (updated, hs) => `${JSON.stringify({ updated, hashes: hs.map(hx) })}\n`;
const listFiles = [
  ['as written', 200, lf(now, [1, 2, 3]), true],
  ['without the newline', 200, lf(now, [1]).trim(), true],
  ['empty', 200, lf(now, []), true],
  ['a 404', 404, lf(now, [1]), false],
  ['a 500', 500, lf(now, [1]), false],
  ['an HTML page', 200, '<!doctype html>', false],
  ['not sorted', 200, lf(now, [2, 1]), false],
  ['a duplicate', 200, lf(now, [1, 1]), false],
  ['upper case', 200, `${JSON.stringify({ updated: now, hashes: [hx(10).toUpperCase()] })}\n`, false],
  ['63 hex', 200, `${JSON.stringify({ updated: now, hashes: [hx(1).slice(1)] })}\n`, false],
  ['a number', 200, `${JSON.stringify({ updated: now, hashes: [1] })}\n`, false],
  ['keys the other way round', 200, `${JSON.stringify({ hashes: [], updated: now })}\n`, false],
  ['an extra key', 200, `${JSON.stringify({ updated: now, hashes: [], more: 1 })}\n`, false],
  ['a key twice', 200, `{"updated":1,"updated":${now},"hashes":[]}\n`, false],
  ['spaced out', 200, `{"updated": ${now}, "hashes": []}\n`, false],
  ['updated as text', 200, `${JSON.stringify({ updated: String(now), hashes: [] })}\n`, false],
  ['updated zero', 200, lf(0, []), false],
  ['updated fractional', 200, `{"updated":1.5,"hashes":[]}\n`, false],
  ['too large', 200, lf(now, [1]) + ' '.repeat(4 << 20), false],
];
for (const [name, status, body, want] of listFiles) {
  if ((parseList(status, body) !== null) !== want) {
    bad += 1;
    console.error(`list file, ${name}: accepted ${parseList(status, body) !== null}, want ${want}`);
  }
}
{
  const issued = parseList(200, lf(now, [1, 2, 3]));
  const revoked = parseList(200, lf(now, [2]));
  const stale = parseList(200, lf(now - 6 * 3600, [1, 2, 3]));
  const staleRev = parseList(200, lf(now - 6 * 3600, [2]));
  const orphan = parseList(200, lf(now, [9]));
  // [what, issued, revoked, hash, iat, want]
  const statics = [
    ['issued', issued, revoked, hx(1), iat, 'issued'],
    ['revoked', issued, revoked, hx(2), iat, 'revoked'],
    ['not listed, older than the lists', issued, revoked, hx(7), now - 3600, 'unknown'],
    ['not listed, newer than the lists', stale, staleRev, hx(7), now - 3600, null],
    ['not listed, within the lag', issued, revoked, hx(7), now - 60, null],
    ['listed, newer than the lists', stale, staleRev, hx(1), now, 'issued'],
    ['revoked, newer than the lists', stale, staleRev, hx(2), now, 'revoked'],
    ['issued.json did not load', null, revoked, hx(1), iat, null],
    ['revoked.json did not load', issued, null, hx(1), iat, null],
    ['revoked not a subset of issued', issued, orphan, hx(1), iat, null],
  ];
  for (const [what, i, r, hash, when, want] of statics) {
    if (staticState(i, r, hash, when) !== want) {
      bad += 1;
      console.error(`staticState, ${what}: ${staticState(i, r, hash, when)}, want ${want}`);
    }
  }
}
// The live answer first, the published lists when it cannot answer, and
// revoked in either wins. [live, static, want]
const lookups = [
  ['issued', 'issued', 'issued'],
  ['issued', null, 'issued'],
  ['issued', 'unknown', 'issued'],
  ['issued', 'revoked', 'revoked'],
  ['revoked', 'issued', 'revoked'],
  ['revoked', null, 'revoked'],
  ['unknown', null, 'unknown'],
  ['unknown', 'unknown', 'unknown'],
  ['unknown', 'revoked', 'revoked'],
  ['unknown', 'issued', 'issued'],
  ['unavailable', 'issued', 'issued'],
  ['unavailable', 'revoked', 'revoked'],
  ['unavailable', 'unknown', 'unknown'],
  ['unavailable', null, null],
  [null, 'issued', 'issued'],
  [null, 'revoked', 'revoked'],
  [null, 'unknown', 'unknown'],
  [null, null, null],
];
for (const [live, stat, want] of lookups) {
  if (lookup(live, stat) !== want) {
    bad += 1;
    console.error(`lookup(${live}, ${stat}) = ${lookup(live, stat)}, want ${want}`);
  }
}
// What the page then shows, end to end: a static file that fails to load
// with the server down is "Signature valid, could not check"; a compromised
// key's badge then shows nothing.
for (const [check, live, stat, want] of [
  [{ state: 'signed', keyStatus: 'active' }, null, null, 'unchecked'],
  [{ state: 'signed', keyStatus: 'active' }, 'unavailable', null, 'unchecked'],
  [{ state: 'signed', keyStatus: 'active' }, null, 'issued', 'valid'],
  [{ state: 'signed', keyStatus: 'active' }, null, 'unknown', 'notours'],
  [{ state: 'signed', keyStatus: 'active' }, 'issued', 'revoked', 'revoked'],
  [{ state: 'signed', keyStatus: 'compromised' }, null, null, 'keyunchecked'],
  [{ state: 'signed', keyStatus: 'compromised' }, null, 'issued', 'valid'],
]) {
  if (verdict(check, lookup(live, stat)) !== want) {
    bad += 1;
    console.error(`verdict(${check.keyStatus}, lookup(${live}, ${stat})) = ${verdict(check, lookup(live, stat))}, want ${want}`);
  }
}

// badge-keys.json as the build writes it, and broken copies of it.
const kf = (k) => JSON.stringify({ keys: k });
const keyFiles = [
  ['the committed empty list', readFileSync(join(here, 'badge-keys.json'), 'utf8'), true],
  ['one active key', kf([a.pub]), true],
  ['three keys', kf([a.pub, retired.pub, comp.pub]), true],
  ['a key with an extra field', kf([{ ...a.pub, alg: 'none' }]), false],
  ['a key without status', kf([(({ status, ...r }) => r)(a.pub)]), false],
  ['an unknown status', kf([{ ...a.pub, status: 'revoked' }]), false],
  ['a 31-byte key', kf([{ ...a.pub, x: b64u(randomBytes(31)) }]), false],
  ['a kid listed twice', kf([a.pub, a.pub]), false],
  ['not_after before not_before', kf([{ ...a.pub, not_after: a.pub.not_before - 1 }]), false],
  ['times as text', kf([{ ...a.pub, not_before: '1700000000' }]), false],
  ['an extra top-level field', JSON.stringify({ keys: [], more: 1 }), false],
  ['not JSON', 'keys', false],
];
for (const [name, body, want] of keyFiles) {
  if ((parseKeys(body) !== null) !== want) {
    bad += 1;
    console.error(`keys file, ${name}: accepted ${parseKeys(body) !== null}, want ${want}`);
  }
}
// The marks cap counts each letter's run of marks: three is fine, four is
// not, and marks the NFKC form composes into the letter do not count.
if (marks4.normalize('NFKC') !== marks4 || marks3.normalize('NFKC') !== marks3) {
  bad += 1;
  console.error('the combining mark test names are not in NFKC');
}
for (const [name, want] of [['Marie Curie', true], [marks3, true], [marks4, false], ['A\u0346\u034a\u034b\u034c', false], ['Nguye\u0302\u0303n Va\u0306n'.normalize('NFKC'), true], ['Ada Lovelace\u0346\u034a\u034b\u034c\u034d', false], ['Ng', true], ['Иван Петров', true], ['Admin', false], ['Ver1fied', false], ['Ofﬁcial Person', false]]) {
  if (nameOK(name) !== want) {
    bad += 1;
    console.error(`nameOK(${name}) = ${nameOK(name)}, want ${want}`);
  }
}
// Every name the sign-up server accepts unchanged must pass here too
// (TestBadgeNamesMatchThePage checks the server side).
const serverNames = JSON.parse(readFileSync(join(here, 'badge-names.json'), 'utf8')).names;
for (const name of serverNames) {
  if (!nameOK(name)) {
    bad += 1;
    console.error(`nameOK(${name}) refuses a name the server accepts`);
  }
}

if (bad) process.exit(1);
console.log(`badgecheck: ${cases.length + 4 + lists.length + verdicts.length + listFiles.length + 10 + lookups.length + 7 + keyFiles.length + 11 + serverNames.length} cases pass`);
