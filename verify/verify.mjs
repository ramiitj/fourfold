// Fourfold independent verifier, draft 0.1
// Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
// Licensed under the Apache License, Version 2.0 (see LICENSE)
//
// Checks vectors/vectors.json without using any of the Python code.
// It has its own CBOR reader and its own rules. No packages needed.
//   node verify/verify.mjs
import { createHash, createPublicKey, verify as edVerify } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const sha = (...b) => createHash('sha256').update(Buffer.concat(b.map(x => Buffer.from(x)))).digest();
const hex = s => Buffer.from(s, 'hex');

// ---- CBOR ----
function decode(buf) {
  let p = 0;
  const size = a => {
    if (a < 24) return a;
    const n = { 24: 1, 25: 2, 26: 4, 27: 8 }[a];
    if (!n) throw Error('cbor length');
    let v = 0n;
    for (let i = 0; i < n; i++) v = (v << 8n) | BigInt(buf[p++]);
    return Number(v);
  };
  const item = () => {
    if (p >= buf.length) throw Error('cbor end');
    const b = buf[p++], major = b >> 5, a = b & 31;
    if (major === 7) {
      if (a === 20 || a === 21) return a === 21;
      if (a === 22) return null;
      throw Error('cbor simple');
    }
    const n = size(a);
    if (major === 0) return n;
    if (major === 1) return -1 - n;
    if (major === 2 || major === 3) {
      if (p + n > buf.length) throw Error('cbor end');
      const s = buf.subarray(p, p += n);
      return major === 2 ? s : s.toString('utf8');
    }
    if (major === 4) return Array.from({ length: n }, item);
    if (major === 5) { const m = new Map(); for (let i = 0; i < n; i++) { const k = item(); m.set(k, item()); } return m; }
    return { tag: n, value: item() };
  };
  const v = item();
  if (p !== buf.length) throw Error('cbor trailing bytes');
  return v;
}
const head = (major, n) => n < 24 ? Buffer.from([major << 5 | n]) : n < 256 ? Buffer.from([major << 5 | 24, n])
  : n < 65536 ? Buffer.from([major << 5 | 25, n >> 8, n & 255])
  : Buffer.from([major << 5 | 26, n >>> 24, n >>> 16 & 255, n >>> 8 & 255, n & 255]);
const bstr = b => Buffer.concat([head(2, b.length), b]);
const tstr = s => { const b = Buffer.from(s); return Buffer.concat([head(3, b.length), b]); };

// ---- COSE ----
const ed = (pub, msg, sig) => {
  const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(pub).toString('base64url') }, format: 'jwk' });
  return edVerify(null, msg, key, sig);
};
const thumb = pub => sha(Buffer.from(`{"crv":"Ed25519","kty":"OKP","x":"${Buffer.from(pub).toString('base64url')}"}`));
function sign1(raw) {
  const m = decode(raw);
  if (m.tag !== 18) throw Error('not COSE_Sign1');
  const [p, u, payload, sig] = m.value;
  return { p, h: decode(p), u, payload, sig };
}
const signedBy = (m, pub, detached) =>
  ed(pub, Buffer.concat([head(4, 4), tstr('Signature1'), bstr(m.p), bstr(Buffer.alloc(0)), bstr(m.payload ?? detached)]), m.sig);

// ---- Fourfold ----
const V = JSON.parse(readFileSync(new URL('../vectors/vectors.json', import.meta.url)));
function open(entry, openings) {
  const commitments = decode(entry.payload), out = {};
  for (const o of openings) {
    const [salt, name, value] = decode(o);
    if (salt.length < 16 || !commitments.get(name)?.equals(sha(o))) throw Error('opening does not match');
    out[name] = value;
  }
  return out;
}
function checkEntry(v) {
  const m = sign1(hex(v.entry)), claims = m.h.get(15), kid = m.h.get(4);
  if (m.h.get(1) !== -19 || m.u.size || m.h.get('ff').get('v') !== '0.1') return false;
  if (typeof claims.get(1) !== 'string' || typeof claims.get(2) !== 'string') return false;
  let pub;
  if (claims.has(8)) {
    pub = claims.get(8).get(1).get(-2);
    if (claims.get(1) !== 'urn:ietf:params:oauth:jwk-thumbprint:sha-256:' + kid.toString('base64url')) return false;
  } else pub = V.published_keys[kid.toString('hex')] && hex(V.published_keys[kid.toString('hex')]);
  if (!pub || !thumb(pub).equals(kid) || !signedBy(m, pub)) return false;
  open(m, v.openings.map(hex));
  return true;
}
const node = (a, b) => sha([1], a, b);
function rootOf(entry, index, size, path) {          // recursive form, unlike the Python loop
  const walk = (i, n, rest) => {
    if (n === 1) { if (rest.length) throw Error('long path'); return sha([0], entry); }
    if (!rest.length) throw Error('short path');
    const k = 2 ** Math.floor(Math.log2(n - 1)), last = rest.at(-1), inner = rest.slice(0, -1);
    return i < k ? node(walk(i, k, inner), last) : node(last, walk(i - k, n - k, inner));
  };
  return walk(index, size, path);
}
function checkLogged(v) {
  const r = sign1(hex(v.receipt)), c = v.checkpoint, root = hex(c.root);
  if (r.h.get(395) !== 1) return false;
  const [size, index, path] = decode(r.u.get(396).get(-1)[0]);
  if (size !== c.size || !rootOf(hex(v.entry), index, size, path).equals(root) || !signedBy(r, hex(V.witness), root)) return false;
  const good = new Set();
  for (const s of c.cosignatures) {
    const m = sign1(hex(s)), [log, n, rt, at] = decode(m.payload);
    if (log !== c.log || n !== c.size || !rt.equals(root) || at !== c.at) continue;
    for (const k of V.cosigners) if (signedBy(m, hex(k))) good.add(k);
  }
  return good.size >= 2;
}
function verdict(v) {
  const am = sign1(hex(v.action)), a = open(am, v.action_openings.map(hex)), iat = am.h.get(15).get(6);
  const pol = decode(hex(v.policy))[2], g = k => pol.get(k);
  const tm = sign1(hex(v.terms)), terms = open(tm, v.terms_openings.map(hex));
  const m = [], t = [], next = v.used_before + a.amount;
  if (iat > g('expires')) m.push('mandate expired');
  if (!g('classes').includes(a.class)) m.push('class not allowed');
  if (!g('producers').includes('*') && !g('producers').includes(a.producer)) m.push('producer not allowed');
  if (g('purposes').length && !g('purposes').includes(a.purpose)) m.push('purpose not allowed');
  if (!a.data_shared.every(d => g('data').includes(d))) m.push('data not allowed');
  if (a.amount && a.currency !== g('currency')) m.push('currency not allowed');
  if (a.amount && next > g('limit')) m.push('over the limit');
  if ((g('ask_first').includes(a.class) || (a.amount && next > g('ask_above'))) && !v.confirmed) m.push('needed a yes first');
  if (tm.h.get(15).get(1) !== a.producer) t.push('terms are from another producer');
  if (terms.artefact.get('id') !== a.artefact) t.push('terms are for another artefact');
  if (iat > terms.policy.get('expires')) t.push('terms expired');
  const grants = terms.policy.get('grants').filter(x => x.get('class') === a.class && (x.get('purposes').includes('*') || x.get('purposes').includes(a.purpose)));
  if (!grants.length) t.push('use not offered');
  else if (!grants.some(x => x.get('price') === null || x.get('price') * a.units === a.amount)) t.push('price differs from the terms');
  return { mandate: m.length ? 'outside' : 'within', terms: t.length ? 'outside' : 'within', reasons: [...m, ...t] };
}

let pass = 0;
const rows = V.vectors.map(v => {
  let got;
  try { got = { entry: checkEntry, logged: checkLogged, verdict }[v.check](v); } catch { got = false; }
  const ok = JSON.stringify(got) === JSON.stringify(v.expect);
  pass += ok;
  console.log(ok ? 'PASS' : 'FAIL', v.name, ok ? '' : JSON.stringify(got));
  return { name: v.name, check: v.check, expect: v.expect, pass: ok };
});
console.log(`\n${pass} of ${rows.length} vectors agree`);
writeFileSync(new URL('../results-node.json', import.meta.url), JSON.stringify({ node: process.version, passed: pass, total: rows.length, vectors: rows }, null, 1));
process.exit(pass === rows.length ? 0 : 1);
