// Differential check of the Java verifier: altered copies of the single-step vectors (a flipped character in a
// signature or in the transaction data, another clock, another audience, a dropped delegation, a forged amount, a
// different call), verified by the TypeScript library built from this repository and by the Java verifier. Each
// variant must reach the same decision, code and `at` in both. The variants are the same on every run (fixed seed).
//
//   npm run build            # at the root
//   mvn -B -ntp verify       # in java/
//   node differential-java.mjs [--per-vector 60]
import { readFileSync } from 'node:fs';
import * as ts from './implementations/plenipo-local.mjs';
import * as java from './implementations/plenipo-java.mjs';

const repo = new URL('../', import.meta.url).pathname;
const at = process.argv.indexOf('--per-vector');
const perVector = at > 0 ? Number(process.argv[at + 1]) : 60;
let seed = 7; // a fixed linear congruential generator, so a failure can be reproduced
const rnd = (n) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n; };
const clone = (x) => JSON.parse(JSON.stringify(x));
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const unb64 = (s) => JSON.parse(Buffer.from(s, 'base64url').toString());
const flip = (s) => { const i = rnd(s.length); return s.slice(0, i) + (s[i] === 'A' ? 'B' : 'A') + s.slice(i + 1); };
function rewritePayload(jws, f) { const [h, p, sig] = jws.split('.'); const o = unb64(p); f(o); return `${h}.${b64(o)}.${sig}`; }
const mutators = [
  (v) => { v.invocation = flip(v.invocation); },
  (v) => { v.verifier.now += [-200, -61, 61, 121, 86400 * 400][rnd(5)]; },
  (v) => { v.verifier.audience = 'https://other.example'; },
  (v) => { if (v.chain.delegations.length) v.chain.delegations.pop(); },
  (v) => { if (v.chain.delegations.length) v.chain.delegations[0] = flip(v.chain.delegations[0]); },
  (v) => { v.chain.root.transaction_data = flip(v.chain.root.transaction_data); },
  (v) => { v.invocation = rewritePayload(v.invocation, (o) => { o.amount = { value: 999999, currency: 'EUR' }; }); },
  (v) => { v.verifier.expected = { action: 'payments.transfer', amount: { value: 1, currency: 'EUR' } }; },
  (v) => { v.verifier.expected = { action: 'accounts.read', amount: null, counterparty: null }; },
  (v) => { v.chain = { root: v.chain.root }; },
  (v) => { v.chain.extra = 1; },
  (v) => { v.invocation = v.invocation.split('.').slice(0, 2).join('.'); },
  (v) => { const r = v.chain.root; for (const k of Object.keys(r)) if (typeof r[k] === 'string' && k !== 'transaction_data') { r[k] = flip(r[k]); break; } },
  (v) => { v.verifier.requireCatalog = true; },
  (v) => { delete v.verifier.catalogs; },
];
let total = 0, diffs = 0;
const codes = {};
for (const name of ['plenipo-0.2', 'plenipo-0.3']) {
  const file = JSON.parse(readFileSync(`${repo}test-vectors/${name}.json`, 'utf8'));
  for (const base of file.vectors) {
    for (let k = 0; k < perVector; k++) {
      const v = clone(base);
      const n = 1 + rnd(2);
      for (let j = 0; j < n; j++) { try { mutators[rnd(mutators.length)](v); } catch {} }
      let a, b;
      try { a = await ts.verify(v, file); } catch (e) { a = { error: 'throw' }; }
      try { b = await java.verify(v, file); } catch (e) { b = { error: 'throw ' + e.message.slice(0, 80) }; }
      total++;
      codes[a.code ?? a.decision] = (codes[a.code ?? a.decision] ?? 0) + 1;
      const same = a.decision === b.decision && (a.code ?? null) === (b.code ?? null) && (a.at ?? null) === (b.at ?? null);
      if (!same) { diffs++; if (diffs <= 25) console.log(`DIFF  ${base.id} #${k}: typescript=${JSON.stringify(a)} java=${JSON.stringify(b)}`); }
    }
  }
}
console.log(Object.entries(codes).sort((x, y) => y[1] - x[1]).map(([c, n]) => `${c} ${n}`).join(', '));
console.log(`${total} variants, ${diffs} differences`);
process.exit(diffs === 0 ? 0 : 1);
