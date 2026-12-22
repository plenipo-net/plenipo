#!/usr/bin/env node
// Plenipo conformance runner: verifies every vector of a test-vector file with an implementation and
// compares the outcome with the expected one (docs/spec.md, section 10).
//
//   node run.mjs [--vectors <file>] [--impl <module>] [--report <file>]
//
// --vectors  defaults to ../test-vectors/plenipo-0.2.json
// --impl     a module exporting `name` and `async verify(vector, file) -> { decision, code?, at? }`, and, for files of
//            sequence vectors, `async verifySequence(vector, file) -> [{ decision, code?, at? }]` with one result
//            per step; defaults to ./implementations/plenipo-npm.mjs, the package as published on npm
// --report   writes a JSON report: { implementation, profile, vectors, passed, failed, skipped, results[] }
//
// A sequence vector (one with `steps`) passes when every step matches. An implementation without
// `verifySequence` skips it: the report counts it as skipped, not as passed.
//
// Exit code: 0 when every vector that ran matches, 1 on any mismatch or error, 2 on bad arguments.
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const here = new URL('.', import.meta.url);

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 2) {
    const key = argv[i];
    const value = argv[i + 1];
    if (!['--vectors', '--impl', '--report'].includes(key) || value === undefined) {
      console.error(`usage: node run.mjs [--vectors <file>] [--impl <module>] [--report <file>]`);
      process.exit(2);
    }
    out[key.slice(2)] = value;
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
const vectorsPath = args.vectors ? resolve(args.vectors) : new URL('../test-vectors/plenipo-0.2.json', here);
const implUrl = args.impl ? pathToFileURL(resolve(args.impl)).href : new URL('./implementations/plenipo-npm.mjs', here).href;

const file = JSON.parse(readFileSync(vectorsPath, 'utf8'));
if (!Array.isArray(file.vectors) || file.vectors.length === 0) {
  console.error('the vector file has no vectors');
  process.exit(2);
}
const impl = await import(implUrl);
const sequences = file.vectors.some((v) => Array.isArray(v.steps));
if (typeof impl.verify !== 'function' && !(sequences && typeof impl.verifySequence === 'function')) {
  console.error(`${implUrl} does not export verify(vector, file)`);
  process.exit(2);
}
const implName = typeof impl.name === 'string' ? impl.name : implUrl;

function shape(r) {
  return { decision: r.decision, ...(r.code !== undefined ? { code: r.code } : {}), ...(r.at !== undefined ? { at: r.at } : {}) };
}

function label(r) {
  return `${r.decision}${r.code ? ` ${r.code}` : ''}${r.at !== undefined ? ` at ${r.at}` : ''}`;
}

/** Only the decision is normative where expect.code is absent; code and at are compared when expected. */
function compare(expected, actual) {
  const problems = [];
  if (actual.decision !== expected.decision) problems.push(`decision ${actual.decision}, expected ${expected.decision}`);
  if (expected.code !== undefined && actual.code !== expected.code) problems.push(`code ${actual.code ?? '(none)'}, expected ${expected.code}`);
  if (expected.at !== undefined && actual.at !== expected.at) problems.push(`at ${actual.at ?? '(none)'}, expected ${expected.at}`);
  return problems;
}

console.log(`${implName} against ${file.profile} (${file.vectors.length} vectors)`);
const results = [];
for (const v of file.vectors) {
  if (Array.isArray(v.steps) && typeof impl.verifySequence !== 'function') {
    results.push({ id: v.id, skipped: true });
    console.log(`SKIP  ${v.id}  the implementation has no verifySequence`);
    continue;
  }
  let actual;
  let problems;
  try {
    if (Array.isArray(v.steps)) {
      const steps = await impl.verifySequence(v, file);
      if (!Array.isArray(steps) || steps.length !== v.steps.length) throw new Error(`expected ${v.steps.length} step results`);
      actual = steps.map(shape);
      problems = v.steps.flatMap((s, i) => compare(s.expect, actual[i]).map((p) => `step ${i}: ${p}`));
    } else {
      actual = shape(await impl.verify(v, file));
      problems = compare(v.expect, actual);
    }
  } catch (e) {
    actual = { error: e instanceof Error ? e.message : String(e) };
    problems = [`error: ${actual.error}`];
  }
  const pass = problems.length === 0;
  results.push({ id: v.id, expected: v.steps ? v.steps.map((s) => s.expect) : v.expect, actual, pass });
  const shown = Array.isArray(actual) ? actual.map(label).join(' | ') : actual.decision ? label(actual) : '';
  console.log(`${pass ? 'PASS' : 'FAIL'}  ${v.id}  ${pass ? shown : problems.join('; ')}`);
}

const skipped = results.filter((r) => r.skipped).length;
const failed = results.filter((r) => !r.skipped && !r.pass).length;
const ran = results.length - skipped;
console.log(`${ran - failed}/${ran} vectors match${skipped ? `, ${skipped} skipped` : ''}`);
if (args.report) {
  const report = { implementation: implName, profile: file.profile, vectors: results.length, passed: ran - failed, failed, skipped, results };
  writeFileSync(resolve(args.report), `${JSON.stringify(report, null, 2)}\n`);
}
process.exit(failed === 0 ? 0 : 1);
