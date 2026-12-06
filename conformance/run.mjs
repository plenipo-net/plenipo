#!/usr/bin/env node
// Plenipo conformance runner: verifies every vector of a test-vector file with an implementation and
// compares the outcome with the expected one (docs/spec.md, section 10).
//
//   node run.mjs [--vectors <file>] [--impl <module>] [--report <file>]
//
// --vectors  defaults to ../test-vectors/plenipo-0.2.json
// --impl     a module exporting `name` and `async verify(vector, file) -> { decision, code?, at? }`;
//            defaults to ./implementations/plenipo-npm.mjs, the package as published on npm
// --report   writes a JSON report: { implementation, profile, vectors, passed, failed, results[] }
//
// Exit code: 0 when every vector matches, 1 on any mismatch or error, 2 on bad arguments.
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
if (typeof impl.verify !== 'function') {
  console.error(`${implUrl} does not export verify(vector, file)`);
  process.exit(2);
}
const implName = typeof impl.name === 'string' ? impl.name : implUrl;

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
  let actual;
  let problems;
  try {
    const r = await impl.verify(v, file);
    actual = { decision: r.decision, ...(r.code !== undefined ? { code: r.code } : {}), ...(r.at !== undefined ? { at: r.at } : {}) };
    problems = compare(v.expect, actual);
  } catch (e) {
    actual = { error: e instanceof Error ? e.message : String(e) };
    problems = [`error: ${actual.error}`];
  }
  const pass = problems.length === 0;
  results.push({ id: v.id, expected: v.expect, actual, pass });
  const shown = actual.decision ? `${actual.decision}${actual.code ? ` ${actual.code}` : ''}${actual.at !== undefined ? ` at ${actual.at}` : ''}` : '';
  console.log(`${pass ? 'PASS' : 'FAIL'}  ${v.id}  ${pass ? shown : problems.join('; ')}`);
}

const failed = results.filter((r) => !r.pass).length;
console.log(`${results.length - failed}/${results.length} vectors match`);
if (args.report) {
  const report = { implementation: implName, profile: file.profile, vectors: results.length, passed: results.length - failed, failed, results };
  writeFileSync(resolve(args.report), `${JSON.stringify(report, null, 2)}\n`);
}
process.exit(failed === 0 ? 0 : 1);
