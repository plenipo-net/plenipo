# Conformance runner

Checks that an implementation reaches the decision the Plenipo test vectors expect (`docs/spec.md`, section
10). By default it runs the `plenipo` package as published on npm, at the version pinned in `package.json`,
so what people install is checked, not only the source in this repository.

```sh
cd conformance
npm ci
npm test                                   # plenipo from npm, writes report.json
node run.mjs --impl implementations/plenipo-local.mjs   # this repository, after `npm run build` at the root
```

Each vector is verified as the notes of the vector file say: the listed trusted issuers, a fresh nonce store
and spending ledger, no idempotency store, no revocation, at `verifier.now`. The runner compares the
decision, and `code` and `at` where the vector gives them, prints one line per vector and exits with 1 on any
mismatch.

## Another implementation

Write a module that exports `name` and `verify(vector, file)`, returning `{ decision, code?, at? }`, and pass
it with `--impl`. `implementations/plenipo-npm.mjs` is the reference adapter. A module can call a verifier in
another language through a child process or HTTP; the runner only compares outcomes. When your implementation
runs, tell us with an [implementation report](https://github.com/plenipo-net/plenipo/issues/new?template=implementation_report.yml):
with your agreement it is listed in [REVIEWS.md](../REVIEWS.md).

`--report <file>` writes the results as JSON, the same shape for every implementation:

```json
{
  "implementation": "plenipo 0.18.0 (npm)",
  "profile": "plenipo-0.2",
  "vectors": 16,
  "passed": 16,
  "failed": 0,
  "skipped": 0,
  "results": [{ "id": "allow-payment", "expected": { "decision": "ALLOW" }, "actual": { "decision": "ALLOW" }, "pass": true }]
}
```

`--vectors <file>` runs another vector file of the same format. `../test-vectors/plenipo-0.3.json` holds the
cases of the profile 0.3 draft (limits per day, week and month, and catalogs of customer profiles); releases up to
0.14.1 refuse the limits per period, and releases before 0.16.0 refuse the catalog member. An adapter loads the
signed catalogs of `verifier.catalogs` against the file's `catalogIssuers` and passes `verifier.requireCatalog`, as
`implementations/plenipo-npm.mjs` does.

## The Java verifier

`implementations/plenipo-java.mjs` runs the verifier of [java/](../java/README.md) (`net.plenipo.verifier`) in one
Java process for the whole run, after `mvn -B -ntp verify` in `java/`. `differential-java.mjs` checks it against
the TypeScript library on altered copies of the single-step vectors (a flipped character in a signature or in the
transaction data, another clock or audience, a dropped delegation, a forged amount, a different call): every copy
must reach the same decision, code and `at` in both, or the script exits with 1.

```sh
npm run build                      # at the root
(cd ../java && mvn -B -ntp verify)
node run.mjs --impl implementations/plenipo-java.mjs --vectors ../test-vectors/plenipo-0.3-sequences.json
node differential-java.mjs
```

## Sequence vectors

`../test-vectors/plenipo-0.3-sequences.json` holds vectors of several steps that share their stores: totals and
counts of payments across calls, reservations released or left pending, replay, idempotency keys, duplicates,
revocation between two calls, a wallet confirmation spent once. Each vector has `steps` instead of one invocation.
An implementation runs them with a second export:

```js
export async function verifySequence(vector, file) // -> [{ decision, code?, at? }], one per step
```

The notes of the file say how: fresh stores per vector, each step at its own `now`, the status lists of the step
(or of the vector) served by URI with no cache, and after an ALLOW the step settled as its `outcome` says.
`implementations/sequences.mjs` is one reading of those notes, used by both reference adapters and by the
library's tests. An implementation without `verifySequence` skips these vectors; the report counts them in
`skipped`, and they do not count as passed.

```sh
node run.mjs --vectors ../test-vectors/plenipo-0.3-sequences.json
```
