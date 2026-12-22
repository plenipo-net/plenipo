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
another language through a child process or HTTP; the runner only compares outcomes.

`--report <file>` writes the results as JSON, the same shape for every implementation:

```json
{
  "implementation": "plenipo 0.16.0 (npm)",
  "profile": "plenipo-0.2",
  "vectors": 16,
  "passed": 16,
  "failed": 0,
  "results": [{ "id": "allow-payment", "expected": { "decision": "ALLOW" }, "actual": { "decision": "ALLOW" }, "pass": true }]
}
```

`--vectors <file>` runs another vector file of the same format. `../test-vectors/plenipo-0.3.json` holds the
cases of the profile 0.3 draft (limits per day, week and month, and catalogs of customer profiles); releases up to
0.14.1 refuse the limits per period, and releases before 0.16.0 refuse the catalog member. An adapter loads the
signed catalogs of `verifier.catalogs` against the file's `catalogIssuers` and passes `verifier.requireCatalog`, as
`implementations/plenipo-npm.mjs` does.
