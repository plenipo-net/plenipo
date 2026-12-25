# Contributing to Plenipo

Thank you for helping. Plenipo decides whether an AI agent may act with someone's money or data, so
changes are held to the bar of security code: small, tested, and explained.

## Before you start

- For anything larger than a fix, open an issue first and describe the problem. Changes to the wire
  formats or to the verification rules in [docs/spec.md](docs/spec.md) need agreement before code.
- Do not report vulnerabilities in issues or pull requests: see [SECURITY.md](SECURITY.md).

## Development

Node 22 or later.

```bash
npm ci
npm run typecheck
npm test
```

Postgres and Redis tests run when `PLENIPO_TEST_PG_URL` and `PLENIPO_TEST_REDIS_URL` point to servers,
and skip otherwise; CI runs them. The sandbox has its own suite: `cd sandbox && npm ci && npm test`.

The agent packages have their own suites, which also check them against the TypeScript library built with
`npm run build`: `cd python && pip install . pytest && pytest` (Python 3.11 or later) and `cd java && mvn verify`
(Java 17 or later).

## Pull requests

- One topic per pull request, with tests. A change to verification needs a test for the case it
  allows and for the case it refuses.
- When a rule of the profile changes, update [docs/spec.md](docs/spec.md) and regenerate the test
  vectors with `npm run vectors` in the same pull request. A normative change starts from an issue that
  proposes it, and brings at least one vector that the new rule accepts and one that it refuses, so that
  other implementations can check themselves against it.
- Add a line to the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md).
- Fail closed: when in doubt, deny. New inputs are validated strictly before they are compared.
- No new runtime dependency without a reason stated in the pull request.
- The Python package in `python/` and the Java package in `java/` do the same thing: a change to one comes with the
  same change to the other, its tests in both suites, and a new case in the interop corpus of both when the rule is
  also in the TypeScript library. They carry the same version number when they do the same thing. The verifier
  in `java/` (`net.plenipo.verifier`) has no Python counterpart yet: a change to the checks of section 6 in the
  TypeScript library comes with the same change there, and the conformance runner and
  `conformance/differential-java.mjs` must still pass.

## Reviews and other implementations

An outside review or a verifier written from the specification is the contribution Plenipo needs most. Use the
[independent review](https://github.com/plenipo-net/plenipo/issues/new?template=independent_review.yml) and
[implementation report](https://github.com/plenipo-net/plenipo/issues/new?template=implementation_report.yml)
forms; with your agreement they are listed in [REVIEWS.md](REVIEWS.md) as written, including critical ones.

## Developer Certificate of Origin

Every commit must be signed off, to certify that you wrote it or have the right to submit it under the
project license, as stated in the [Developer Certificate of Origin](https://developercertificate.org/):

```bash
git commit -s -m "Explain the change"
```

This adds `Signed-off-by: Your Name <you@example.com>` to the commit message. The DCO app checks
every pull request for it. There is no separate contributor agreement.

## Code of conduct

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).
