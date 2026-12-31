# Changelog

## Unreleased

- `revocationReport(mandate, { ledger, idempotency })`: after a revocation, the reservations still open under
  the mandate (and so under its sub-agents), oldest first, with amount, payee, action and time, the total, and
  `outcome_unknown` for those counted as spent by a sweep or held by an idempotency attempt of unknown outcome.
  Read only. Ledgers record what a reservation is for (`reserve(entries, amount, meta?)`, `ReservationMeta`,
  passed by the verifier) and list open reservations with the optional `openReservations(key, currency)`: the
  in-memory, Postgres and Redis ledgers have it; a ledger without it makes the report `unavailable`. Postgres
  schema version 5: two nullable columns (`action`, `payee`) and an index, added in place on upgrade. Reservations
  made before this version carry no payee, and the Redis ledger does not list them. The Java verifier does not
  record the metadata yet.
- Similar payments (`similarPayments`, off by default, #202): a second record of each payment without the
  arguments (root mandate, action, payee, account, amount), and a wallet confirmation asked for a payment that
  matches one held within its window (`CONFIRMATION_REQUIRED`, then the confirmation of `limits.confirm_above`).
  It catches the same invoice entered twice in accounting under two numbers, which `duplicates` lets through,
  while wanted repeats pass with the person's confirmation. `decision.similar` is ended like `decision.duplicate`,
  by the gateway and the MCP guard too; `similarPaymentScope` gives the key; `strict` and
  `productionConfigProblems` report an in-memory store. In the TypeScript library and the Java verifier, where
  `Decision` gains a last component `similar`. The `server/` configuration does not expose it yet.
- Catalog entries take `confirm: "always"` (#199): every call of an action such an entry covers needs a wallet
  confirmation, whatever its amount, for actions that cannot be undone (adding a payee, changing an IBAN, closing
  an account). It applies under every root, including roots that name no catalog, and every held catalog version
  counts. Calls that move no money are confirmed with a one-time mandate that names the action, the counterparty
  and the account the service names, with no limits: `createCallConfirmation` builds it (spec section 6.2). In
  the TypeScript library and the Java verifier. Verifiers from 0.16 to 0.18 refuse a catalog that uses the new
  member, which fails safe: a bank updates its verifiers before it publishes such a catalog. The test vectors come
  with the release, since the conformance job runs them against the package on npm.
- Tests: the receipt privacy test looks for whole PID values (`1984-03-12`, the personal administrative number)
  instead of a bare `1984`, which turned up by chance in the random hashes of a receipt and failed CI on main once.
- README: a section "What happens when something goes wrong", one row per failure (an injected instruction, too
  much or the wrong payee, concurrent payments, unknown outcomes, replays, retries, duplicates, malformed amounts,
  delegations that ask for more, revocation along a chain, an unreachable status list, tampered transaction data,
  reused confirmations, punycode payees), each with its outcome and the test or vector that checks it, and the
  gaps that remain with the defaults. Documentation only.
- `toMinorUnits` (in `plenipo/experimental`) takes `{ decimalStrings: true }` to convert amounts written as decimal
  strings, such as `"12.50"` in the AP2 samples, with the same exactness as numbers: no sign, exponent, leading zeros
  or spaces, at most 32 characters, no more decimals than the currency has. Off by default, and the TS12 functions
  leave it off, since TS12 amounts are numbers. Needed for the AP2 spike (#156).
- Revocation bounded in money (`statusRecheck`, off by default): for each mandate and currency the verifier keeps
  a running total of every amount it is asked to verify, and the total at the last fresh read of the mandate's
  status list. Before a payment that would take the total past that read by more than `afterSpend`, it reads the
  list again. A revoked mandate then pays at most about `afterSpend` per currency before the revocation is seen,
  also with payments in parallel or made to fail on purpose, while small payments on a quiet mandate keep using
  the cache. Works with `maxStatusAgeSeconds`. Storage in `SpendCheckpoints` (atomic `add`, `get`, `set`), with
  `InMemorySpendCheckpoints` for one process; `strict` and `productionConfigProblems` report the in-memory store
  on a shared service. Idea from the cumulative offline amount of EMV cards.
- `mandateStatusMaxSignedAgeSeconds` (off by default), and `maxSignedAgeSeconds` in `checkStatus`: a mandate status
  list fetched now and signed longer ago is refused as `STATUS_UNAVAILABLE` and not cached, so an HTTP cache that
  serves an old copy cannot restart its age. For lists the service signs itself; PID and attestation lists are not
  affected. The Java verifier has no status list cache and reads the list on every call, so it needs neither.
- Contributing: issue forms for implementation reports and independent reviews, `REVIEWS.md` listing outside
  reviews, implementations and citations as written, and the rule that a normative change brings at least one
  vector the new rule accepts and one it refuses.
- `examples/ai-sdk-tool.ts` (`npm run example:ai-sdk`, #113): a `pay_invoice` tool of the Vercel AI SDK calls
  `verifyAuthorization` before it pays, without MCP. The chain and the invocation travel in the tool context,
  `expected` comes from the tool input, and the reservations are committed after the payment or released if it
  fails. The SDK (`ai`) is a dev dependency only; CI runs the example.
- Amounts: a member of `amount` other than `value` and `currency` is refused (`MALFORMED`), as an unknown member of
  the invocation already is. A verifier that ignored it would check one amount while another reader, taking a
  `unit` or a `scale` into account, saw another. Same rule in the Java verifier, and `createInvocation`, the Python
  `invoke` and the Java `Plenipo.invoke` refuse to sign an amount the verifier would refuse. `amountProblems` (Python
  `amount_problems`, Java `Scope.amountProblems`) is exported, with a new case in the interop corpus of both packages.
  The vector for the unknown member comes with the next release: the conformance job runs the vectors against the
  version on npm, which accepts it.
- Test vectors: ten more in profile 0.2 for the shape of amounts (eight refused as `MALFORMED`, and 1000 written
  `1000.0` and `1e3`, accepted), and two more sequence vectors for revocation along a chain: a revoked middle
  delegation, and a revoked root that stops the sub-agent. The Java verifier passes all of them, and the differential
  run against the TypeScript library grows to 2,460 altered vectors.

## Java 0.3.0 (25 December 2026)

The Java package gains a verifier for banks and services. No change to the agent side, which stays at parity with
the Python package 0.2.2, to the TypeScript library, to profile 0.3 or to what agents and wallets sign.

- Java verifier (`net.plenipo.verifier`, experimental): the checks of section 6 of the spec for services written
  in Java, in the order and with the codes of the TypeScript library. Root, delegations, invocation, scope per
  mandate, payee accounts, wallet confirmation, PID and mandate status lists, idempotency keys, duplicates, totals,
  limits per period and counts of payments with one reservation, replay. Storage interfaces like the TypeScript
  ones, with in-memory versions for tests. It passes the 16 vectors of profile 0.2, the 15 of the 0.3 draft and the
  32 sequence vectors, and CI runs it through the conformance runner (`implementations/plenipo-java.mjs`) and
  against the TypeScript library on 1,860 altered vectors (`conformance/differential-java.mjs`). Not yet: X.509
  trust for PID providers, strict mode, cached status lists, TS12 roots, legal persons, Delegate SD-JWT links,
  signed receipts.
- Java release workflow: `central-publishing-maven-plugin` 0.12.0, waiting up to an hour for the Portal. With 0.7.0
  the release of 0.2.2 was uploaded and published, then the workflow failed while waiting, on a field of the Portal
  answer it did not know.

## Agent packages: Python 0.2.2 and Java 0.2.2 (25 December 2026)

Released together, at parity: the same functions, the same tests. No change to the TypeScript library, to profile 0.3
or to what agents and wallets sign. Java goes to Maven Central once the namespace `net.plenipo` is verified
(`java/RELEASING.md`).

- Java package 0.2.2 (`java/`, `net.plenipo:plenipo` on Maven Central): the agent side in Java 17 with no
  dependency outside the JDK, at parity with the Python package. Keys and KMS or HSM adapters, the mandate chain,
  delegation, signed invocations with the HTTP and MCP bindings, and offline checks of decision and outcome receipts.
  Its tests are those of the Python package, against the same test vectors and, through the same bridge, against
  the TypeScript library. Release workflow `java-release.yml` on tags `java-v*` (`java/RELEASING.md`).
- Python package 0.2.2: the patterns of the mandate rules and the idempotency key accepted a line break at
  the end of a value (`payments.transfer\n`, `EUR\n`, an IBAN or a key ending in `\n`), which the TypeScript library
  refuses; an IBAN with a line break raised an error. A catalog URI is accepted only in the form the WHATWG parser
  writes back, as in TypeScript (no `https://host` without a path, no uppercase host, no `:443`, no `.` or `..`
  segments, no non-ASCII host). A status list URI with a port out of range is refused. An integral number written
  with a fraction (`5.0`) is an integer, as `Number.isInteger` reads it. Error messages show values as the
  TypeScript library does (`undefined`, `an array`, `true`). Canonical JSON writes an integral number above 2^53 with
  the shortest digits, as JavaScript does (`1152921504606847000` for 2^60). The interop corpus has 40 new mandates, one
  more pair and one more list of arguments for these, checked in both packages.
## 0.18.0 (23 December 2026)

Python package 0.2.1: `verify_receipt` and `verify_outcome_receipt` accept receipts of format 0.1 and 0.2.
No change to profile 0.3 or to what agents and wallets sign.

- Decision receipts, format 0.2 (experimental): a receipt says who decided. `by: 'verifier'` for the verifier's
  decision; `by: 'service'` for a refusal by the service after the verifier allowed (`createServiceDenyReceipt`,
  `ReceiptIssuer.forServiceDeny`), with a code from a closed list: `POLICY_DENIED`, `PLATFORM_NOT_ADMITTED`,
  `STEP_UP_DENIED`, `STEP_UP_EXPIRED`, `INVOCATION_MISMATCH`, `SERVICE_REFUSED`. Fraud and anti-money-laundering
  refusals use `SERVICE_REFUSED`, with no score and no reason. An ALLOW says how a payment above a threshold was
  confirmed (`confirmed: 'wallet'`, from a checked wallet confirmation, or `'sca'`, stated by the service).
  The gateway now receipts its own refusals after an ALLOW: the `policy` hook (`POLICY_DENIED`) and the route check
  (`INVOCATION_MISMATCH`). Checkers accept 0.1 and 0.2, in TypeScript and in Python; vectors in
  `test-vectors/receipts-0.2.json`, and `receipts-0.1.json` unchanged. Upgrading: a checker of 0.17 refuses a
  receipt of format 0.2.

## 0.17.0 (23 December 2026)

Python package 0.2.0: `verify_receipt` and `verify_outcome_receipt` check decision and outcome receipts offline.
No change to profile 0.3 or to what agents and wallets sign.

- Formal models in `formal/`, for reviewers and auditors: the spending ledger as a state machine in Alloy 6, with
  an inductive invariant (rows equal reservations, an action that ran is always counted, money moved stays within
  each total, a committed reservation is final, an expired one waits for reconciliation), and the attenuation rule
  over chains of up to six mandates. `formal/check.sh` runs them; the `formal` workflow runs it when a model, the
  stores or the delegation code changes. Their twins in `test/formal-properties.test.ts` run in every build:
  transitivity of `actionCovers`, `hostCovers` and `attenuationViolations`, and the in-memory and Postgres (PGlite)
  ledgers driven through random steps against the same state machine.
- Sequence vectors in `test-vectors/plenipo-0.3-sequences.json` (32 vectors, 56 steps): steps verified in order
  against the same stores, for what one call cannot show. Totals and counts of payments across calls, a payment
  released or left pending, a total shared by a delegated chain, a limit per day across midnight UTC, replay and
  stale or future invocations, idempotency keys (retry after execution, conflict, freed key, unknown outcome),
  duplicates, mandate status lists (valid, revoked, suspended, unavailable, signed by an untrusted key, revoked
  between two calls), a revoked PID, delegations that raise a limit, drop the total, outlive the parent, add a payee,
  name another parent or are not allowed, tampered transaction data, an untrusted PID provider, and a wallet
  confirmation spent once. The file carries its status lists, so no vector needs the network. The conformance runner
  runs them through `verifySequence` and reports implementations without it as skipped; spec section 10.
- Decision receipts (experimental, `plenipo/experimental`, `docs/receipts.md`): the verifier signs what it decided
  (`createDecisionReceipt`, typ `plenipo-receipt+jwt`, ES256, any `SigningKey`) and how the call ended
  (`createOutcomeReceipt`, typ `plenipo-outcome+jwt`); anyone checks them offline (`verifyDecisionReceipt`,
  `verifyOutcomeReceipt`). No PID data: with a `principalSecret` the person is a keyed pseudonym (HMAC) that only the
  service can link, without one the receipt names nobody. The payee and the payee account are salted digests with
  disclosures by default. Every ALLOW gets one, and a DENY once its invocation was verified, so
  an anonymous caller cannot make the service sign. The gateway (`receipts` option; `Plenipo-Receipt`,
  `Plenipo-Receipt-Disclosures`, `Plenipo-Outcome-Receipt`; `withReceiptHeaders`), the MCP guard
  (`_meta['plenipo/receipt']`) and the verifier service (`receipts` in the configuration, `/receipt-keys` on the admin
  listener) sign them, at most `denyPerMinute` refusals per root mandate, never wait more than `timeoutMs` for a
  signer and never fail a call when a receipt cannot be signed; receipt headers or `_meta` set by the API or the tool
  are removed. One issuer (`createReceiptIssuer`) can be shared by a gateway and every tool. The sandbox bank
  returns them on its PSD2-like API and checks them in the browser at `/receipts/verify`.
  Python package: `verify_receipt`, `verify_outcome_receipt`. Vectors in `test-vectors/receipts-0.1.json`.
- A DENY decision carries `invocation` when it came after the invocation was verified.
- Status: public beta (README, ROADMAP), with no external security audit yet. Phase 2b closed with the
  TestFlight build of the iOS test wallet.
- Sandbox: when the PID of the person who approved a mandate matches no account, the bank says which value
  differs (a birth date with day and month swapped, or a person who has no account) and how to issue the
  test PID again. The people are fictional, so their data can be named.
- Test vectors for catalogs and customer profiles in `test-vectors/plenipo-0.3.json`: a mandate within its profile,
  a catalog version or profile the verifier does not hold (`CATALOG_UNKNOWN`), a mandate above or short of its
  profile's caps (`PROFILE_EXCEEDED`), a verifier that requires a catalog, and a delegation that names one
  (`ATTENUATION_VIOLATION`). The file lists `catalogIssuers`; the conformance adapters load `verifier.catalogs`.

## 0.16.0 (21 December 2026)

Python package 0.1.2: `validate_mandate` accepts the `catalog` member on a root mandate and checks its shape, and
`delegate` refuses a child mandate that names a catalog.

- Catalogs of delegable permissions and customer profiles (profile 0.3 draft, spec section 2.5). A relying party
  signs, as a versioned document, the operations an agent may receive and the caps of each customer profile
  (`signCatalog`, typ `plenipo-catalog+jwt`, ES256) and loads the versions it accepts (`loadCatalog`). A root mandate
  names the version and profile it was built under (`catalog: { uri, hash, profile }`, `catalogReference`); the
  verifier, given `catalogs`, refuses it with `CATALOG_UNKNOWN` when it does not hold that version or profile and
  with `PROFILE_EXCEEDED` when the mandate goes beyond the profile (`profileViolations`). `requireCatalog` refuses a
  root that names none. Nothing is fetched while verifying, and a delegated mandate may not name a catalog. The
  decision carries `catalog`. `authorizationDetails` gives the RFC 9396 objects of the entries a mandate covers.
  Upgrading: a verifier of 0.15 or earlier refuses a mandate that names a catalog. `DenyCode` has two new members.
- `handleMandateResponse` reports the error code a wallet posts unencrypted to a `direct_post.jwt` request, such as
  `invalid_transaction_data` or `access_denied`, when the state is the request's: "the wallet returned …"
  (`ROOT_INVALID`) instead of `MALFORMED`. The session stays usable, as for any error response.
- IT-Wallet: `docs/it-wallet.md` records where italia/eid-wallet-it-docs#1278 stands after the maintainers' review,
  and the relying party tests RPR-121 and RPR-122 proposed in italia/eid-wallet-it-docs#1311, with test cases.
- `validateMandate` returns an error for a version, action or counterparty that is an object whose `toString` is
  not a function, such as `{"v": {"toString": 0}}`, instead of throwing. Verification already refused these
  mandates, with `INTERNAL` (500) instead of `MALFORMED` (400). Found by the property tests in CI.

## 0.15.0 (20 December 2026)

Limits per calendar day, week and month, and delegation links that follow the OAuth working group draft.

Upgrading: nothing changes for existing callers. A mandate with `limits.per_day`, `limits.per_week` or
`limits.per_month` is refused by a verifier of 0.14.1 or earlier, so update relying parties, and wallets that
check the mandate they show, before agent platforms issue them. `DenyCode` has a new member, `LIMIT_PERIOD`.

- Limits per period (profile 0.3 draft): `limits.per_day`, `limits.per_week` and `limits.per_month` cap the sum
  spent under a mandate, and everything delegated from it, in one calendar day, week from Monday or month, in UTC.
  They are reserved together with the totals of the chain, under one reservation, so whoever settles
  `reservation` today settles them too; no change to the stores' schema. Beyond a cap the call is refused with
  `LIMIT_PERIOD` (403), or with `LIMIT_TOTAL` when the totals alone would refuse it. Delegations keep each
  period or lower it. The TS12 description names them, the policy engine input carries them with what is left
  (`period_residual`), and the Python package validates and attenuates them. Spec section 2.4; vectors in
  `test-vectors/plenipo-0.3.json`.
- `mandateToEmandate` no longer throws on a mandate with one payee and no limit on amounts (only
  `max_operations` or `confirm_above`): the limits are shown in the purpose text.
- A representation attestation whose `powers.limits` carries a member other than `currency`, `per_operation` and
  `total` is refused (`ATTESTATION_INVALID`). It was ignored, so a role could be exceeded on a limit the register
  had stated and the verifier did not compare.
- Python package 0.1.1: the same limits, in `validate_mandate`, `create_mandate` and `delegate`.
- Sandbox: the platform, the wallet and the bridge (`per_month_eur`) take and show limits per period; scenario
  `monthly-limit`.
- Delegate SD-JWT links follow `draft-ietf-oauth-delegate-sd-jwt-00`, which the OAuth working group adopted in
  October 2026 from the individual draft. Links are now issued with `typ` `kb-sd-jwt+kb`; the earlier spelling,
  `kb+sd-jwt+kb`, is still accepted, and verifiers since the format was introduced accept both. Still
  experimental and off by default.
- PKCS#11 signer (#39): the package `plenipo-pkcs11`, in `pkcs11/`, turns a P-256 key held in an HSM or token
  reached through PKCS#11 into an `ExternalSigner` (`pkcs11Signer({ module, token, pin, keyLabel, keyId })`).
  ES256 with `CKM_ECDSA` over the digest of the signing input; the public key is read from `CKA_EC_POINT` and
  every signature is checked against it. Tested in CI on Node 22 and 24 against SoftHSM2, where a delegation
  and an invocation signed on the token are accepted by the verifier. See docs/integration.md, section 9.

## 0.14.1 (18 December 2026)

A correction to the approval time recorded for a mandate, and the AWS KMS signer, released as a separate
package.

Upgrading: a wallet answer whose key binding is dated before the request, by more than the clock skew (60
seconds by default), is now refused. Wallets with a correct clock are not affected.

- `handleMandateResponse` and `handleDcApiMandateResponse` refuse a key binding JWT whose `iat` is earlier
  than the creation of the request, beyond the clock skew. That `iat` becomes the root's `approvedAt`, so a
  wallet could otherwise record an approval time before the request existed; one in the future was
  already refused. Found while reading the verifier along the checks an external auditor proposed for #91.
- AWS KMS signer (#38): the package `plenipo-aws-kms`, in `aws-kms/`, turns a KMS key into an `ExternalSigner`
  (`awsKmsSigner({ client, keyId })`), so delegations, invocations, request objects, status lists and audit log
  records are signed by a key that never leaves KMS. ES256 with an `ECC_NIST_P256` key; the signing input
  is sent as a digest. Tested against responses recorded from AWS KMS and from an emulator, and in CI
  against a KMS emulator, where a delegation and an invocation signed in KMS are accepted by the verifier.
  See docs/integration.md, section 9.
## 0.14.0 (14 December 2026)

The agent package for Python, contributed by @lucarocchi (#40) and released on PyPI as `plenipo` 0.1.0, and
status list mirrors whose copies are held to an age (#122).

Upgrading: with status list mirrors configured, a copy older than the call's `maxStatusAgeSeconds` is no
longer accepted; set `maxCopyAgeSeconds: 'ttl'` or a number to keep accepting it. `createInvocation` now
throws on an empty or non-string `counterparty`: leave it absent when the action has none.

- Sandbox: the request path in the Digital Credentials API script of the approval page is written with
  `scriptString`, which escapes `<`, `>`, `&` and U+2028/U+2029 inside the JSON literal, so the inline script
  stays closed whatever the value holds (CodeQL `js/bad-code-sanitization`, alert 5). The id is a server UUID
  today, so nothing was exploitable.
- `createInvocation` refuses an empty or non-string `counterparty` instead of leaving it out of the invocation
  in silence; leave it absent when the action has none. The Python package does the same (#133).
- Status lists from mirrors (#122): a copy is held to an age, read from the `iat` it carries. One older than
  `maxCopyAgeSeconds` is skipped and the next source is tried, ending with the original when it is among
  the sources; the original is never held to it. By default the bound is the `maxStatusAgeSeconds` of the
  call, or else the list's own `ttl`; `'ttl'` suits issuers that sign a new list rarely, and a number sets
  it in seconds. Proposed by Alberto Viotto in the public discussion that started #122.
  Upgrading from 0.13: with mirrors configured, a copy older than the call's `maxStatusAgeSeconds` is no
  longer accepted; set `maxCopyAgeSeconds: 'ttl'` or a number to keep accepting it.
- Verifier service: `statusMirrors` in the configuration file reads status lists from mirrors, with the
  same order and copy age settings; checked at start-up.
- Python package for agents (#40), second part: `invoke` and `Agent` sign invocations under the leaf mandate,
  with `args_hash`, idempotency keys (`new_idempotency_key`) and a wallet confirmation above `confirm_above`;
  `Invocation` gives the HTTP headers and the MCP `_meta`. Its tests have the TypeScript verifier decide on
  them over both bindings, with `guardTool` for MCP. An example agent runs against the sandbox.
- Python package for agents, in `python/` (#40), first part: canonical JSON and hashes, ES256 signing
  through a `Signer` (an in-memory key, or a KMS or HSM behind a small adapter), the mandate chain with
  `chain_hash`, mandate validation, and delegation with the attenuation rules checked before signing. Its
  tests run in the conformance job against the test vectors, and against the TypeScript library built from
  the same commit: the same validation errors and hashes, and delegations signed in Python accepted by the
  verifier. Signed invocations and the HTTP and MCP bindings follow.
- `MandateRequestOptions` is now a union: `responseUri` for a QR code or link request, or `dcApi` for the
  Digital Credentials API, never both. A QR code or link request without `responseUri` fails to compile again,
  as before 0.13.0; the run-time checks are unchanged. The options common to both are
  `MandateRequestCommonOptions`, and the two ways of answering `ResponseUriTransport` and `DcApiTransport`.
  Upgrading: code that extended the `MandateRequestOptions` interface extends `MandateRequestCommonOptions`.
  Suggested in the review of #120.
- Sandbox: the platform's request page offers "Approve with a wallet on this device" over the Digital
  Credentials API where the browser supports it (Chrome on Android, or Chrome on a computer, which hands
  the request to a phone), next to the QR code. The request lists only the configured platform origin in
  `expected_origins`, has a session of its own and approves the same mandate; the sandbox bank accepts the
  `origin:<platform origin>` audience of such roots. Not offered for e-mandates and the IT-Wallet profiles.
  The request page no longer shows the QR code and wallet links once a request is approved or expired.
  Documented in `sandbox/level2/README.md`. Follow-up to #117.

## 0.13.0 (10 December 2026)

Mandate requests over the W3C Digital Credentials API, status lists read from mirrors, and request sessions
that keep their own expiry in Postgres and Redis.

Upgrading: nothing changes for QR code and link requests. A verifier with `acceptedRootAudiences` adds the
`origin:<origin>` values of the platforms whose Digital Credentials API roots it accepts. A client identifier
with the `origin:` prefix is now refused. Request sessions are written with `expiresAt`; a service on 0.12
reads them and ignores it, and refuses Digital Credentials API sessions (format 3).

- Mandate requests over the W3C Digital Credentials API (#117). `createMandateRequest({ dcApi: { origins } })`
  builds a signed `openid4vp-v1-signed` request with `response_mode` `dc_api.jwt` and `expected_origins`, and
  returns `digitalRequest` for `navigator.credentials.get` or Android Credential Manager.
  `handleDcApiMandateResponse` checks the answer and requires the key binding audience `origin:<origin>` for
  a listed origin. Signed requests, `plenipo_mandate` and encrypted responses only; the origins come from the
  platform's configuration (`dcApiOriginProblems` checks their form), and `dcApi.origin` picks one of them.
  Stored sessions of such requests use format 3, with `expiresAt` as in format 2; other sessions are still
  written as format 2. Test wallet: `respondDcApi`. Spec section 3.1. The `origin:` client identifier
  prefix, reserved for the wallet, is now refused for every request.
  Upgrading: nothing changes for QR code and link requests. A verifier with `acceptedRootAudiences` adds the
  `origin:<origin>` values of the platforms whose DC API roots it accepts.
- Status lists can be read from mirrors: `mirroredStatusFetcher` tries the original URI and the mirrors the
  relying party configures, in order, and returns the first answer that can be the list published at the
  original URI. The token is still verified as before (signature, `sub` equal to the original URI, `iat`,
  `exp`), so a mirror can make a list unavailable or stale, never valid; when every source fails the call is
  denied as before. At most four sources per list. Documented in `docs/integration.md`. Part of #122.
- Stores: request sessions kept in Postgres or Redis now keep `expiresAt`. `serializeSession` dropped it,
  so after a store round trip only `maxAgeSeconds` (default 600) applied and a shorter `lifetimeSeconds`,
  such as the one of a payment confirmation request, was not enforced. The session format stays version 2
  with an optional `expiresAt`; sessions stored before still load and keep the previous behaviour until
  they expire. Reported by @lucarocchi in #120.
- Sandbox: tester URLs for the hosted MCP gateway. A session opened on `/mcp/<token>/tester/<label>`
  carries that label in the audit log (sessions, a new "Testers" table on `/admin/mcp-audit`) and in the
  webhook messages, so the owner can tell who tried what; the label is a name, not a credential.
  `SANDBOX_AUDIT_WEBHOOK_MUTE` keeps chosen labels out of the webhook, `SANDBOX_AUDIT_WEBHOOK_EVENTS=tools`
  sends first tool calls only. A client is now announced once per day for its network (/24), not once
  per address: hosted clients such as Claude on the web connect from many addresses of their provider,
  and each new address was reported as a new client.
- Sandbox: every host of the hosted sandbox answers `robots.txt` with `Disallow: /` and sends
  `X-Robots-Tag: noindex` on every response; pages carry a description, noindex and the plenipo.net
  favicons, which the front door serves to every host without the demo login.

## 0.12.0 (6 December 2026)

The verifier as a container in front of an existing HTTP API, a runner that checks an implementation against
the test vectors, and what the IT-Wallet app does today with transaction data.

Upgrading: nothing changes in the library API. A key binding JWT without `transaction_data_hashes` is still
refused with `TX_DATA_MISMATCH`, now with a message that names the cause.

- A key binding JWT without `transaction_data_hashes` is refused with a message that says so: the wallet
  did not show the mandate and may not support transaction data. The code stays `TX_DATA_MISMATCH`.
- `docs/it-wallet.md`: what the IO app does with transaction data, from its source code (December 2026):
  it drops them and its key binding JWT carries no hashes. New test reproducing that response.
- `conformance/`: a runner that checks the test vectors against the `plenipo` package as published on npm
  (pinned) or against another implementation through a small adapter, with a JSON report; CI runs it
  against npm and against the commit (#47).
- `server/`: the verifier as a service (#37). A reverse proxy in front of an HTTP API, configured from a JSON
  file (trust, stores, routes with JSON pointers to payee and amount), with `/healthz`, `/readyz`, Prometheus
  metrics, the ledger sweep and a container image. It refuses to start when `productionConfigProblems` finds
  the configuration unsafe.
- Sandbox: when a wallet refuses a request it records the reason the wallet gives (`error_description`), and
  the feed explains a transfer the bank could not execute because it holds no account for that person.
- Sandbox: a request for a payment confirmation closes before the confirmation it asks for expires (at most
  5 minutes), and the confirmation lasts 600 seconds, so a late approval in the wallet is no longer reported
  as successful and then refused by the bank.

## 0.11.0 (5 December 2026)

Wallet confirmation above a threshold (#90): the agent pays alone up to an amount the person chose, and each
payment above it needs the person's confirmation in the wallet, for that payee, amount and agent, once.

Upgrading: nothing changes for existing callers. A mandate with `limits.confirm_above` is refused by a verifier
of 0.10.0 or earlier, so update relying parties before agent platforms issue it. `DenyCode` has two new
members, `CONFIRMATION_REQUIRED` and `CONFIRMATION_INVALID`. A service that accepts such mandates builds its
nonce retention with `nonceRetentionSeconds({ …, confirmations: true })`.

Profile 0.3 draft
- `limits.confirm_above`: a non-negative amount in minor units. Above the lowest threshold of the chain, a call
  that moves money is refused with `CONFIRMATION_REQUIRED` (403) unless it carries a confirmation; delegations
  keep the threshold or lower it, and the TS12 description names it.
- `createPaymentConfirmation`: the one-time mandate the wallet signs for one payment (one action, one payee,
  the account when the chain lists accounts, `per_operation = total = amount`, `max_operations: 1`, the leaf
  agent's key, at most `MAX_CONFIRMATION_SECONDS`, 600). `VerifyOptions.confirmation` takes the root
  authorization the wallet returned; the verifier checks it offline against the chain (same PID provider and
  person, trusted provider, accepted audience, exact match) and spends it once with the nonce store, after the
  invocation nonce. Otherwise `CONFIRMATION_INVALID` (401). The decision carries `confirmation`.
- Transport: the `Plenipo-Confirmation` header (`CONFIRMATION_HEADER`, `asConfirmation`,
  `authorizationHeaders(chain, invocation, confirmation)`), read by `createGateway` and removed before
  forwarding, and `confirmation` in the MCP `_meta`, read by `guardTool`.
- Spec section 6.2; threat model T15; integration guide.

Sandbox
- The platform takes `confirm_above` and requests confirmations (`POST /api/mandates/:id/confirmations`); the
  wallet shows the threshold and a confirmation as such; the bank reads the confirmation over MCP and REST.
- The bridge: `request_mandate` takes `confirm_above_eur`, the new tool `confirm_payment` asks for a
  confirmation, and `transfer` attaches it once the person confirmed, then forgets it.
- Scenario `payment-confirmation` (25 scenarios).
- `mandate_status` shows every limit the bank enforces: number of payments, confirmation threshold, bound
  accounts.

Documentation
- The error catalogue of the integration guide lists every deny code of 0.9.0 to 0.11.0 with its HTTP status.

## 0.10.0 (5 December 2026)

Closes the last cases of the payment red team: a count of payments, payee accounts approved by the person,
and strict mode without in-memory stores.

Upgrading: nothing changes for existing callers. A mandate with `accounts` or `limits.max_operations` is
refused by a verifier of 0.9.0 or earlier, so update relying parties before agent platforms issue them.
Services that use `strict` with in-memory stores set `strict: { singleInstance: true }` or move to shared
stores. `DenyCode` has a new member, `LIMIT_OPERATIONS`.

Profile 0.3 draft (#88, #89)
- `accounts`: the payee accounts a mandate allows, each an IBAN with its holder's name, shown in the wallet
  and in the TS12 description. On a call that moves money the relying party states the account it credits
  (`expected.account`, `guardTool({ account })`, `GatewayRoute.account`), and the verifier refuses any account
  not listed on every mandate that lists accounts (`COUNTERPARTY_NOT_PERMITTED`). The decision carries the
  approved entry as `payee_account`, for Verification of Payee. Delegations keep a subset with the same holder
  names. `normalizeIban` checks the ISO 13616 digits.
- Sandbox: the platform takes `accounts` or `payee_accounts: true`, the wallet shows the accounts, the bank
  checks the IBAN of its register, `request_mandate` takes `payee_accounts`, and scenario `payee-account`
  changes the register to redirect a payment (24 scenarios). The register IBANs now carry valid check digits.
- `limits.max_operations`: the number of payments (calls that move money) a mandate allows, whatever their
  amounts, counted on every mandate of the chain with an atomic ledger reservation in the unit `XXX`
  (`OPERATIONS_UNIT`) and refused beyond with `LIMIT_OPERATIONS` (403). Delegations keep it or lower it. The
  decision carries `operation_reservation`, settled like `reservation`; the MCP guard and the HTTP gateway do
  it. A verifier of profile 0.2 refuses a mandate that carries it.
- Sandbox: the wallet and the platform show the count, `request_mandate` takes `max_payments`, scenario
  `payment-count`.

Verification
- `strict` refuses in-memory stores (nonces, ledger, idempotency, duplicates, revocation) with
  `CONFIGURATION`, unless `StrictOptions.singleInstance` says the service is one process. With them a
  second instance, or the same one after a restart, accepts a replayed invocation or spends a total again.

## 0.9.0 (5 December 2026)

Upgrading: nothing changes for existing callers. `DenyCode` has three new members (`IDEMPOTENCY_REQUIRED`,
`DUPLICATE_SUSPECTED`, `MANDATE_TOO_BROAD`), so an exhaustive `switch` over it needs three more cases; the
duplicate scope (`duplicateScope`) is new. `cross-spawn` 7.1.2 in the development tools and the sandbox.

Payment safeguards (#83), from a red team of the payment moment: wrong payee, wrong amount, paying twice.
Every payment outside the mandate was already refused; these options close what still went through with
the defaults. All are opt-in, and what agents and wallets sign does not change.

Verification
- `duplicates`: an `IdempotencyStore` that remembers payments by root mandate, action, payee, amount and
  arguments (`duplicateScope`). An identical payment while a record is held is refused with
  `DUPLICATE_SUSPECTED`: the same bill signed twice by an agent, or retried with a new `idem`. The window is
  the store's retention; a new mandate approved by the person starts a new scope. The decision carries
  `duplicate`, ended like `idempotency`; the MCP guard and the HTTP gateway do it themselves.
- `requireIdempotency`: a call that moves money without `idem` is refused with `IDEMPOTENCY_REQUIRED`.
- `strict` (`StrictOptions`): requires a complete `expected`, and on money calls a ledger, idempotency and
  duplicate stores and `idem`; refuses chains with no payee restriction, no total or wildcard payees
  (`MANDATE_TOO_BROAD`) and punycode payees; checks status lists at most 30 s old on money calls
  (`DEFAULT_STRICT_STATUS_AGE_SECONDS`) unless `maxStatusAgeSeconds` is set.
- `productionConfigProblems` and `assertProductionConfig` name settings unsafe in production: in-memory
  stores on several instances, strict off, no idempotency or duplicate store, PID status skipped,
  certificate revocation off, any root audience accepted, long invocation ages.
- New deny codes `IDEMPOTENCY_REQUIRED` (400), `DUPLICATE_SUSPECTED` (409), `MANDATE_TOO_BROAD` (403);
  section 6.1 of the profile.

Sandbox
- The bank keeps duplicate records of payments (24 h), in memory, in the Postgres idempotency table or in
  Redis, and lists and settles those with an unknown outcome with the idempotency keys. New scenario
  `duplicate-bill` (22 in all): the same bill paid again with a new key, without a key and through the REST
  API is refused with `DUPLICATE_SUSPECTED`, debited once. The MCP bridge explains the new codes.

Docs
- `docs/threat-model.md`: the threats of the payment moment, their controls and what is left to the
  relying party.

Tests
- `test/payment-redteam.test.ts`: 33 attacks on the payment moment, with what the defaults do.
- `test/payment-safeguards.test.ts`: every safeguard, for the case it refuses and the case it allows.

## 0.8.0 (1 December 2026)

IT-Wallet specification 1.5.0, EUDIW path: profile `it-wallet-2` and a test run against the verifier test
matrix of the specification ([docs/it-wallet.md](docs/it-wallet.md)). Nothing here has run against an
Italian wallet yet.

Upgrading: request nonces are longer (43 characters), signed request objects carry `iss`, `client_metadata`
lists `A256GCM` as well as `A128GCM`, and `MandateRequest` has a new member `requestAudience`. Existing
callers need no change.

OpenID4VP
- Request nonces are 32 random bytes (43 characters), as 1.5.0 requires (RPR-93); they were 16.
- Signed request objects carry `iss` equal to the client identifier with its prefix.
- `client_metadata` lists both `A128GCM` and `A256GCM`, and `encrypted_response_alg_values_supported`
  `ECDH-ES`. Both encryptions were already accepted.
- `createMandateRequest({ trustedAuthorities })` adds DCQL `trusted_authorities` to every credential
  query; `createMandateRequest({ verifierInfo })` adds `verifier_info`, carried as given;
  `requestAudience` sets the request object `aud` (default `https://self-issued.me/v2`).
- `signMandateRequestObject(request, signer, { walletNonce })` signs the request object again with the
  `wallet_nonce` a wallet sent with `request_uri_method=post`. `MandateRequest` has a new member,
  `requestAudience`, which it needs.

Experimental (`plenipo/experimental`)
- Profile `it-wallet-2` (`IT_WALLET_EUDIW_PROFILE`): `itWalletRequestOptions({ profile: 'it-wallet-2',
  verifierInfo, trustedAuthorities })` refuses to build a request without the registrar dataset, the
  registration certificate and an `etsi_tl` trusted authority; `itWalletRequestProblems(params,
  requestObject, { profile })` checks the request object as well (iss, aud, iat, exp, x5c without the trust
  anchor, client_id as the hash of the first certificate, encryption values, key ids).
- `itWalletIdentityMatch(claims)`: the identity matching key of 1.5.0, from `personal_administrative_number`
  or `tax_id_code`, or from names, date and place of birth after normalisation; null for a subset that
  would allow a person swap. `IT_WALLET_PRINCIPAL_ID_CLAIMS` for `principal_id`.
- `IT_WALLET_EUDIW_SCHEME` (`eu-eaap://`), `IT_WALLET_PID_VCT_TRANSITIONAL` (`urn:it-wallet:pid:1`).
- `it-wallet-1` is unchanged and stays the profile for 1.4.7.

Testing
- `WalletRequestPolicy.enc` encrypts a test wallet response with `A256GCM`.

Sandbox
- Scenario `it-wallet-eudiw` (21 scenarios in all): a request under profile `it-wallet-2`, linked with
  `eu-eaap://` and `request_uri_method=post`; the wallet posts its metadata with a `wallet_nonce` and
  accepts only a request that carries it back. The registration certificate is signed by the sandbox
  itself.
- The platform answers `POST /request/:id` (OpenID4VP 1.0, 5.10), with errors in JSON (`error`,
  `error_description`); the API takes `profile: "it-wallet-2"`.

Dependencies
- `@owf/token-status-list` 0.9, `@sd-jwt/sd-jwt-vc` 0.25 and, for the tests, `@owf/eudi-lote` 0.8, whose
  APIs changed, together with the other minor and patch updates of Dependabot's group (#75).
- Status list tokens are checked as before: `typ` must be `statuslist+jwt`, `sub` must equal the URI the
  token was fetched from, and `sub`, `iat` and `exp` are required. The checks now use `zStatusListJwtHeader`
  and `verifyStatusListJwtClaims` with `requiredClaims`, and `StatusListPublisher` builds the token itself
  instead of calling the removed `createHeaderAndPayload`. A new test pins these checks.

## 0.7.0 (24 November 2026)

IT-Wallet profile, in preparation for the Italian IT-Wallet System, which opened to citizens on
23 November 2026. Nothing here has run against an Italian wallet yet ([docs/it-wallet.md](docs/it-wallet.md)).

Upgrading: `MandateRequest` has a new member `disclosure`. Nothing else changes for existing callers.

OpenID4VP
- `x509_hash` client identifiers (OpenID4VP 1.0, section 5.9.3): `x509HashClientId(certificate)`, and
  `createMandateRequest` refuses an `x509_hash` client identifier without a signer or one that does not
  match the signing certificate in `x5c`. An empty `clientId` is now refused when the request is built.
- `createMandateRequest({ pidVcts })`: the PID types the DCQL query asks for, default
  `['urn:eudi:pid:1']`.
- `MandateRequest.disclosure`: every requested claim with its purpose; `claimPurposes` states them,
  `DEFAULT_CLAIM_PURPOSES` covers the claims Plenipo relies on, and `requireClaimPurposes` refuses a
  request that asks for a claim with no stated purpose. A verifier in the IT-Wallet System must be able to
  justify every attribute it requests.

Experimental (`plenipo/experimental`)
- Profile `it-wallet-1`: `itWalletRequestOptions` (x509_hash client identifier from the signing
  certificate, encrypted response, PID type `urn:eudi:pid:it:1`, a purpose for every claim),
  `itWalletVerifyDefaults` and `itWalletRequestProblems`, which names the rules of the Italian remote flow a
  request breaks.

Sandbox
- Scenario `it-wallet` (20 scenarios in all): a request under profile `it-wallet-1`, with the
  `x509_hash` of the platform's certificate as client identifier, approved with a simulated Italian-style
  PID for a new person, Giulia Verdi; the bank allows within the mandate and refuses above it. No IT-Wallet
  app is involved.
- The platform API takes `profile: "it-wallet-1"`; requests show `profile` and `claims` (every requested
  claim with its purpose), and the `mandate_requested` event lists the claims with their purposes.
- The wallet accepts `x509_hash` client identifiers: the certificate must hash to it and chain to a
  trusted relying party CA. The PID provider issues Italian-style PIDs (`profile: "it"`).

Testing
- `createTestPidProvider(iss, { vct })` and `issuePid(…, { vct })` issue PIDs of another type; the test wallet presents the type it
  holds, and can be restricted to client identifier prefixes (`clientIdPrefixes`) and check `x509_hash`
  against the request object (`checkX509Hash`).

## 0.6.0 (15 November 2026)

First runs with the EUDI reference wallet, on Android and on iOS: mandate approved with a PID from the EU
test issuer, payments allowed and refused by the bank within it (#44).

Upgrading: a status list that cannot be trusted (origin not allowed, signer not trusted, signature,
claims or expiry) now denies with the new code `STATUS_UNTRUSTED` (HTTP 401, `status_untrusted`) instead
of `PID_REVOKED`, `REVOKED` or `ATTESTATION_REVOKED`. Those three now mean only that a verified list marks
the credential revoked or suspended. Code that matches on them for monitoring or messages should add the
new code. `MandateRequest` has a new member `expiresAt`.

Verifier
- `STATUS_UNTRUSTED` (#49): a status that cannot be determined is no longer reported as a revocation.
  The run with the EU test PIDs showed why: a valid PID whose status list the sandbox did not accept was
  reported as `PID_REVOKED`.
- `TrustConfig.statusSigners`: for a status list origin, further identities whose certificate may sign
  its lists, for a status service that distributes lists signed by their issuer (the EU revocation
  service). Opt-in per origin; chain and anchor rules unchanged.
- A URI subject alternative name with a trailing slash names a bare-origin issuer, as the certificate of
  `https://dev.issuer-backend.eudiw.dev` writes it (#50). Paths, ports, queries and fragments still never
  match.
- Errors name what was refused: the status list origin, and the names a signing certificate carries when
  it does not name the expected identity.

OpenID4VP
- `createMandateRequest({ lifetimeSeconds })`, default 600: the signed request object carries `exp`, the
  request and its session carry `expiresAt`, and `handleMandateResponse` refuses a response after it
  (#51). Before, a wallet could open a 30-minute-old request, let the person approve and only then hear
  that the relying party refused it.

Sandbox
- Requests show when they expire: on the request page ("Approve before 15:12 UTC"), as `expires_at` in the
  API, and in the answer of the MCP tool `request_mandate`; `mandate_status` says when a request expired.
  After the expiry the platform answers `request_uri` with 410.
- PID providers from ETSI TS 119 602 lists: `PLENIPO_PID_TRUSTED_LISTS` and
  `PLENIPO_PID_TRUSTED_LIST_SIGNERS`, read at start and every 12 hours, the last good reading kept when a
  list cannot be fetched. The public sandbox reads the EUDI list of test PID providers, so a PID from the
  EU test issuer can be presented from the EUDI reference wallet.
- The platform publishes the CA of its request object certificate at `/rp-ca.pem` and in `/api/info`,
  and accepts `PLATFORM_RP_KEY`, `PLATFORM_RP_CHAIN` and `WALLET_RP_ANCHORS` as PEM text, so the
  certificate can be a Fly secret that survives restarts.
- `SANDBOX_RP_DIR`: the request certificate and its CA are created on the first start and kept in that
  directory, on the Fly volume for the public sandbox, so the CA that wallet builds trust stays the same
  without handing a private key in as a secret.
- Mandate requests carry `eudi_wallet_url` (`eudi-openid4vp://authorize?...`) next to the
  `openid4vp://` link, and the request page offers a same-device link.
- The public sandbox fetches the status lists of the EU test PIDs from their hosts
  (`SANDBOX_ALLOW_PUBLIC_STATUS`, `PLENIPO_PID_LIST_STATUS_ORIGINS`), and a rejected wallet response
  shows its detail in the platform feed and log. Found in the first run with the EUDI reference wallet
  (#44).
- `PLENIPO_PID_LIST_STATUS_SIGNERS` (`origin=identity` pairs) sets `statusSigners` for the listed status
  origins; the public sandbox accepts lists from `revocation.eudiw.dev` signed by `issuer.eudiw.dev`, and
  from `dev.revocation.eudiw.dev`, where the PID of the iOS run pointed (#58).

## 0.5.1 (13 November 2026)

Security fixes from the first CodeQL scan, and dependency updates that close the open Dependabot
alerts. No change to the profile, the API or the stores.

Security
- Revocation: a PEM CRL supplied as a string in `certificateRevocation.crls` is cut out with indexOf
  instead of a lazy regex, whose time grew with the square of a malformed input (768 KB of BEGIN markers
  took about 19 s). CRLs fetched from distribution points arrive as bytes and were not affected.
- `plenipo/testing`: the test wallet builds its disclosure frame without a prototype and ignores the
  claim names `__proto__`, `constructor` and `prototype`, so a DCQL query cannot pollute
  `Object.prototype` in the process that runs it.
- `jsonMediaType` reads the charset parameter without a regex. CodeQL flagged the pattern; it was not
  slow in practice, and the new code accepts and refuses the same values.
- The repository now runs CodeQL on every pull request and on main.

Dependencies
- Hono 4.13.18 and `@hono/node-server` 2.1.8, which the MCP SDK uses under its HTTP transport
  (GHSA-jpvv-r467-5p4w, GHSA-qv5m-9pm6-hqp3 and five Hono advisories; none reachable through Plenipo's
  gateways, which route requests themselves).
- The four `@peculiar` packages to 3.x together, `@owf/token-status-list` 0.7, `@owf/eudi-lote` 0.6,
  `@sd-jwt/sd-jwt-vc` 0.24, and the minor and patch group (#26, #32).

Sandbox
- Audit log of the hosted MCP gateway: client name and version at `initialize`, every request and
  tool call with its outcome, refusals, and requests to other paths, with no secret, tool argument
  value or full address in it. Daily files on a volume on Fly.io (90 days), a token-protected page and
  JSON at `/admin/mcp-audit`, and an optional webhook for new clients and first tool calls. See
  sandbox/README.md, "Audit log of the MCP endpoint" (#27).
- The sandbox image starts as root only to hand the audit directory to the `node` user.
- `@anthropic-ai/sdk` 1.7 (#28).

## 0.5.0 (26 October 2026)

Idempotent retries and a tighter revocation bound. Both came from questions after the public launch:
what happens when an agent's host restarts in the middle of a payment, and how long a revoked mandate
can still be accepted.

Breaking
- Invocations with a member the profile does not define are refused with `MALFORMED`; until 0.4 they
  were ignored, which let a verifier silently drop a constraint it did not know. This includes standard
  JWT claims such as `exp` and `jti` that another agent library might add. The profile is now
  `plenipo-0.2` (docs/spec.md); mandates, roots and delegations are unchanged.
- `ManagedStatusList` and `StatusListPublisher` publish `ttl` 60 by default (was 300), and the status
  service's `Cache-Control` follows. Set `ttlSeconds` to keep the old value.
- Postgres schema version 4 (a new `idempotency` table). `migratePostgres` upgrades from versions 1 to 3;
  `src/stores/schema.sql` is regenerated.
- Four new `DenyCode` values: `IDEMPOTENCY_CONFLICT`, `IDEMPOTENCY_IN_PROGRESS`,
  `IDEMPOTENCY_UNRESOLVED`, `ALREADY_EXECUTED`. Code that switches over every code needs them.

Added
- Idempotency keys. `createInvocation({ …, idempotencyKey })` signs an `idem` member (requires `args`);
  every attempt of one intention carries the same key with its own nonce. With `idempotency` in the
  verify options, at most one attempt per key reaches the action: a key used for another request is
  `IDEMPOTENCY_CONFLICT`, a running attempt `IDEMPOTENCY_IN_PROGRESS`, an attempt of unknown outcome
  `IDEMPOTENCY_UNRESOLVED` until reconciled, an executed one `ALREADY_EXECUTED` with its stored result.
  Keys are scoped by audience and chain hash. A verifier without a store refuses invocations that carry
  a key (`CONFIGURATION`). The decision of an allowed attempt carries `idempotency`, which the caller ends
  with the outcome, as it settles the reservation.
- `InMemoryIdempotencyStore`, `PostgresIdempotencyStore`, `RedisIdempotencyStore`, with `claim`, `attach`,
  `finish`, `resolve` (on the attempt that holds the key), `get`, `unresolved` (and `sweep` on Postgres
  and in memory). A key held by an attempt of unknown outcome follows the reconciliation of its reservation on Postgres and Redis ledgers: committed means
  executed, released means free again.
- `guardTool` and the HTTP gateway end attempts with the same rule as reservations and keep results
  for replays (`maxReplayBytes`, default 64 KiB). A retry of an executed call gets the stored tool result
  with `_meta['plenipo/replay']` (`REPLAY_META_KEY`), or the stored HTTP response with
  `Plenipo-Replay: true` (`REPLAY_HEADER`); the tool or API does not run again. `idempotency_in_progress`
  carries `Retry-After`. `gateway.authorize(...).settle(input, { status, contentType, body })` keeps a
  response in authorize mode.
- `maxStatusAgeSeconds` in the verify options, and per route in the gateway: a cached status list older
  than that is fetched again, and the default fetcher sends `Cache-Control: max-age=<n>`. `0` fetches on
  every call. `StatusListCache.get` and `StatusFetcher` take the bound as an optional argument;
  `DEFAULT_STATUS_TTL_SECONDS` is exported.
- Test vectors (`test-vectors/plenipo-0.2.json`, renamed from `plenipo-0.1.json`): unknown invocation
  member, idempotency key without `args_hash`, idempotency key sent to a verifier without a store.
- Exports: `chainHash` from the main entry point, `idempotencyScope`, `requestFingerprint`,
  `newIdempotencyKey`, `IDEMPOTENCY_KEY_RE`, `DEFAULT_MAX_REPLAY_BYTES`, `MAX_STORED_RESULT_BYTES`,
  `MAX_REPLAY_BODY_BYTES`.

Sandbox
- The bank keeps idempotency keys for `transfer` (MCP and REST) and marks the tool `idempotent: true` in
  its binding; `GET /api/idempotency` lists payments with an unknown outcome and
  `POST /admin/idempotency/<key>/resolve` settles one.
- The MCP bridge writes each payment's idempotency key to its state file before sending it, and reuses
  it when the same call is repeated after an unknown outcome, also after a restart of the host.
- Scenarios `idempotent-retry` and `retry-after-crash` (the second is not run on request in a public
  sandbox, since it arms a bank-wide failure).
- First run with a real wallet: walt.id Wallet API 2 approved a `plenipo_mandate` over OpenID4VP and
  the sandbox bank enforced it (`sandbox/level2/README.md`). The same run passed with a TS12 e-mandate
  bound to the PID (`WALTID_EMANDATE=1`).
- `sandbox/level2/waltid`: the override for walt.id's own stack is now `waltid-stack.override.yaml`, so
  `docker compose up` in that folder no longer loads it by mistake.
- Sandbox, hosted remote MCP: with `SANDBOX_AGENT_GATEWAY=1` the bridge is also served over Streamable
  HTTP, one bridge per MCP session, so Claude can connect to the sandbox by URL. Each session has a
  demo code; the dashboard serves that session's events at `/api/demo/<code>` (JSON and SSE, readable
  from any origin) and shows it alone at `/demo/<code>`. The gateway can also run the scripted
  scenarios on request, each under its own code.
- Sandbox, after the first public demo with Claude: with `SANDBOX_ACCOUNT_SCOPE=mandate` every root
  mandate gets its own copy of the account, so visitors never find bills another visitor paid;
  `list_payees` says in words which bills are open, or that none are; the wallet and the bridge say that
  approving pays nothing; a demo code now names a mandate journey, given with the first
  `request_mandate`, and a later connection can continue it (`mandate_status` with `demo_code`);
  connections that never call a tool leave no trace; gateway limits no longer count the address of
  the MCP client's servers; the revocation answer gives the bank's real cache delay. A workflow deploys
  the sandbox to Fly.io on merge.
- Sandbox, hosting: a front door that dispatches by host name on one port (`src/front.ts`), a Fly.io
  configuration (`sandbox/deploy/fly.toml`), a daily clean restart and a play-money refill for a public
  instance. Bank payment and card events now carry the mandate id. When `SANDBOX_ADMIN_TOKEN` is set,
  posting dashboard events requires it.

Security review
- An independent review of this release (AI review agent) found two serious problems and several minor
  ones, all fixed before the release with regression tests (`test/review-0.5.test.ts`,
  `sandbox/test/bridge-retry.e2e.ts`):
  - `resolve` acted on whichever attempt held a key, so two concurrent retries following the same
    released reservation could both run, and an operator acting on an old listing could free a newer
    attempt. `resolve(key, outcome, attempt)` is now compare-and-set on the attempt.
  - The gateway read every committed response through a tee to keep it for replays; a body larger than
    `maxReplayBytes` without `Content-Length`, or a stream, made `handle()` hang, with or without
    idempotency. It now reads only keyed requests, once, and rebuilds the response for the client.
  - The bridge kept one open call, so paying another bill, or a denial before the bank looked at the key,
    lost the key of an unanswered payment. It now keeps every open call until the bank settles it.
  - `maxReplayBytes` is bounded by what a store accepts, and an attempt is recorded as executed even when
    the store refuses its result.
  - Every idempotency refusal spends the retry's nonce, so a copy of it cannot read the stored result
    later.
  - `InMemoryIdempotencyStore` sweeps expired records on its own.
  - Documented: the bound of `maxStatusAgeSeconds` holds as far as HTTP caches honour the request, and
    with keys, the action and arguments must determine the operation.
- A second round on the fixes confirmed them and found three smaller problems, also fixed
  (`test/review-0.5-round2.test.ts`, `sandbox/test/review-round2.e2e.ts`): parallel tool calls in the
  bridge could overwrite each other's open calls (state writes are now serialised), the 0.5.0-draft
  `retry` slot was migrated under a key no call computed, and a downstream body that was already read
  made the gateway's `handle()` reject instead of passing the response on.

## 0.4.1 (25 October 2026)

Documentation and release process only; the library code is unchanged from 0.4.0.
- README: new "Why Plenipo" section and a link to the npm package.
- Releases: a version tag publishes to npm through trusted publishing and creates the GitHub release
  from this file.
- Dependabot: weekly grouped updates for the library, the sandbox and GitHub Actions.

## 0.4.0 (25 October 2026, first public release)

Breaking
- Delegate SD-JWT links are refused by default. Verifiers accept them with
  `delegationFormats: ['jws', 'sd-jwt']`; without it such a link is denied with `MALFORMED`.
- TS12 e-mandate roots are refused by default with `ROOT_POLICY`. Verifiers and `handleMandateResponse`
  accept them when `emandate` is set (`emandate: {}` for e-mandates bound to the PID, with `scaTrust` and
  `scaVcts` for those bound to an SCA attestation).
- The helpers of the experimental extensions moved from `plenipo` to `plenipo/experimental`: Delegate
  SD-JWT (`delegateMandateSdJwt`, `parseDelegation`, `createDelegateTransactionData`, ...), TS12
  e-mandates (`mandateToEmandate`, `encodeEmandateTransactionData`, `emandateViolations`, ...) and
  legal persons (`createLegalMandate`, `checkRepresentation`, `representationQuery`, ...).
- Problem types are now `https://plenipo.net/problems/<code>`.
- Node 22 or later (Node 20 reached end of life).
- `@modelcontextprotocol/sdk` is no longer a runtime dependency; the npm package no longer ships `docs/`
  (they are on GitHub).

Added
- `docs/spec.md`: the Plenipo 0.1 profile, the wire formats and verification rules in normative form.
- `test-vectors/plenipo-0.1.json`: 12 interoperability vectors with the expected decisions, checked by
  the test suite and regenerated with `npm run vectors`.
- `examples/bank-gateway.ts` (`npm run example:gateway`): the HTTP gateway in front of a payments API.
- Sandbox: `docker compose up` from `sandbox/` runs it on any operating system; generic Claude Desktop
  and Claude Code bridge configuration. The payees are fictional companies on `.example` hosts.
- Property-based tests (fast-check) on the parsers of untrusted input and on verification of tampered
  chains and invocations.
- Contribution guide with DCO sign-off, security policy, code of conduct, roadmap, issue and pull
  request templates, release workflow with npm trusted publishing.

Fixed
- `hasDuplicateJsonKeys` looped forever on text with an unterminated string. The gateway only calls it
  on bodies that `JSON.parse` accepted, so it was not reachable there, but the function is exported;
  it now throws instead. Found by the new property-based tests.
- Opening the same approval link twice no longer loses an approved mandate. The second response
  used to fail with `ROOT_INVALID`, mark the request as failed and make the MCP bridge drop the
  mandate the platform had just recorded.
  - Library: a response to a request already answered fails with `REPLAY` instead of
    `ROOT_INVALID`, so a reused request is told apart from an invalid root.
  - Platform: an approved request is final. A later response gets HTTP 409 and changes nothing,
    and the request object is answered with HTTP 410 once approved.
  - Wallet: reopening a pending or approved request shows the request already received; a 409 from
    the platform is shown as "already answered, the earlier answer stands".
  - Bridge: `mandate_status` adopts a mandate the platform holds as active even when the request
    reports a later failure, provided it names the bridge's own key.
- Sandbox: new scenario `double-approval` (17 scenarios).

## 0.3.0 (19 October 2026)

Added
- TS12 alignment: mandates can be approved as `urn:eudi:sca:emandate:1` transaction data bound to
  the full mandate by hash, with checks that the mandate is never wider than what the wallet showed
  (docs/root.md).
- Legal persons: mandates on behalf of a company, approved by a representative who presents a role
  attestation; the mandate cannot exceed the role's powers, and the role is re-checked at every
  verification (experimental, docs/root.md).
- Delegate SD-JWT: delegations in the format of draft-gco-oauth-delegate-sd-jwt-00, alongside JWS,
  with identical checks (docs/delegation.md).
- Trust: EU Lists of Trusted Entities (ETSI TS 119 602, JSON/JAdES), leaf certificates as anchors,
  CRL and OCSP checking with off / soft-fail / hard-fail policies (docs/trust.md).
- `ExternalSigner`: every signature can be produced by a key in a KMS or HSM.
- Shared stores for Postgres and Redis: atomic spending ledger, nonces, OpenID4VP sessions,
  revocation registry (docs/stores.md).
- Bank integration: HTTP gateway with route mapping, RFC 9457 problem documents, status list
  service with admin API, hash-chained signed audit log, OPA and Cedar export (docs/integration.md).
- Sandbox: PID provider, wallet, agent platform, bank (MCP and REST), live dashboard, scripted and
  LLM agents, 16 scenarios, an MCP bridge for Claude Desktop and Claude Code, a Mac guide, walt.id configuration and public-host deployment files (docs/sandbox.md).

Changed
- New deny codes `STATUS_UNAVAILABLE` (a status list could not be obtained) and `INTERNAL`
  (a store or registry failed). A status list that was obtained but did not verify keeps its
  revocation code.
- A reservation is released when the nonce store fails after the amount was reserved.

Security review (19 October 2026)
- An independent review in three areas found 27 issues, 6 of them high: role limits that could be
  hidden through selective disclosure (legal persons); counterparty and amount self-declared by the
  agent when an MCP tool had no extractor; HTTP gateway releasing reservations on client disconnect or
  downstream errors; routes matched more loosely by Express than by the gateway; form-encoded bodies
  executing unsigned fields; and medium ones such as invocations not bound to their chain, payee names
  in TS12 displays not checked, principals identified by display name in policy exports.
- All are fixed with a regression test each; the reviewers' original exploits now fail against the
  code. Breaking changes that came with the fixes:
  - `createInvocation` requires the `chain`; invocations carry `chain_hash`.
  - `guardTool` requires `counterparty` and `amount` (an extractor or `null`); the handler receives the
    decision; a throwing handler leaves the reservation pending.
  - Mandates with unknown members are refused; `purpose` is limited to 500 characters without control
    characters.
  - Settlement releases a reservation only when the action certainly did not run; stale reservations
    are counted as spent by the sweep until reconciled (`reconcile`).
  - Gateway default arguments include `media_type`; JSON bodies only; Cedar types `Plenipo::Person`
    and `Plenipo::LegalPerson`.
- New: `expected.counterparty/amount = null` for operations with no counterparty or no money (reads,
  card block) under a mandate with limits; store retention checks; `Plenipo-Outcome` header.

Second review (19 October 2026)
- A second independent review of the fixes found 8 more issues, 1 high: the Node and Express adapters
  normalised paths (backslashes, dot segments) differently from Express routing. Also: a PID status
  that a non-compliant provider made disclosable could be withheld; `counterparty: null` lifted
  counterparty restrictions on money-moving calls; MCP tools returning `isError` released
  reservations; reconciliation could not correct under-counting; line separators in `purpose`.
- All fixed with regression tests; the reviewers' exploits fail against the code. Changes:
  ambiguous request targets are refused (400), GET/HEAD bodies refused, duplicate JSON keys refused;
  PID status required by default (`requirePidStatus`, per-provider opt-out); protected claims read only
  from issuer-signed plaintext; `counterparty: null` only together with `amount: null`; MCP tools state
  their outcome in `_meta['plenipo/outcome']`; late evidence of execution corrects releases (schema v3).

## 0.2.0 (19 October 2026)

PID status and mandate revocation with IETF Token Status List, PID providers trusted through X.509
chains, OpenID4VP wallet leg, two security review rounds.

## 0.1.0 (18 October 2026)

Wallet-anchored mandates, attenuating delegation, invocations, verification, spending limits, MCP
guard.
