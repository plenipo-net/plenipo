# Plenipo

[![CI](https://github.com/plenipo-net/plenipo/actions/workflows/ci.yml/badge.svg)](https://github.com/plenipo-net/plenipo/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/plenipo)](https://www.npmjs.com/package/plenipo)
[![PyPI](https://img.shields.io/pypi/v/plenipo)](https://pypi.org/project/plenipo/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

**Mandates, not full powers.** Plenipo lets a person authorise an AI agent from their
European Digital Identity Wallet, and lets any service check that authority before the
agent acts.

A plenipotentiary is an envoy who acts for someone and presents credentials to prove it.
Plenipo gives AI agents the same thing, with one difference: the powers are never full.
Every mandate has a scope, limits and an expiry, every sub-delegation can only narrow it,
and the person can revoke it at any time.

> Status: 0.18.0, public beta, with no external security audit yet (#91). The cryptography is real; the banks in the examples and the sandbox
> are test doubles. The public sandbox accepts PIDs from the EU test issuer and has been run end to end
> with walt.id Wallet API 2 and with Plenipo builds of the EUDI reference wallet on Android and iOS
> ([docs/interop.md](docs/interop.md)); a signed Android build and a public TestFlight beta for iPhone
> (<https://testflight.apple.com/join/5mH3BrCE>) are available to try on a phone (<https://plenipo.net/try>).
> Since 0.9 the library has optional payment-time protections (duplicate
> bills, strict mode, payment count, payee accounts, confirmation in the wallet above an amount), and
> since 0.12 the verifier also runs as a service in front of an existing API (`server/`); since 0.13 a web page
> or an Android app can hand a mandate request to the wallet over the Digital Credentials API; since 0.14 an
> agent written in Python holds its mandate and signs invocations with the `plenipo` package on PyPI
> ([python/](python/README.md)), and an agent written in Java does the same with the package in
> [java/](java/README.md), on Maven Central since 25 December 2026, which also carries a first verifier for
> services written in Java, held to the same test vectors as the TypeScript one. The code went
> through security reviews by independent AI review agents at every release and an internal red team of
> the moment of payment, and their findings are fixed (see [CHANGELOG.md](CHANGELOG.md)); it has not yet
> been audited by an external security firm (#91). Do not use it to protect real money or real data yet.

## Why Plenipo

The EU Digital Identity (EUDI) Wallet is the state-recognised identity that every EU
Member State must offer its citizens under eIDAS 2. It lets a person prove who they are
online with the strength of an ID card at a counter, disclose only the data a service
needs, and approve a specific piece of content, such as a payment, with that identity.

The wallet assumes the person is present. AI agents act when the person is not, and
today they do it with passwords, API keys or saved cards: full powers, with no limits,
no expiry, and no way for a service to know who authorised them. Plenipo lets a person
approve a mandate in their EUDI Wallet once (allowed actions and counterparties,
spending limits, expiry), lets the agent attach proof of that approval to every
request, and lets any service verify it before acting. Sub-delegation can only narrow
a mandate, and the person can revoke it at any time.

## How it works

```
 Person's EUDI Wallet                Agent                    Sub-agent             Service (MCP tool)
 ────────────────────                ─────                    ─────────             ──────────────────
 approves the mandate  ──root──▶  holds mandate  ──delegates──▶  narrower mandate
 (PID + key binding over                                         signs invocation ──▶  verifies chain,
  the mandate hash)                                                                    limits, revocation
                                                                                       ALLOW / DENY
```

1. **Root.** The agent platform asks the wallet for a PID presentation with the mandate as
   OpenID4VP transaction data. The wallet shows the mandate; on approval its key binding
   JWT carries the hash of exactly that mandate. Experimental extensions let the mandate travel
   as the TS12 `urn:eudi:sca:emandate:1` type that certified EUDI wallets render, and let a
   representative give a mandate on behalf of a company within the powers of their role.
2. **Delegation.** An agent can pass a narrower mandate to a sub-agent, signed with its own
   key. The verifier enforces that actions, counterparties, limits, validity and depth only
   shrink.
3. **Invocation.** The acting agent signs what it is about to do: action, counterparty,
   amount, audience, nonce and a hash of the call arguments.
4. **Verification.** The service gets ALLOW or DENY with a machine-readable code, the full
   path of authority and only the PID claims the person chose to disclose.

The wire formats and verification rules are specified in [docs/spec.md](docs/spec.md), with
[test vectors](test-vectors/plenipo-0.2.json) for other implementations. The reasons behind them are
in [docs/design.md](docs/design.md).

## Install

```bash
npm install plenipo
```

[plenipo on npm](https://www.npmjs.com/package/plenipo).

Node 22 or later. ES modules only.

## Try it

From a clone of this repository:

```bash
npm ci
npm test                   # forged delegations, x5c, CRL/OCSP, status lists, OpenID4VP, TS12, shared stores, test vectors
                           # (Postgres and Redis tests run when the servers are available, and skip otherwise)
npm run demo               # OpenID4VP approval, agent, sub-agent, a rail operator's MCP server
npm run example:gateway    # a bank's HTTP API behind the Plenipo gateway

cd sandbox && docker compose up --build   # a bank, a wallet, an agent platform and a live dashboard
```

The [sandbox](sandbox/README.md) also runs with Node, has 25 scripted scenarios and an MCP bridge
that lets Claude Desktop or Claude Code act as the agent. More in [examples/](examples/README.md).

The demo prints:

```
Booking bot: Roma-Milano 18 Oct, 89.00 euro
  rail.example: ALLOW, acting for Mario Rossi, chain depth 1
Booking bot: Milano-Roma 20 Oct, first class, 120.00 euro
  rail.example: DENY LIMIT_PER_OPERATION, amount 12000 exceeds 10000 on mandate 1
...
The person revokes the mandate; the platform flips its entry in the status list.
  rail.example: DENY REVOKED, mandate 0 is revoked in its status list
```

## Use it

```ts
import { createMandate, delegateMandate, createInvocation, verifyAuthorization, generateAgentKey } from 'plenipo';

const agent = await generateAgentKey();
const mandate = createMandate({
  agentJwk: agent.publicJwk,
  actions: ['travel.*'],
  counterparties: ['*.rail.example'],
  limits: { currency: 'EUR', per_operation: 15000, total: 30000 },
  ttlSeconds: 7 * 24 * 3600,
  maxDepth: 1,
});

// The wallet approves `encodeMandateTransactionData(mandate)` and returns the root.
const chain = { root, delegations: [] };

const invocation = await createInvocation(agent.privateKey, {
  chain,                        // the invocation signs the hash of the chain it is presented with
  mandateId: mandate.id, action: 'travel.book', counterparty: 'www.rail.example',
  amount: { value: 8900, currency: 'EUR' }, aud: 'mcp://rail.example',
});

const decision = await verifyAuthorization(chain, invocation, {
  trustAnchors,                 // CA certificates from the PID provider trusted lists
  mandateStatusTrust,           // who signs the mandate status lists
  audience: 'mcp://rail.example',
  nonces,                       // single-use nonce store, mandatory
  ledger,                       // atomic spending reservations, needed for totals and limits per period
  expected: { action: 'travel.book', counterparty: 'www.rail.example', amount: { value: 8900, currency: 'EUR' } },
});
// On ALLOW, commit decision.reservation after acting, or release it if you do not act.
```

To get the root from a real wallet, `createMandateRequest` builds the OpenID4VP request
(DCQL for the PID, the mandate as transaction data, encrypted response) and
`handleMandateResponse` turns the wallet's answer into the root. See
[docs/interop.md](docs/interop.md) for what wallets need to support.

On an MCP server, wrap a tool with `guardTool` from `plenipo/mcp`. The client sends the chain
and the invocation in the request `_meta` under `plenipo/authorization`. The guard must say how
it reads the counterparty and the amount from the tool arguments, or pass `null` when the tool
has none; it never trusts what the agent declares on its own:

```ts
const bookTrain = guardTool<{ route: string; price_cents: number }>(handler, {
  action: 'travel.book',
  counterparty: () => 'www.rail.example',
  amount: (a) => ({ value: a.price_cents, currency: 'EUR' }),
  trustAnchors, audience: 'mcp://rail.example', nonces, ledger,
});
```

## What is in the box

| Area | Module | Docs |
| --- | --- | --- |
| Mandates, delegation, invocations, verification | `plenipo` | [spec](docs/spec.md), [design](docs/design.md) |
| Wallet leg: OpenID4VP | `plenipo` | [interop](docs/interop.md) |
| Experimental: Delegate SD-JWT links, TS12 e-mandate roots, legal persons and roles, decision receipts | `plenipo/experimental` | [delegation](docs/delegation.md), [root](docs/root.md), [receipts](docs/receipts.md) |
| Trust: x5c chains, EU Lists of Trusted Entities (ETSI TS 119 602), CRL and OCSP | `plenipo` | [trust](docs/trust.md) |
| Keys in a KMS or HSM (`ExternalSigner`); AWS KMS and PKCS#11 adapters | `plenipo`, `aws-kms/`, `pkcs11/` | [integration](docs/integration.md) section 9 |
| Shared stores on Postgres and Redis: ledger, nonces, idempotency keys, sessions, revocation | `plenipo` | [stores](docs/stores.md) |
| Idempotent retries: one signed key per intention, at most one attempt runs | `plenipo` | [spec](docs/spec.md), [integration](docs/integration.md) |
| Payment safeguards: duplicate detection, strict mode for calls that move money, payee accounts (IBAN) with Verification of Payee, a cap on the number of payments, wallet confirmation above a threshold | `plenipo` | [spec](docs/spec.md) section 6, [integration](docs/integration.md), [threat model](docs/threat-model.md) |
| Bank integration: HTTP gateway, problem+json errors, status list service, audit log, OPA and Cedar export | `plenipo` | [integration](docs/integration.md) |
| MCP guard | `plenipo/mcp` | [design](docs/design.md) |
| Test PID provider, wallet and CA (development only) | `plenipo/testing` | [examples](examples/README.md) |
| Sandbox and walt.id setup | `sandbox/` | [sandbox](docs/sandbox.md), [sandbox/README](sandbox/README.md) |

## Where it sits

| Project | What it does | Difference |
| --- | --- | --- |
| IETF Delegate SD-JWT (OAuth working group draft) | delegation chains for SD-JWT | no attenuation, revocation or required expiry; Plenipo enforces all three |
| Mastercard Verifiable Intent | layered SD-JWT mandates for commerce | anchored to card issuers; Plenipo is anchored to the EUDI Wallet PID |
| KYA Brasil | agent mandates signed with ICP-Brasil certificates | same idea on Brazil's PKI; Plenipo targets eIDAS 2 |
| Wallet4Agent (Talao) | identity and credential wallet for agents | gives agents a wallet; Plenipo gives people a way to authorise agents |

Plenipo aims to stay compatible with these formats rather than add another one.

## Roadmap

See [ROADMAP.md](ROADMAP.md). Changes by version are in [CHANGELOG.md](CHANGELOG.md).

## Limits

- Wallets so far: walt.id Wallet API 2 (server-side) and the EUDI reference wallet on Android and iOS,
  through forks that show the mandate, with test PIDs ([docs/interop.md](docs/interop.md)). IT-Wallet:
  profiles `it-wallet-1` (specification 1.4.7) and `it-wallet-2` (1.5.0, EUDIW path) are ready, not yet
  run against an Italian wallet ([docs/it-wallet.md](docs/it-wallet.md)).
- With TS12, the e-mandate is approved with a bank's SCA attestation, not the PID. Tying that
  attestation to the PID holder needs the same holder key or identity claims the bank includes;
  see [docs/root.md](docs/root.md).
- The legal-person model (role attestations from a register) is Plenipo's own, pending the
  European Business Wallet implementing acts.
- Trusted lists: only the JSON (JAdES compact) binding of ETSI TS 119 602 is verified; XML lists
  (the EU LOTL and national TSLs) are refused.
- Delegate SD-JWT follows `draft-ietf-oauth-delegate-sd-jwt-00`, the first OAuth working group version
  (October 2026), which can still change; it is experimental and off by default.
- Status lists are cached up to a bounded age, which is the revocation latency verifiers accept
  (60 s by default; calls that move money can require a fresher list with `maxStatusAgeSeconds`, or read the
  list again once a set amount has been asked for since the last read with `statusRecheck`).
- An idempotency key whose first attempt has an unknown outcome blocks retries until the service
  reconciles it; the library lists such keys but does not reconcile them with a core banking system.

## What happens when something goes wrong

Each row is checked by a test or a test vector that runs in CI. `strict` is the verifier policy for services
that move money (see [docs/integration.md](docs/integration.md)).

| What goes wrong | What happens | Checked by |
| --- | --- | --- |
| A bill tells the agent to pay someone else, and the agent obeys | The bank refuses the payee with `COUNTERPARTY_NOT_PERMITTED`; the real payment still goes through | sandbox scenario `prompt-injection` ([sandbox/src/scenarios.ts](sandbox/src/scenarios.ts)) |
| The agent pays more than one payment may, or a payee the mandate does not list | `LIMIT_PER_OPERATION`, `COUNTERPARTY_NOT_PERMITTED` | vectors `deny-per-operation`, `deny-counterparty` |
| Many payments arrive at once on one total | Only those that fit in the total pass, also across two connections to a shared store | [test/payment-redteam.test.ts](test/payment-redteam.test.ts) A8, [test/stores.test.ts](test/stores.test.ts) |
| A payment whose outcome is unknown | It stays reserved and counts against the total until the service reconciles it | vector `seq-unknown-outcome-counts` |
| The same signed call is sent again | `REPLAY`, and its amount is not counted | vector `seq-replay` |
| The agent retries after a timeout | With the same idempotency key: `ALREADY_EXECUTED` if the first attempt ran, `IDEMPOTENCY_UNRESOLVED` while its outcome is unknown | vectors `seq-idem-retry-after-execution`, `seq-idem-unknown` |
| The same payment is signed twice without a key | Under `strict`, the second is refused as `DUPLICATE_SUSPECTED` | vector `seq-duplicate-payment` |
| An amount is written as a string, negative, with a fraction of a cent or with an extra member | `MALFORMED`, and the agent libraries refuse to sign it | vectors `deny-amount-*`, [test/payment-redteam.test.ts](test/payment-redteam.test.ts) A4 |
| A sub-agent asks for more than its parent | `ATTENUATION_VIOLATION` | vectors `seq-delegation-*` |
| The person revokes the root mandate or a middle delegation | Every agent below it stops (`REVOKED`) | vectors `seq-revoked-root-stops-sub-agent`, `seq-revoked-intermediate-delegation` |
| The status list cannot be fetched | Refused with `STATUS_UNAVAILABLE`, never allowed; a retry passes once the list is back | vector `seq-status-unavailable` |
| The transaction data are changed after the person approved them | `TX_DATA_MISMATCH` | vector `seq-tampered-transaction-data` |
| A wallet confirmation above the threshold is used twice, or for another amount | `CONFIRMATION_INVALID` | vectors `seq-confirmation-once`, `seq-confirmation-other-amount` |
| A payee name uses punycode that a person may read as another name | Under `strict`, `COUNTERPARTY_NOT_PERMITTED` unless the service opts in | [test/payment-safeguards.test.ts](test/payment-safeguards.test.ts) |

The vectors are in [test-vectors/](test-vectors/). What goes through with the defaults is listed too: the rows
marked `[GAP]` in [test/payment-redteam.test.ts](test/payment-redteam.test.ts), with the options that stop them
(`strict`, `requireIdempotency`, `duplicates`, `productionConfigProblems`) tested in
[test/payment-safeguards.test.ts](test/payment-safeguards.test.ts). A retry under a new idempotency key is a new
intention and can pay again (D4): the agent must reuse the key of the first attempt. Revocation takes effect within
the status list age the verifier accepts (see Limits above). A Redis store without `appendfsync always` can lose
recent reservations after a crash ([docs/stores.md](docs/stores.md)).

## Contributing and security

Contributions are welcome: read [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md), not in public issues.

## License

Apache 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 Fabio Lalli and the Plenipo
contributors.
