# Plenipo verifier service

The Plenipo gateway as a standalone service, for relying parties that do not run Node: a reverse proxy that
sits in front of an HTTP API, verifies the `Plenipo-Chain` and `Plenipo-Invocation` headers of each request
against the route it matches, forwards allowed requests to the API and settles the spending reservation from
its answer (`docs/integration.md`, section 3). It is configured from one JSON file, with secrets from the
environment.

```sh
docker build -f server/Dockerfile -t plenipo-verifier .
docker run -p 8080:8080 -p 9090:9090 \
  -v $PWD/config.json:/etc/plenipo/config.json:ro \
  -v $PWD/pid-provider-cas.pem:/etc/plenipo/pid-provider-cas.pem:ro \
  -e PLENIPO_STORE_URL=postgres://plenipo:…@db/plenipo \
  plenipo-verifier
```

Port 8080 is the API, port 9090 the admin listener: `/healthz` (the process is up), `/readyz` (the store
answers; 503 while shutting down) and `/metrics` (Prometheus). Keep 9090 off the public network.

## Configuration

`examples/config.json` is a starting point. Unknown members are refused, so a typo does not silently turn a
check off.

| Member | Default | Meaning |
| --- | --- | --- |
| `upstream` | required | The API that allowed requests are forwarded to. |
| `audience` | required | The public origin agents sign their invocations for. |
| `trust.issuers` | | PID providers trusted by key: `{ iss, jwk, withoutStatusList? }`. |
| `trust.anchorsFile` | | PEM bundle of the CAs on the PID provider trusted lists. One of the two is required. |
| `trust.pidProvidersWithoutStatus` | `[]` | x5c-trusted providers whose PIDs carry no status entry. |
| `acceptedRootAudiences` | `[]` | Client identifiers of the agent platforms whose roots are accepted. |
| `stores.kind` | `memory` | `memory`, `postgres` or `redis`. |
| `stores.url` | `env:PLENIPO_STORE_URL` | Connection URL; `env:NAME` reads a variable. |
| `stores.prefix` | | Table prefix (Postgres) or key prefix (Redis). |
| `stores.singleInstance` | `false` | Memory stores only: the service is one process for its whole life. |
| `strict` | `true` | Strict mode for payments (spec 6.1). |
| `requireIdempotency` | `false` | Refuse payments without an idempotency key. |
| `duplicateWindowSeconds` | `86400` | Refuse the same payment twice within this window; `0` turns it off. |
| `certificateRevocation` | `hard-fail` | Revocation check of PID provider certificates: `hard-fail`, `soft-fail`, `off`. |
| `pidStatus` | `check` | `skip` only for offline tests. |
| `production` | `true` unless memory | Refuse to start when `productionConfigProblems` finds anything. |
| `unmatched` | `deny` | What happens to a request no route matches. |
| `sweepSeconds` | `60` | How often stale reservations are counted as spent (Postgres, Redis). |
| `statusMirrors` | | Copies of status lists for when their server does not answer: `{ lists: { <list URI>: [<mirror URL>, …] }, original?, maxCopyAgeSeconds? }`, as `mirroredStatusFetcher` in the library. |
| `listen`, `admin` | `0.0.0.0:8080`, `0.0.0.0:9090` | Listeners. |
| `receipts` | | Decision receipts (experimental): `{ verifierId, key \| keyFile, principalSecret?, deny?, denyPerMinute?, counterparty? }`. See below. |
| `routes` | required | See below. |

A route names the method, the path (`:name` parameters) and the concrete action, and says where the request
carries the payee and the amount. Both must be stated, as `null` when the route has none, so that a payment
route cannot be added without them:

```json
{
  "method": "POST",
  "path": "/accounts/:account/payments",
  "action": "payments.transfer",
  "counterparty": { "json": "/payee/host" },
  "amount": { "value": { "json": "/amount/minor" }, "currency": { "json": "/amount/currency" } },
  "account": { "json": "/payee/iban" },
  "maxStatusAgeSeconds": 30
}
```

A value comes from `{ "json": "<JSON pointer into the body>" }`, `{ "param": "<path parameter>" }`,
`{ "query": "<parameter>" }`, `{ "header": "<name>" }` or `{ "const": … }`. Amounts are integers in minor
units. A value the request does not carry, or carries twice in the query string, makes the request refused:
an agent could otherwise sign one payee and send another. The invocation's arguments cover method, path,
query, media type and body by default.

### Decision receipts (experimental)

With `receipts` the service signs each decision and returns it in `Plenipo-Receipt`, with the disclosures of the
salted payee in `Plenipo-Receipt-Disclosures` and, for an allowed request, the outcome in
`Plenipo-Outcome-Receipt`. Anyone can check them offline with `verifyDecisionReceipt` and
`verifyOutcomeReceipt` from `plenipo/experimental` (`docs/receipts.md`).

```json
"receipts": { "verifierId": "https://verifier.bank.example", "key": "env:PLENIPO_RECEIPT_KEY" }
```

`key` (here from the environment) or `keyFile` is a P-256 private JWK. A key in a KMS or behind PKCS#11 is passed in
code as the `receiptSigner` option of `startService`, from `plenipo-aws-kms` or `plenipo-pkcs11`. The admin listener
publishes the public key at `/receipt-keys` as `{ trustedVerifiers: [{ iss, jwk }] }`, what a verifier of receipts
trusts. A refusal gets a receipt once its invocation was verified, at most `denyPerMinute` (default 30) per root mandate;
`deny: false` keeps them to allowed requests. `counterparty: "value"` puts the payee in clear instead of a salted
digest. `principalSecret` (for example `env:PLENIPO_RECEIPT_PRINCIPAL_SECRET`, at least 16 bytes, kept like the key)
adds a pseudonym of the person that only this service can link to its customers; without it receipts name nobody.
A receipt that cannot be signed within two seconds is logged and left out: it never fails or holds the request.

## Operations

Allowed requests are forwarded with the Plenipo headers removed. A 2xx answer commits the reservation, a 4xx
releases it, anything else (5xx, timeout after 30 s, connection error) leaves it pending: the money may have
moved. The sweep then counts it as spent and puts it on the ledger's work list for reconciliation
(`docs/stores.md`); `plenipo_reservations_swept_total` says when that happens. The API can state the outcome
explicitly with the `Plenipo-Outcome` response header.

Logs are one JSON object per line: every decision with method, path and deny code, store and upstream errors.
Metrics: `plenipo_decisions_total{decision,code,route}`, `plenipo_settlements_total{outcome}`,
`plenipo_errors_total{phase}`, `plenipo_reservations_swept_total`, `plenipo_uptime_seconds`.

Not covered yet: a verify-only endpoint for an API gateway that calls out for authorization
(`ext_authz` style), the audit log, and OAuth or mTLS between the service and the API.

## Development

```sh
cd server
npm ci
npm test        # builds the library, then runs test/*.e2e.ts
```

With `PLENIPO_TEST_PG_URL` and `PLENIPO_TEST_REDIS_URL` set, the store tests run against Postgres and Redis.
