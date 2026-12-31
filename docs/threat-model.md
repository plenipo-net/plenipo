# Threat model: the payment moment

Status: December 2026, library 0.18.0, with the payment safeguards of #83, the profile 0.3 draft members `accounts`, `limits.max_operations`, `limits.confirm_above`, the limits per period and `catalog`, and decision receipts (experimental, T17). This document lists what can go
wrong when an agent pays under a Plenipo mandate, what stops it, and what is left to the relying party. The
verification rules are in [spec.md](spec.md), their reasons in [design.md](design.md).

## Assets and actors

- **The person**: approves a mandate in an EUDI Wallet; wants exactly the payments they meant.
- **The agent** (and sub-agents): holds a P-256 key named in its mandate; may be wrong, fooled by injected
  instructions in what it reads, or compromised.
- **The agent platform**: obtains the wallet approval and keeps the chain; may be compromised.
- **The relying party** (a bank, a merchant API, an MCP server): verifies and executes; its configuration
  decides much of what is enforced.
- **Anyone on the path**: may capture, replay or alter traffic.

## Threats and controls

| # | Threat | Control | Where | Residual risk |
| --- | --- | --- | --- | --- |
| T1 | Payment to a payee outside the mandate | `COUNTERPARTY_NOT_PERMITTED` on every mandate of the chain; canonical host names only | verifier | none found |
| T2 | Payment above the per-operation or total limit, or in another currency | `LIMIT_PER_OPERATION`, `LIMIT_TOTAL` (atomic reservation), `CURRENCY_MISMATCH` | verifier, ledger | refused under `strict` unless the service declares a single process; `productionConfigProblems` names it |
| T3 | The agent signs one payee or amount, the service executes another | `expected` compared with the invocation; the MCP guard and the gateway derive it from the call and bind the arguments | guard, gateway | services that call `verifyAuthorization` without `expected`: `strict` requires it |
| T4 | Replay of a captured invocation | single-use nonce, 120 s freshness, `aud`, `chain_hash` | verifier, nonce store | refused under `strict` unless the service declares a single process |
| T5 | Retry after a timeout pays twice | `idem` keys, `IDEMPOTENCY_UNRESOLVED` until reconciled, `ALREADY_EXECUTED` | verifier, idempotency store | agent without `idem`: `requireIdempotency` |
| T6 | The same bill paid twice as a new intention (agent error, lost state, injected instruction) | duplicate records by root mandate, payee, amount and arguments: `DUPLICATE_SUSPECTED`; with `similarPayments`, a payment to the same payee and account for the same amount within its window needs a wallet confirmation (`CONFIRMATION_REQUIRED`) | verifier, duplicate store, similar-payment store, wallet | without `similarPayments`, two payments that differ only in arguments; payments outside the windows; the same payment through another service; a person who confirms without reading |
| T7 | A burst of small payments under the per-operation limit | `limits.total`; `limits.max_operations` counts payments; `limits.per_day`, `per_week` and `per_month` cap the sum in a calendar period (`LIMIT_PERIOD`) | verifier, ledger | around a period boundary two caps can be spent close together: add `total` or a shorter period. The count is over the mandate's life, not per period |
| T8 | A mandate too broad for payments (no payee list, no total, wildcard payees) | `strict`: `MANDATE_TOO_BROAD` | verifier | services without `strict` |
| T9 | A payee name that reads as another (punycode homograph) | `strict` refuses `xn--` payees; wallets should show the Unicode form with a warning | verifier, wallet | services without `strict` |
| T10 | A payee host that is not the account the money reaches (a changed register, a fraudulent account) | `accounts` in the mandate: the account the service credits must be one the person approved; `payee_account` for Verification of Payee | verifier, relying party | mandates without `accounts`, where the service's own register decides |
| T11 | A sub-agent widens its authority | attenuation checked on every delegation; `ATTENUATION_VIOLATION` | verifier | none found |
| T12 | The agent edits its own mandate | the wallet signs the hash of the transaction data: `TX_DATA_MISMATCH` | verifier | none found |
| T13 | A revoked mandate or PID keeps paying | status lists; `revocationReport` lists the payments still open when the revocation lands; `maxStatusAgeSeconds` (30 s by default under `strict` on payments); optionally `statusRecheck` (a read again once `afterSpend` has been asked for since the last one) and `mandateStatusMaxSignedAgeSeconds` (mandate lists signed too long ago refused) | verifier | the cache lifetime without `strict` or a route bound; with `statusRecheck`, about `afterSpend` per currency and per checkpoint store; HTTP caches that ignore `Cache-Control`, for PID and attestation lists always, and for mandate lists without `mandateStatusMaxSignedAgeSeconds` |
| T14 | Theft of the agent key | the key signs only inside the mandate's limits; revocation | agent host | payments within the mandate until revoked: keep keys in an OS keystore or HSM, short mandates, low totals |
| T15 | Injected instructions make the agent pay an allowed payee the wrong amount | per-operation limit, duplicates; `limits.confirm_above`: above it, the person confirms each payment in the wallet for that payee, amount and agent, once (`CONFIRMATION_REQUIRED`, `CONFIRMATION_INVALID`) | verifier, wallet | below the threshold a wrong but allowed payment passes; a person who confirms without reading |
| T16 | A compromised release of the library | npm trusted publishing (OIDC) from the release workflow, actions pinned by commit, Dependabot, CodeQL | CI | maintainer account takeover: 2FA on GitHub and npm |
| T17 | A dispute over what the verifier decided (an agent, a person or a service says another decision was taken) | decision receipts (experimental): the verifier signs each ALLOW, and each DENY once its invocation was verified; the service signs its own refusals after an ALLOW (`by: service`, closed list of codes, fraud refusals as `SERVICE_REFUSED`); outcome receipts at settlement; no PID data, keyed pseudonyms and salted payees ([receipts](receipts.md)) | gateway, MCP guard, service | a receipt proves a decision, not a payment; a stolen verifier key signs false receipts until it is rotated; a caller without a fresh signed invocation gets no receipt, and refusals are bounded per root mandate |

## Configuration a payment service needs

```ts
assertProductionConfig({ ...verifyOptions, strict: true, duplicates, idempotency, ledger });
```

`productionConfigProblems` names in-memory stores on several instances, strict mode off, missing
idempotency or duplicate stores, PID status skipped, certificate revocation off, any root audience accepted
and long invocation ages. See [integration.md](integration.md#payment-safeguards).

## Tests

[`test/payment-redteam.test.ts`](../test/payment-redteam.test.ts) holds 33 attacks on the payment moment with
what the defaults do; [`test/payment-safeguards.test.ts`](../test/payment-safeguards.test.ts) shows the
safeguards stopping the ones that pass; [`test/payment-confirmation.test.ts`](../test/payment-confirmation.test.ts) covers the wallet confirmation. The sandbox scenarios `duplicate-bill` and `payment-confirmation` run T6 and T15 end to end.

## Not yet covered

- Verification of Payee itself stays with the relying party's PSP: the library hands it the approved holder name.
- A count of payments per period: `limits.max_operations` counts over the mandate's life, the limits per period cap amounts.
- An audit by an external security firm.
