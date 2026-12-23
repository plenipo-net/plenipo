# Decision receipts (experimental)

A decision receipt is what the verifier decided about one call of an agent, signed by the verifier. The person,
the relying party, or a third party in a dispute can check it later, offline, with the verifier's public key and
without access to the service. An outcome receipt, signed when the service settles the call, says how the action
ended as far as the service knows.

Receipts are in `plenipo/experimental`: the format is a Plenipo proposal, to be agreed with those who run payments,
and may change in a minor release. They are off unless a service turns them on.

## What a receipt proves, and what it does not

A receipt proves that the verifier holding the key decided ALLOW or DENY, with that code, for that invocation and
that chain, at that time. It does not prove that money moved: that is the outcome receipt, which states what the
service knows (`executed`, `not_executed`, `unknown`), and the payment rail's own records. A receipt is evidence of a
check, not of a payment.

## Format

A compact JWS, ES256, `typ: plenipo-receipt+jwt`:

| Member | Meaning |
| --- | --- |
| `v` | `0.2` (checkers also accept `0.1`) |
| `iss` | the verifier's identifier, matched against the trusted verifiers |
| `iat`, `jti` | when it was signed, and its id (an outcome receipt refers to it) |
| `service` | the relying party the invocation was for (`VerifyOptions.audience`) |
| `result`, `code`, `at` | `ALLOW`, or `DENY` with the deny code and the position in the chain when it applies |
| `by` | who decided: `verifier`, or `service` for a refusal by the service after the verifier allowed (0.2) |
| `invocation_hash` | SHA-256 of the invocation as presented, the same as the audit log's `invocation_hash` |
| `chain_hash`, `mandates` | the chain the invocation was signed for, and the ids of its mandates, root first |
| `action`, `amount` | what the agent asked for |
| `counterparty`, `account` | the payee and the payee account, as `{ _sd: <digest> }` (default) or `{ value }` |
| `principal` | with ALLOW, when the service has a pseudonym secret: a keyed pseudonym of the person, never the name |
| `reservation`, `operation_reservation` | with ALLOW: the ledger reservations an outcome receipt settles |
| `catalog` | with ALLOW under a catalog: the version and profile checked |
| `audit` | `{ seq, hash }` of the audit record of the decision, when the service keeps an `AuditLog` |
| `confirmed` | with ALLOW, how a payment above a threshold was confirmed: `wallet` or `sca` (0.2) |

An outcome receipt, `typ: plenipo-outcome+jwt`, holds `v`, `iss`, `iat`, `jti`, `receipt` (the `jti` of the decision
receipt) and `outcome`. A checker refuses a member it does not know, an ALLOW with a code and a DENY that names a
person or a reservation.

### Who decided, and how a payment was confirmed (0.2)

The verifier is not the only one that refuses. A service that moves money adds its own checks after the verifier
allowed: its policy, fraud prevention, the platforms it admits, a step-up of its own strong customer authentication.
Its refusal is the proof that matters most in a dispute: the bank stopped the payment, and why. A receipt of the
verifier's ALLOW followed by `not_executed` would be true and still mislead, as it reads the same as a transfer that
failed. Format 0.2 says who decided.

- `by: 'verifier'`: the verifier's decision, ALLOW or DENY, with a code of spec section 6.
- `by: 'service'`: a refusal by the service after the verifier allowed (`createServiceDenyReceipt`), always a DENY,
  with a code from a closed list. A signed proof that may reach the person and third parties carries no free text.

| Code | When |
| --- | --- |
| `POLICY_DENIED` | the service's policy refused the call (a limit, a product rule, a policy hook) |
| `PLATFORM_NOT_ADMITTED` | the agent platform is not admitted, or no longer is |
| `STEP_UP_DENIED` | the person refused the service's step-up for this payment |
| `STEP_UP_EXPIRED` | the step-up was not answered in time |
| `INVOCATION_MISMATCH` | the request does not carry what the invocation names (the gateway's route check) |
| `SERVICE_REFUSED` | any other refusal of the service, and every refusal by fraud prevention |

Fraud and anti-money-laundering refusals use `SERVICE_REFUSED`, with no score and no reason, so that a receipt
never tells the person that a suspicion was raised. A payment service provider notifies a refusal and, where it
can, its reasons, unless other law forbids it (PSD2, art. 79): that exception is the reason for the generic code.

A service refusal carries no `principal` and no reservation, like every DENY, and the service releases the
reservation of the ALLOW: the action certainly did not run. It comes after the invocation was verified, so the
same rule and the same bound per root mandate apply.

`confirmed` says how a payment above `confirm_above` or a threshold of the service was confirmed. `wallet`: the
person confirmed it in the wallet (spec section 6.2) and the verifier checked it; the receipt states it from the
decision and the issuer cannot set it. `sca`: the service says it ran its own strong customer authentication; the
receipt states it, the service's records prove it. A step-up is not a decision and has no receipt of its own: the
decision that ends it does, an ALLOW with `confirmed` or a refusal by the service.

## Privacy

- No PID data. `principal` is `HMAC-SHA-256(principalSecret, ["plenipo-receipt-principal", service, id_basis, id])`
  over `principalIdentity`, under a secret the service keeps like a signing key (at least 16 bytes). The same person
  gets the same value from that service, so it can match receipts to its customers; nobody without the secret can
  tell whose a receipt is, even knowing the person's identifier (a tax code can be derived from name and birth
  date), and two services do not give linkable values. Without a secret the receipt has no `principal`.
- The payee and the payee account are salted digests by default, as SD-JWT disclosures:
  `disclosure = base64url(JSON [salt, name, value])`, `digest = hash(disclosure)`. The service returns the
  disclosures next to the receipt, for the person and for the service's own records; whoever judges a dispute gets
  them with the receipt. A bare hash of an IBAN could be found by trying the accounts of a branch; a salted digest
  cannot. `counterparty: 'value'` puts both in clear.

## Which decisions get a receipt

Every ALLOW. A DENY only once its invocation was verified: signed by the leaf agent, for this chain and this
service, and fresh. Before that point the refusal could come from anyone, and the service answers with the code
alone, so an anonymous caller cannot make the service sign anything. The decision says so: a DENY after that point
carries `invocation`, and `receiptable(decision)` tells. Someone who captured a fresh invocation can still replay
it for a refusal receipt within its freshness window. Gateways and the MCP guard sign at most `denyPerMinute`
(default 30) refusals per root mandate, since with a KMS every signature costs: counting by root keeps an agent that
signs new sub-delegations from opening new allowances. `deny: false` keeps receipts to ALLOW. The bound lives in the
issuer: give one issuer (`createReceiptIssuer`) to every tool of a server, above all when the tools are built per
request.
Refusals of the gateway itself after an ALLOW get a receipt with `by: 'service'`: `POLICY_DENIED` from the
`policy` hook, `INVOCATION_MISMATCH` from the route check. A refusal because the audit log is unavailable gets
none: it is not a decision about the call. An issuer written for 0.17, without `forServiceDeny`, still works, and
those refusals then go out without a receipt. A receipt that cannot be signed, or not within `timeoutMs` (default 2000), is
reported and left out: it never fails or holds the call. Only the gateway and the guard write receipts: headers or
`_meta` entries of the same name set by the API or the tool are removed.

## Using it

```ts
import { createDecisionReceipt, verifyDecisionReceipt } from 'plenipo/experimental';

const { receipt, disclosures } = await createDecisionReceipt(decision, { verifierId, signer, invocation, service: audience });
const { payload, revealed } = await verifyDecisionReceipt(receipt, { trustedVerifiers: [{ iss: verifierId, jwk }], disclosures: [disclosures.counterparty] });
```

- Gateway: `createGateway({ ..., receipts: { verifierId, signer } })` returns `Plenipo-Receipt`,
  `Plenipo-Receipt-Disclosures` (comma-separated) and, in `handle`, `Plenipo-Outcome-Receipt`. With `authorize`,
  `result.receipt` holds it and `withReceiptHeaders` adds it to the service's own response.
- MCP guard: `guardTool(handler, { ..., receipts })` returns `_meta['plenipo/receipt']` with `receipt`,
  `disclosures` and, after the tool ran, `outcome`.
- Verifier service (`server/`): the `receipts` member of the configuration; the admin listener publishes the key at
  `/receipt-keys`.
- Sandbox: the bank signs its decisions (one issuer for its REST API and every MCP tool), publishes its key at `/.well-known/plenipo-receipt-keys`, and
  `/receipts/verify` checks a receipt in the browser without sending it anywhere.
- Python agents: `plenipo.verify_receipt` and `plenipo.verify_outcome_receipt` check receipts they keep.

The signer is any `SigningKey`: a WebCrypto key, or an `ExternalSigner` from `plenipo-aws-kms` or `plenipo-pkcs11`.
`test-vectors/receipts-0.2.json` holds receipts of format 0.2 with the result a checker reaches, for other
implementations; `test-vectors/receipts-0.1.json` stays as released, and a checker of 0.2 passes both.

## Not covered

- Publication and rotation of verifier keys: a service publishes its keys where people find them; a checker needs
  the key that was valid when the receipt was signed.
- Timestamps by a third party (RFC 3161) and transparency logs: `iat` is the verifier's clock.
- Signatures that resist quantum computers: ES256 like the rest of Plenipo, whose root is the wallet's ES256.
