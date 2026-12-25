# Roadmap

Plenipo is a public beta since 22 December 2026, with no external security audit yet. This is the
direction, not a commitment to dates. Phase 2b (pilot readiness) closed that day: the EUDI reference
wallet with the mandate consent screen runs as a signed Android build and as a TestFlight build on iPhone,
public since 23 December 2026 (<https://testflight.apple.com/join/5mH3BrCE>).

## Next

- Interoperability with real wallets: walt.id Wallet API 2 (October 2026) and the EUDI reference
  wallet on Android and iOS (November 2026) work; next IT-Wallet, which opened to citizens on
  23 November 2026, with the results published in [docs/interop.md](docs/interop.md). Profile
  `it-wallet-1` (1.4.7) and `it-wallet-2` (1.5.0, EUDIW path, with the library cases of the verifier
  test matrix) are the first steps ([docs/it-wallet.md](docs/it-wallet.md)); then `openid_federation`
  client identifiers, the national path with the IT-Wallet ID, and trust in Italian PID providers
  through the federation Trust Chain.
- A profile for wallets that cannot show a new transaction data type, using the OpenID4VP
  `transaction_data` mechanism they already support.
- An independent security audit of the verifier and the payment safeguards before 1.0 (issue #91). The
  safeguards themselves came from an internal red team of the moment of payment and shipped in 0.9.0 to
  0.11.0: duplicate detection, strict mode, payee accounts, a cap on payments and wallet confirmation above
  a threshold ([docs/threat-model.md](docs/threat-model.md)).

Shipped as separate packages, both contributed by @lucarocchi: `plenipo-aws-kms` 0.1.0 on npm
([aws-kms/](aws-kms/README.md)), a signer whose private key stays in AWS KMS (#38), and `plenipo-pkcs11`
0.1.0 on npm ([pkcs11/](pkcs11/README.md)), a signer whose private key stays in an HSM or token reached
through PKCS#11 (#39), tested against SoftHSM2 and not yet on a hardware HSM. Both sign delegations,
invocations, request objects, status lists and audit log records.

Shipped in 0.18.0: decision receipts of format 0.2, which say who decided (the verifier, or the service
after the verifier allowed, with a closed list of codes and fraud refusals as `SERVICE_REFUSED`) and how a
payment above a threshold was confirmed (in the wallet, or by the service's strong customer authentication).

Shipped in 0.17.0: decision receipts, signed by the verifier and checked offline (experimental, outside the
scope of the audit in #91), with `verify_receipt` in the Python package 0.2.0; 32 test vectors of several steps
that share their stores; and formal models of the spending ledger and of attenuation in Alloy 6.

Shipped in 0.16.0: catalogs of delegable permissions and customer profiles, signed by the relying party,
with root mandates that name the version and profile they were built under (spec section 2.5); wallet errors
posted unencrypted are reported with their code; and where the IT-Wallet proposal
italia/eid-wallet-it-docs#1278 stands after the maintainers' review.

Shipped on 25 December 2026: the agent package for Java, `net.plenipo:plenipo` 0.2.2 on Maven Central
([java/](java/README.md)), at parity with the Python package 0.2.2 and kept aligned with it.

Shipped in Java 0.3.0 on 25 December 2026: a verifier in Java (`net.plenipo.verifier`), passing all 63 test vectors
and matched against the TypeScript library on altered vectors on every commit.

Shipped in 0.15.0: limits per calendar day, week and month (`limits.per_day`, `per_week`, `per_month`), and
delegation links that follow the OAuth working group draft of Delegate SD-JWT.

Shipped in 0.14.0: the agent package for Python, `plenipo` 0.1.0 on PyPI ([python/](python/README.md)),
with keys, the mandate chain, delegation, signed invocations and the HTTP and MCP bindings, contributed by
@lucarocchi (#40); and mirror copies of status lists held to an age (#122).

Shipped in 0.13.0: mandate requests over the W3C Digital Credentials API, so a web page or an Android app
hands the request to the wallet without a QR code, contributed by @lucarocchi (#117), and status lists read
from mirrors (#122).

Shipped in 0.12.0: the verifier as a service ([server/](server/README.md), a container image with
configuration, health checks and metrics) and a conformance runner for the test vectors
([conformance/](conformance/README.md)).

## Later

- A stable 1.0 API and profile, with a conformance suite that other implementations can run.
- A verifier in .NET, for services that cannot put Node in front of their API: the checks of section 6 of the
  [spec](docs/spec.md), with storage interfaces like the TypeScript ones, held to the test vectors by the
  [conformance runner](conformance/README.md), as the Java verifier already is. The TypeScript library stays the
  reference. Until then, [`server/`](server/README.md) puts the verifier in front of an API in any language.
- In the Java verifier, what the first version leaves out: PID providers trusted through an X.509 chain, strict
  mode, cached and mirrored status lists, TS12 roots, legal persons, Delegate SD-JWT links, signed receipts.
- Following TS12 and a European representation attestation as they settle, and moving those
  extensions out of `plenipo/experimental` when they do.
- Zero-knowledge predicates on the PID.

Proposals are welcome as issues.
