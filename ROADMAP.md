# Roadmap

Plenipo is experimental. This is the direction, not a commitment to dates.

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
- A key management adapter for PKCS#11, for keys held in an HSM (issue #39).
- An independent security audit of the verifier and the payment safeguards before 1.0 (issue #91). The
  safeguards themselves came from an internal red team of the moment of payment and shipped in 0.9.0 to
  0.11.0: duplicate detection, strict mode, payee accounts, a cap on payments and wallet confirmation above
  a threshold ([docs/threat-model.md](docs/threat-model.md)).

Shipped as a separate package: `plenipo-aws-kms` 0.1.0 on npm ([aws-kms/](aws-kms/README.md)), a signer
whose private key stays in AWS KMS, for delegations, invocations, request objects, status lists and audit
log records, contributed by @lucarocchi (#38).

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
- A verifier SDK for Java.
- Following TS12 and a European representation attestation as they settle, and moving those
  extensions out of `plenipo/experimental` when they do.
- Zero-knowledge predicates on the PID.

Proposals are welcome as issues.
