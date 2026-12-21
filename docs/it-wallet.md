# IT-Wallet

Status: **in preparation**. Two profiles are implemented and tested against the test wallet in
`plenipo/testing` and in the sandbox: `it-wallet-1` for the specification 1.4.7, the version in use, and
`it-wallet-2` for the EUDIW path of version 1.5.0. Nothing has run against an Italian wallet yet.

## What changed in November 2026

The public IT-Wallet in the IO app began opening to citizens and residents on 23 November 2026,
progressively and to randomly selected users; activation needs an electronic identity card (CIE). The
AgID regulation adopted on 23 October 2026 (determination no. 164) opens registration to private wallet
providers, attestation issuers, verifiers of electronic attestations and aggregators, and sets up an
experimentation space.

In the IT-Wallet System a bank that checks a mandate is a *verifier of electronic attestations*, the
relying party of the European model. It may run the verification itself or rely on an aggregator, which
registers on its own. Either way the bank keeps its obligations as relying party.

## What the specification says, and what Plenipo does

From the IT-Wallet technical specification, version 1.4.7 (September 2026):

| Rule | Plenipo |
| --- | --- |
| Remote flow on OpenID4VP 1.0, signed request object, DCQL query | as for every wallet |
| `response_mode` `direct_post.jwt`, response encrypted with ECDH-ES on P-256 and AES-GCM | default (`encryptResponse: true`) |
| Client identifier prefixes `openid_federation` or `x509_hash` | `x509_hash` from profile `it-wallet-1`; `openid_federation` not yet |
| Relying party publishes an Entity Configuration at `/.well-known/openid-federation` and is trusted through a federation Trust Chain | not yet |
| `transaction_data` optional in the request object; for `dc+sd-jwt` its hashes go in `transaction_data_hashes` of the key binding JWT | how `plenipo_mandate` is bound already |
| PID as SD-JWT VC, type `urn:eudi:pid:it:1` in the examples | default PID type of the profile, overridable |
| Verifiers justify every attribute they request | `MandateRequest.disclosure`, with `requireClaimPurposes` in the profile |

One inconsistency in the specification text matters here. The Italian remote flow describes each
`transaction_data` entry as a JSON object, while OpenID4VP 1.0 (section 5.1) defines it as a base64url
string encoding a JSON object, and says the key binding hash is taken over that string. Plenipo follows
OpenID4VP 1.0. The difference is reported in the specification repository
([italia/eid-wallet-it-docs#1242](https://github.com/italia/eid-wallet-it-docs/issues/1242), open in
November 2026), together with the key binding `aud`, which OpenID4VP 1.0 sets to the full client
identifier with its prefix, as Plenipo checks it. A wallet built on the current Italian text could
expect a different encoding: the first run with an Italian wallet has to check both.

The open question was whether the IT-Wallet app shows a transaction data type it does not know, such as
`plenipo_mandate`, to the person and signs it, or refuses the request. The specification says that for mdoc
credentials a wallet refuses types the issuer has not authorised; it says nothing more for SD-JWT VC.

### What the IO app does, from its source code (December 2026)

The IO app and its wallet library are open source. Read at `pagopa/io-app` commit `73308ed` (4 December
2026) and `pagopa/io-react-native-wallet` commit `71f97a6` (3 December 2026), with
`@pagopa/io-wallet-oid4vp` 1.5.8:

- A remote request reaches the app as `https://continua.io.pagopa.it/itw/auth?client_id=…&request_uri=…`
  (a link, or a QR code framed in the app), and only with the new IT-Wallet active.
- With an `openid_federation` client identifier, or one that starts with `https://`, the app builds and
  verifies a Trust Chain to the IT-Wallet trust anchor before it fetches the request object, and stops with
  "untrusted relying party" otherwise. With `x509_hash` it fetches the request object and checks its `x5c`
  against the app's own root certificate.
- The request object schema of the OpenID4VP package accepts `transaction_data`, but the wallet library maps
  the request object to `client_id`, `client_metadata`, `dcql_query`, `iss`, `nonce`, `response_mode`,
  `response_type`, `response_uri`, `state`, `trust_chain` and `x5c`: `transaction_data` is dropped.
- The key binding JWT carries `aud`, `nonce`, `sd_hash` and `iat` (`prepareVpToken`), never
  `transaction_data_hashes`.

So today the app neither shows a mandate nor refuses the request: if a relying party it trusts asked for a
PID with a `plenipo_mandate`, the person would see a plain request for their data and the response would
carry no hash of the mandate. OpenID4VP 1.0 asks a wallet to refuse a request whose transaction data type
it does not recognise; this behaviour does not. Plenipo refuses such a response with `TX_DATA_MISMATCH`
("the wallet returned no transaction_data_hashes"), so no mandate is ever taken as approved; the test
`a wallet that ignores transaction_data is refused` in `test/it-wallet-1.5.test.ts` reproduces the app's key
binding JWT. The run with the app, on 6 December 2026 with the IO app and an active IT-Wallet on an iPhone, confirmed
where it stops with a relying party outside the IT-Wallet federation and certificate root, as the sandbox
is. A `continua.io.pagopa.it/itw/auth` link to an `it-wallet-2` request of the sandbox (`x509_hash`,
`request_uri_method=post`) opened the app; the app fetched the request object by POST and showed "Questo
ente non è verificato" ("this party is not verified": IO shares data only with verified and certified
parties), then posted an `access_denied` error response with the right `state` about 100 ms after the
fetch. No consent screen, no data. A request that had expired gave "Comunicazione interrotta" (generate a
new QR code). To go further a verifier needs to be in the IT-Wallet trust framework (a Trust Chain on the
federation path, or an access certificate under the app's root on the EUDIW path), and even then the app
would not show the mandate until it supports transaction data.

## Version 1.5.0 and profile it-wallet-2

Version 1.5.0 of the specification (pre-release, November 2026) is the baseline for notifying IT-Wallet
as a European Digital Identity Wallet. It profiles the remote flow with HAIP and ETSI TS 119 472-2, and
splits trust in two paths, chosen by the client identifier prefix: `x509_hash` for the EUDIW path, where
the relying party is recognised by its access certificate (WRPAC) and registration certificate (WRPRC),
and `openid_federation` for the national path, through the federation and a registration Trust Mark. A
PID is issued only once the wallet is notified; until then national identification uses the IT-Wallet
ID (`urn:it-wallet:eid:1`) on the national path.

1.5.0 settles the encoding question above the way Plenipo already works: `transaction_data` entries are
base64url strings, `transaction_data_hashes` are computed over the exact string, and the key binding `aud`
is the client identifier with its prefix. It does not yet say what a wallet does with an SD-JWT VC
transaction data type it does not support, nor list the types a wallet supports with what it must show
([italia/eid-wallet-it-docs#1278](https://github.com/italia/eid-wallet-it-docs/issues/1278)).

### Where #1278 stands (21 December 2026)

The maintainers reviewed the proposal and split it. The protocol and consent part is in a pull request on
the `eudiw` branch,
[italia/eid-wallet-it-docs#1311](https://github.com/italia/eid-wallet-it-docs/pull/1311), under review:

- for any Credential format, the Wallet Instance rejects a request with `transaction_data` it does not
  support, and answers `invalid_transaction_data` for a type it does not recognise or an item that does not
  conform to its type, as OpenID4VP 1.0 Section 5.1 already requires;
- it displays each decoded `transaction_data` item before the User consents;
- wallet tests WP_087a, WP_087b, WP_087c and WP_088a, relying party tests RPR-121 (hashes present and
  computed over each exact string) and RPR-122 (an `invalid_transaction_data` error means the transaction is
  not authorised).

A catalogue of types, SCA Attestations and the TS12 types, the list of types a relying party may request
in its registration certificate or Trust Mark, and a type for mandates to software agents are not before
milestone 1.7.0, after the decision on adopting SCA Attestations.

Two points from the review that change how this page should be read. The TS12 e-mandate binds to an SCA
Attestation of an account or a card: that is Plenipo's default root (`emandate: { scaVcts }`), and binding
it to the PID (`emandate: { credential: 'pid' }`) is outside TS12, kept only for configurable wallets and
tests. A national type bound to the IT-Wallet ID would be a new object, an electronic attestation of
attributes, not a profile of the PID. Representation of natural persons
([#963](https://github.com/italia/eid-wallet-it-docs/issues/963),
[#825](https://github.com/italia/eid-wallet-it-docs/issues/825)) is a separate case from a mandate to an
agent.

Plenipo already behaves as the two relying party tests describe: a response without
`transaction_data_hashes`, or with a hash over anything but the exact string, is refused with
`TX_DATA_MISMATCH`, and a wallet error is reported with the code the wallet sent, also when it is posted
unencrypted to a `direct_post.jwt` request.

Profile `it-wallet-2` follows the EUDIW path. What it adds to `it-wallet-1`:

| Rule of 1.5.0 (remote flow, Request Object) | Test matrix | Plenipo |
| --- | --- | --- |
| `nonce` of at least 32 characters | RPR-93 | 43 characters, in every request (was 22) |
| `iss` equal to the prefix-qualified `client_id` | | in every signed request object |
| `client_metadata.jwks` with `kid` and `use`; `A128GCM` and `A256GCM` both listed | RPR-96, RPR-13 | both listed in every request, both accepted |
| `verifier_info` with the registrar dataset and the registration certificate (WRPRC), no `credential_ids` | RPR-120 | `verifierInfo`; the profile refuses to build a request without them |
| `trusted_authorities` of type `etsi_tl` in every DCQL query | | `trustedAuthorities`; required by the profile |
| `x5c` with the WRPAC first, without the trust anchor; `client_id` is its hash | RPR-118 | the signer you pass; `itWalletRequestProblems` checks it |
| `typ` `oauth-authz-req+jwt`, ES256, `response_mode` `direct_post.jwt`, `response_type` `vp_token`, `iat` and `exp` | RPR-88 to RPR-94 | as before |
| `request_uri_method` `post`: the request object carries the `wallet_nonce` the wallet sent | RPR-07, RPR-81, RPR-87 | `signMandateRequestObject(req, signer, { walletNonce })` |
| Invocation with `eu-eaap://` when the wallet publishes no HTTPS authorization endpoint | | `IT_WALLET_EUDIW_SCHEME` |
| Key binding: `aud` with the prefix, `nonce`, `transaction_data_hashes` over the string | RPR-101 to RPR-107 | as before |
| Identity matching: `personal_administrative_number` or `tax_id_code` first, otherwise names, date and place of birth, normalised; never a subset | RPR-115, RPR-116 | `itWalletIdentityMatch(claims)`; `IT_WALLET_PRINCIPAL_ID_CLAIMS` for `principal_id` |
| `transaction_data_hashes` present and over the exact string of each item (proposed in #1311) | RPR-121 | refused with `TX_DATA_MISMATCH` otherwise |
| `invalid_transaction_data` from the wallet: the transaction is not authorised (proposed in #1311) | RPR-122 | `ROOT_INVALID`, "the wallet returned invalid_transaction_data"; the session stays usable |

`test/it-wallet-1.5.test.ts` runs these cases, named after the Remote Credential Verifier Test Matrix
entries they cover. The entries about QR codes, user sessions, redirects and the status endpoint belong to
the platform that hosts the flow; the sandbox covers the `request_uri` POST and its JSON errors (RPR-49,
RPR-98, RPR-99) and runs the whole flow in the scenario `it-wallet-eudiw`. Against release 0.7.0 the same
checks failed on the nonce length, `iss`, the encryption values, `verifier_info` and `trusted_authorities`.

Plenipo carries the registrar dataset and the WRPRC as given. It does not validate the WRPAC against the
list of access certificate providers, nor the WRPRC: that is the wallet's side. The sandbox signs a
registration certificate with its own request key, so a wallet can read it but must not trust it.

## Using the profiles

```ts
import { createMandateRequest, handleMandateResponse } from 'plenipo';
import { itWalletRequestOptions, itWalletRequestProblems, itWalletVerifyDefaults } from 'plenipo/experimental';

const req = await createMandateRequest(
  itWalletRequestOptions({
    mandate,
    responseUri: 'https://agents.example/response',
    signer: { key: rpPrivateKey, x5c: rpCertificateChain }, // client_id = x509_hash of x5c[0]
  }),
);
itWalletRequestProblems(req.params, req.requestObject); // [] when no known rule is broken
req.disclosure; // every claim requested, with its purpose

const { root } = await handleMandateResponse(body, req.session, {
  trustedIssuers,
  sessions,
  now,
  ...itWalletVerifyDefaults(),
});
```

For the EUDIW path of 1.5.0:

```ts
import { createMandateRequest, signMandateRequestObject } from 'plenipo';
import { IT_WALLET_EUDIW_PROFILE, IT_WALLET_EUDIW_SCHEME, itWalletRequestOptions, itWalletRequestProblems } from 'plenipo/experimental';

const req = await createMandateRequest(
  itWalletRequestOptions({
    profile: IT_WALLET_EUDIW_PROFILE,
    mandate,
    responseUri: 'https://agents.example/response',
    signer: { key: wrpacPrivateKey, x5c: wrpacChainWithoutAnchor },
    verifierInfo: [
      { format: 'registrar_dataset', data: registrarDataset }, // identifier, srvDescription, registryURI, intendedUseIdentifier, purpose, policyURI
      { format: 'registration_cert', data: wrprc }, // base64url WRPRC from the registrar
    ],
    trustedAuthorities: [{ type: 'etsi_tl', values: [pidProvidersTrustedListUrl] }],
  }),
);
itWalletRequestProblems(req.params, req.requestObject, { profile: IT_WALLET_EUDIW_PROFILE }); // []
// Link: `${IT_WALLET_EUDIW_SCHEME}?client_id=...&request_uri=...&request_uri_method=post`
// When the wallet POSTs to request_uri with a wallet_nonce, answer with:
const signed = await signMandateRequestObject(req, signer, { walletNonce });
```

Defaults: claims `given_name`, `family_name` and `personal_administrative_number` (the stable identifier
used as `principal_id`), each with a stated purpose; a request that asks for a claim without a purpose is
refused. Pass `disclose`, `claimPurposes` and `pidVcts` to change them.

`x509HashClientId(certificate)` gives the `x509_hash` client identifier of any certificate, and
`createMandateRequest` refuses an `x509_hash` client identifier that does not match the signing
certificate.

## Audit log: what to keep, and for how long

A bank that checks mandates keeps two kinds of record with different rules: the exchange with the wallet,
which is a log of the IT-Wallet System, and the authorisation of a payment or a claim, which is evidence the
bank must be able to produce for years. `AuditLog` ([docs/integration.md](integration.md), section 6) writes
the second; this section says how to set it up so that it does not become a copy of the first. It is not
legal advice: agree the periods with the bank's compliance function and its data protection officer.

What chapter 15 of the specification (1.5.0, "General Log Retention Policies") asks of a relying party, and
where Plenipo stands:

| Rule | Plenipo |
| --- | --- |
| Logs of the exchanges with the wallet are kept for a limited period, at most 12 months unless a legal obligation says otherwise (chapter 15) | not written by the library: these are the logs of the platform that hosts the flow, and you set their period |
| Logs about the data received from the wallet only for as long as the service needs, at most 24 months after the service ends or the credential expires, unless a legal obligation says otherwise (15.1.4) | you prune; the rest of the chain stays verifiable with `anchor` |
| No presentation disclosure maps in the logs where they are not necessary (15.1.4) | not logged, unless you choose `evidence: 'full'`, which keeps the whole presentation |
| Integrity and immutability, protection from tampering (15, A.12.4.2) | hash chain and signatures; encryption at rest and access control are yours |
| Administrators and operators with access to the logs are themselves logged (15, A.12.4.3) | yours; status changes made through the status list service are recorded with `audit` |
| Clocks synchronised to a reliable source (A.12.4.4) | yours; `ts` is the host clock |

The two limits, 12 and 24 months, are not reconciled in the text. Where no legal obligation applies to a
record, 12 months is the safe reading.

### Configuration

```ts
import { AuditLog, JsonlFileAuditStore } from 'plenipo';

const audit = new AuditLog({
  store: new JsonlFileAuditStore('/var/log/plenipo/audit.jsonl', { fsync: true }),
  redaction: {
    principalClaims: [], // no name: the bank already knows its customer through principal_id
    evidence: 'invocation', // what the agent signed; it holds no PID claim
    principalIdClaims: ['personal_administrative_number'],
  },
  signer: { key: auditSigningKey, every: 1 }, // a key kept outside the host that writes the log
});
```

- **`principalClaims: []`.** The default keeps given name and family name. A bank that can link
  `principal_id` to its customer record does not need them in the log.
- **`evidence`.** `'invocation'` is enough to prove what the agent signed. `'none'` keeps only hashes, and then
  the bank has to keep the invocation elsewhere if it wants to show it. `'full'` stores the PID presentation
  with its disclosures: use it only with a documented legal basis, and not as a default.
- **`principal_id` is personal data.** It is a hash of the PID issuer and of the person's number, without a
  secret, so anyone who has the number can compute the hash and find the person's records; a codice fiscale
  can even be derived from a name, a sex, a date and a place of birth. It is a pseudonym, and the log needs
  the same protection as the data.
- **Amounts and payees** in the invocation say where a person spends. They are needed for the dispute; they
  are also the reason to restrict who reads the log.

### Pruning

Records past their period are removed from the start of the log, never from the middle, and with the writer
stopped: `AuditLog` assumes it is the only one to touch its store. Keep `seq` and `hash` of
the last record removed, and pass them when you verify what is left:

```ts
const result = await verifyAuditLog(remaining, { anchor: { seq: lastRemoved.seq, hash: lastRemoved.hash } });
```

A record under a legal obligation (accounting, anti-money-laundering) has its own, longer period. If only some
decisions fall under it, write them to a separate log, so that one period applies to the whole file and
pruning never has to choose between records.

### Erasure requests

The specification lets the wallet ask a relying party to erase the attributes it presented, through the
relying party's erasure endpoint. Plenipo does not implement that endpoint. With the configuration above the
audit log holds no attribute of the PID, only `principal_id`; whether a record can be kept after such a request
depends on the obligation it is kept for, and that answer belongs to the bank.

## Not yet

- `openid_federation` client identifiers and an Entity Configuration for the relying party, and with them
  the national path of 1.5.0 and the IT-Wallet ID.
- Trust in Italian PID providers through the federation Trust Chain. Today the PID provider is trusted
  as for any wallet: `trustedIssuers` or `trustAnchors`.
- A full conformance run against the Remote Credential Verifier Test Matrix: the cases that concern the
  library run in `test/it-wallet-1.5.test.ts`; those of the hosting platform (QR codes, sessions,
  redirects, status endpoint) need the platform.
- The PID is OPTIONAL in its `personal_administrative_number` under 1.5.0. When it is missing, Plenipo
  falls back to the holder key for `principal_id`; a bank that must match the person to a stored record
  should also ask for the date and place of birth and use `itWalletIdentityMatch`.
- Verification through an aggregator, where the aggregator verifies the presentation and Plenipo checks
  its binding to the mandate. Under discussion: it changes the trust model and what a relying party can
  claim.

## Sources

- Specification issues on transaction data and delegation: [#1242](https://github.com/italia/eid-wallet-it-docs/issues/1242)
  (transaction_data encoding, key binding aud), [#963](https://github.com/italia/eid-wallet-it-docs/issues/963)
  and [#825](https://github.com/italia/eid-wallet-it-docs/issues/825) (delegation, power of attorney)
- IT-Wallet technical specification: https://italia.github.io/eid-wallet-it-docs/versione-corrente/en/
  (1.4.7) and https://italia.github.io/eid-wallet-it-docs/releases/1.5.0/en/ (1.5.0: remote flow, test
  plans for remote presentation, identity matching, PID and IT-Wallet ID data models)
- Proposal on transaction data types for mandates to software agents:
  [italia/eid-wallet-it-docs#1278](https://github.com/italia/eid-wallet-it-docs/issues/1278)
- Pull request on transaction data rejection and display at consent, from the review of #1278:
  [italia/eid-wallet-it-docs#1311](https://github.com/italia/eid-wallet-it-docs/pull/1311)
- Log retention policies, specification 1.5.0, chapter 15:
  https://italia.github.io/eid-wallet-it-docs/releases/1.5.0/en/log-retention-policy.html
- AgID, regulation for registration and experimentation (23 October 2026): https://www.agid.gov.it/en/node/467
