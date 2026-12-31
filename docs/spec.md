# Plenipo profile 0.2

Status: draft, implemented by Plenipo 0.5. This document defines the wire formats and the verification
rules a conforming implementation follows, so that an agent platform, a wallet integration and a relying
party built by different people interoperate. The reasons behind the rules are in [design.md](design.md).

The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as described in RFC 2119 and RFC 8174.

## 1. Conventions

- **base64url** is the URL-safe alphabet of RFC 4648 section 5, without padding.
- **Canonical JSON** is the JSON Canonicalization Scheme of RFC 8785.
- **hash(x)** is the SHA-256 digest of the UTF-8 bytes of the string x, encoded in base64url.
- **Times** are integers in seconds since the Unix epoch.
- **Amounts** are non-negative safe integers in the ISO 4217 minor unit of their currency: hundredths
  for EUR, units for JPY, thousandths for KWD.
- **Agent keys** are P-256 keys used with ES256 (RFC 7518). Implementations MUST NOT accept other
  algorithms for delegations and invocations in this profile.

## 2. Mandate

A mandate is a JSON object. It carries no personal data of the person who grants it; payee accounts
(section 2.3) name the accounts of the payees, which the person sees and approves.

| Member | Required | Rule |
| --- | --- | --- |
| `v` | yes | The string `"0.1"`. |
| `id` | yes | A string of at least 8 characters chosen by the issuer, unique within the chain. |
| `agent.jwk` | yes | Public JWK of the agent the mandate is given to. It MUST NOT contain a private member (`d`). |
| `actions` | yes | Non-empty array of action names (2.1). |
| `counterparties` | no | Non-empty array of host patterns (2.2). Absent means any counterparty. |
| `accounts` | no | Non-empty array of at most 20 payee accounts (2.3). Absent means any account. |
| `limits` | no | `{ currency, per_operation?, total?, per_day?, per_week?, per_month?, max_operations?, confirm_above? }`: an ISO 4217 code and at least one of the others. `per_day`, `per_week` and `per_month` are non-negative integers in minor units: the most that can be spent in one calendar period (section 2.4). `max_operations` is an integer from 1 to 1,000,000: the number of calls that move money allowed under this mandate and everything delegated from it. `confirm_above` is a non-negative integer in minor units: a payment above it needs the person's confirmation in the wallet (section 6.2). |
| `nbf`, `exp` | yes | Validity window, `nbf < exp`. |
| `delegation.max_depth` | no | Integer from 0 to 5: further hops allowed below this mandate. Absent means 0. |
| `purpose` | no | Human-readable text shown to the person, at most 500 characters. |
| `status` | no | `{ status_list: { uri, idx } }`, an IETF Token Status List entry. |
| `catalog` | no | `{ uri, hash, profile }`: the catalog version and customer profile the mandate is built under (2.5). Root mandates only. |

A verifier MUST reject a mandate with members it does not know, except those defined by an extension
it implements (section 9).

### 2.1 Actions

An action is a dotted name of lowercase letters, digits, `_` and `-`, such as `payments.transfer`. In a
mandate, `x.*` covers every action below `x` and `*` covers every action. In an invocation an action
MUST be concrete: no wildcard.

### 2.2 Counterparties

A counterparty is a DNS host name. In a mandate, patterns are compared without regard to case, and
`*.example.com` covers `example.com` and any host below it. In an invocation a counterparty MUST be a
concrete lowercase host name of at most 253 characters.

### 2.3 Accounts

A payee account is `{ "iban": <IBAN>, "name": <holder> }`: an IBAN in its electronic form (uppercase, no
spaces, a valid ISO 13616 check) and the name of its holder, 1 to 140 characters with no control or format
characters. An IBAN appears once in a mandate. The wallet shows both.

The agent names a payee host; the relying party knows the account it will credit. On a call that moves money,
when a mandate of the chain lists accounts, the relying party states that account to the verifier, which
refuses the call (`COUNTERPARTY_NOT_PERMITTED`) unless it is listed on every mandate that lists accounts, or
when the relying party states none. The holder name is what the person approved: a relying party checks it
with Verification of Payee before it executes the payment.

### 2.4 Limits per period

`limits.per_day`, `limits.per_week` and `limits.per_month` cap the sum spent under the mandate, and everything
delegated from it, in one calendar period. Periods are in UTC for every verifier: a day starts at 00:00, a week
on Monday, a month on its first day. A mandate may carry any of the three, with or without `total`.

A payment counts in the period that contains the verifier's clock when it authorises the payment, not the time
the agent signed or the time the payment settles. For each mandate of the chain, a payment accepted before its
`nbf` within the clock skew (section 6, step 4) counts in the period that contains `nbf`. A payment that certainly did not run leaves that period; one
of unknown outcome stays in it. A cap holds inside each period and not across its boundary: with `per_month`
alone, a payment on the last day of a month and one on the first day of the next may each reach the cap. `total`
bounds the whole life of the mandate.

A wallet shows these limits with their period, like the others.

### 2.5 Catalogs and customer profiles

A relying party MAY publish a catalog: the operations an agent may receive from its customers and, for each
customer profile, which of them and within which caps. A catalog is a compact JWS, ES256, `typ`
`plenipo-catalog+jwt`, signed by a key the verifier trusts for the catalog URI, whose payload is
`{ iss, sub, version, iat, exp?, entries, profiles }`:

- `sub` is the catalog URI (https), the same for every version; `version` is a positive integer that grows with
  every version; after `exp`, when present, the version is not accepted;
- each entry is `{ id, action, label, moves_money, endpoints?, rar?, confirm? }`: a stable id, the action it
  grants (a pattern covers the actions below it), the words shown to people by language tag, whether it moves
  money, optionally the API endpoints and the RFC 9396 `authorization_details` object it corresponds to, and
  `confirm: "always"` for actions that cannot be undone, whose every call needs a wallet confirmation (section
  6.2); `"always"` is the only value;
- each profile is `{ id, label, entries, counterparties?, limits?, max_lifetime_seconds?, max_delegation_depth? }`.

Every object is closed: a verifier MUST refuse a catalog with members it does not know. Labels follow the rules of
`purpose`. Ids are 1 to 64 lowercase letters, digits, `_` and `-`, unique within their list, and a profile names
only entries of the same catalog.

A root mandate MAY name the catalog it is built under with `catalog: { uri, hash, profile }`, where `hash` is
hash(signed catalog) of the version. A delegated mandate MUST NOT carry `catalog`: attenuation (section 4) keeps it
inside the root. A verifier that receives a root naming a catalog MUST refuse it with `CATALOG_UNKNOWN` unless it
holds a version with that URI and hash, still valid, that has the named profile; and with `PROFILE_EXCEEDED` unless
the mandate is within the profile:

- every action of the mandate is covered by the action of an entry the profile names;
- when the profile lists `counterparties`, the mandate restricts counterparties to hosts those patterns cover;
- when the profile has `limits`, the mandate has limits in the same currency; the largest single payment the
  mandate allows is at most the profile's `per_operation`; and each other cap of the profile (`total`, `per_day`,
  `per_week`, `per_month`, `max_operations`, `confirm_above`) is present in the mandate, at most as large;
- `exp - nbf` is at most `max_lifetime_seconds`, and `delegation.max_depth` at most `max_delegation_depth`.

A verifier MUST NOT fetch a catalog while it verifies a call: it holds the versions it accepts, verified ahead of
time, and stops accepting a version by no longer holding it. A verifier MAY refuse, with `CATALOG_UNKNOWN`, a root
that names no catalog. `CATALOG_UNKNOWN` and `PROFILE_EXCEEDED` are answered with 403.

## 3. Root authorisation

The root of a chain is the approval of the first mandate by a natural person, given with an EUDI
Wallet over OpenID for Verifiable Presentations 1.0.

1. The agent platform builds the transaction data object
   `{ "type": "plenipo_mandate", "credential_ids": ["pid"], "mandate": <mandate> }`
   and encodes it as the base64url of its canonical JSON.
2. It requests a PID presentation (`vct` `urn:eudi:pid:1`) with that transaction data.
3. The wallet shows the mandate and, on approval, returns the PID as an SD-JWT VC with a key binding
   JWT whose `transaction_data_hashes` contains hash(transaction data). `transaction_data_hashes_alg`,
   when present, MUST be `sha-256`.

A request can be answered for a limited time (600 seconds by default). A signed request object carries the
end as `exp`, so a wallet that checks it refuses an expired request before the person reads it; the agent
platform stops serving the request object at `request_uri` after that time and refuses a response that
arrives later.

The root object is `{ "transaction_data": <string>, "presentation": <string> }`. A verifier MUST:

- decode the transaction data strictly: unpadded base64url whose decoded bytes are exactly the canonical
  JSON of the parsed object, with `type` equal to `plenipo_mandate`;
- verify the PID signature against a trusted PID provider, by explicit key or by an X.509 chain to a
  configured trust anchor;
- verify the key binding JWT with the PID holder key (`cnf.jwk`) and check that it contains the hash;
- check the PID status list entry when the PID has one, and refuse a PID without one unless its provider
  is configured as issuing PIDs without status (the status list itself is fetched late, see section 6);
- refuse a mandate whose `exp` is later than the PID `exp`;
- apply its lifetime policy (90 days by default).

### 3.1 Over the Digital Credentials API

A platform MAY request the root over the W3C Digital Credentials API (OpenID4VP 1.0, Appendix A) instead of
a QR code or link, so that a web page or a native app hands the request to the wallet through the browser or
the operating system. The request:

- is a signed request object, passed with protocol `openid4vp-v1-signed`;
- has `response_mode` `dc_api.jwt`, always encrypted to the platform with a per-request key (JWE with
  `ECDH-ES` and `A128GCM` or `A256GCM`, as for `direct_post.jwt`), and no `response_uri` or `state`;
- lists in `expected_origins` the origins it may be used from: web origins (`https://host`, as a browser
  serialises them) and Android app origins (`android:apk-key-hash:` followed by the unpadded base64url
  SHA-256 of the app's signing certificate). The platform takes them from its own configuration, never from
  whoever asks for the request: a caller that could choose the origin would get answers bound to it. A
  caller may pick one of the configured origins, and the request then lists only that one; an origin
  outside the configuration is refused before any request is made.

The wallet refuses a request whose `expected_origins` does not contain the origin the platform reports, and
binds the key binding JWT to that origin: its `aud` is `origin:<origin>`, also for signed requests (A.4).
The platform MUST accept the response only when `aud` is `origin:<o>` for an origin `o` the request listed,
and MUST NOT accept the client identifier as audience for such a request, nor an origin for a request made
with a QR code or link.

The root object, and everything a verifier checks, are the same as for any other root.

## 4. Delegation

An agent delegates by signing a child mandate with the key named in its own mandate. The delegation is a
compact JWS with protected header `{ "alg": "ES256", "typ": "plenipo-delegation+jwt" }` and payload:

```json
{ "mandate": <child mandate>, "parent_id": <parent id>, "parent_hash": hash(canonical JSON of the parent), "iat": <time> }
```

The payload MUST NOT contain other members. A chain MUST NOT contain more than 5 delegations. For each
delegation the verifier MUST check the signature with the parent `agent.jwk`, `parent_id` and
`parent_hash`, that the parent allows one more hop, and attenuation:

| Member | Rule |
| --- | --- |
| `actions` | every child action is covered by a parent action |
| `counterparties` | if the parent restricts, the child restricts within it |
| `accounts` | if the parent lists accounts, the child lists some of them, each with the same holder name |
| `limits` | every parent limit (`per_operation`, `total`, `per_day`, `per_week`, `per_month`, `max_operations`, `confirm_above`) is present in the child, same currency, value not higher; a period does not stand in for another |
| `nbf`, `exp` | child window inside the parent window |
| `delegation` | child `max_depth` at most parent `max_depth` minus 1 |

## 5. Invocation

When the agent at the end of the chain acts, it signs a compact JWS with protected header
`{ "alg": "ES256", "typ": "plenipo-invocation+jwt" }` and payload:

| Member | Required | Rule |
| --- | --- | --- |
| `mandate` | yes | `id` of the leaf mandate. |
| `action` | yes | Concrete action name. |
| `counterparty` | no | Concrete host name. |
| `amount` | no | `{ value, currency }`, with no other member (section 1). |
| `aud` | yes | Identifier of the relying party. |
| `nonce` | yes | Single-use string of 1 to 256 characters, issued by the relying party or random. |
| `iat` | yes | Signing time. |
| `chain_hash` | yes | See below. |
| `args_hash` | no | hash(canonical JSON of the call arguments), `{}` when there are none. |
| `idem` | no | Idempotency key: 16 to 128 characters of the base64url alphabet. Requires `args_hash`. |

A verifier MUST refuse an invocation with a member not listed here (`MALFORMED`): a member it does not
know could carry a constraint it would ignore. The same holds inside `amount`: a member other than `value` and
`currency` (a scale, a unit) is refused (`MALFORMED`), since another reader could take it into account and see
another amount than the one checked against the limits. `chain_hash` is hash of the canonical JSON of
`{ "typ": "plenipo-chain", "root": <root object>, "delegations": [ <delegation>, … ] }`, where the root
object carries only the members it has. It binds the invocation to the exact chain it is presented with.

### 5.1 Idempotency

An agent that does not learn the outcome of a call (no answer, a crash of its host) cannot reuse the
invocation: its nonce is single use and it goes stale. To retry safely it signs a new invocation, with a
new `nonce` and `iat`, carrying the same `idem` as the first attempt. Every attempt of one intention
carries the same `idem`; a different intention carries a different one. An agent SHOULD send `idem` only
to a relying party that states it keeps idempotency keys, since a verifier of profile 0.1 ignores it.

The relying party keeps each key under the scope hash of the canonical JSON of
`{ "typ": "plenipo-idempotency", "aud": <aud>, "chain": <chain_hash>, "idem": <idem> }`, together with the
fingerprint hash of the canonical JSON of the members `action`, `counterparty`, `amount` and `args_hash`
that the invocation has. A key is free, held by an attempt that is running, held by an attempt whose
outcome is unknown (including one that ran longer than the relying party's lease), or executed. A
relying party that does not keep idempotency keys MUST refuse an invocation that carries `idem`
(`CONFIGURATION`): accepting it would run a retry a second time.

| The key is | Decision |
| --- | --- |
| free | the attempt claims it and verification continues |
| held for a different fingerprint | `IDEMPOTENCY_CONFLICT` |
| held by a running attempt | `IDEMPOTENCY_IN_PROGRESS` |
| held by an attempt of unknown outcome | `IDEMPOTENCY_UNRESOLVED`, until the relying party establishes the outcome |
| executed | `ALREADY_EXECUTED`; the relying party MAY return the stored result of the first attempt |

When the relying party finishes an attempt it records the outcome: executed (the key stays executed for
the relying party's retention period), not executed (the key is free again) or unknown (the key stays
blocked until reconciled). It MUST NOT free a key unless it is certain the action did not run. When the
attempt holds a spending reservation, a reconciliation of the reservation settles the key too: committed
means executed, released means not executed. A reconciliation settles the attempt it is about and no
other: if a newer attempt holds the key by then, the key is left alone.

The key's scope does not name the tool or route, only the audience and the chain, and the fingerprint
does not name it either. A relying party that keeps keys MUST therefore make the action and the arguments
determine the operation: two operations that share an action and arguments would share a key's result.

At most one attempt per key reaches the action: claiming a free key is atomic, also across instances that
share a store.

## 6. Verification

The verifier runs these checks in order and stops at the first failure:

1. Shape: the chain has a root and at most 5 delegations, and the invocation is a string.
2. Root (section 3), without network access: signatures, key binding, transaction data, policy, and the catalog
   profile it names (section 2.5).
3. Each delegation (section 4).
4. Time: every mandate is inside its window. Clock skew MAY be tolerated on `nbf` and `iat`, never on
   `exp`.
5. Local revocation: no mandate is revoked in the verifier's own registry.
6. Invocation: signature by the leaf `agent.jwk`, strict shape, `mandate`, `chain_hash`, `aud`, freshness
   (120 seconds by default), and equality with what the relying party is about to do when it states it.
7. Scope on every mandate of the chain: action, counterparty, payee account (2.3), currency, per-operation
   limit; then, for a payment above the lowest `confirm_above` of the chain, the wallet confirmation
   (section 6.2).
8. Checks that need the network: revocation of the PID provider certificate when configured, the PID
   status list, and the status list of every mandate that has one.
9. Idempotency (section 5.1), when the invocation carries `idem`. For every idempotency refusal the
   nonce is consumed first, so a copy of the retry cannot come back later and read the stored result.
10. Spending: one atomic reservation against every total limit and every limit per period (2.4) of the chain.
    When it does not fit, the code is `LIMIT_TOTAL` if the totals alone would refuse the payment and
    `LIMIT_PERIOD` otherwise. A later period may allow a payment refused with `LIMIT_PERIOD`, unless its amount
    is above the cap itself. Then, when the call moves money and a mandate of the chain has `max_operations`, an atomic reservation of one
    operation against every count (`LIMIT_OPERATIONS`). Both are settled with the outcome of the call.
11. Replay: the nonce is consumed last, so a denied invocation does not use up its nonce; a wallet
    confirmation is spent right after it. A failure in steps 10 and 11 frees the idempotency key claimed in
    step 9.

A verifier MAY cache status lists. The time a cached list is used bounds how long a revocation can go
unnoticed, and a relying party MAY require a shorter bound for some calls (a maximum age of the list, `0`
for a fresh list), typically those that move money. A list fetched for such a call SHOULD be requested
with `Cache-Control: max-age=<bound>`, so HTTP caches on the way do not answer with an older copy. The
verifier cannot tell how long a cache kept the copy it receives, so the bound holds only as far as the
caches between it and the status list honour the request.

A status check has three ways to fail, and the verifier keeps them apart:

- the list was verified and the entry is not 0 (revoked or suspended): `PID_REVOKED` for the PID,
  `REVOKED` for a mandate, `ATTESTATION_REVOKED` for an attestation;
- the list could not be obtained (network error, HTTP error, size limit): `STATUS_UNAVAILABLE`;
- the list sits on an origin the verifier does not accept, or was obtained but does not verify (signer
  not trusted, signature, claims, expiry): `STATUS_UNTRUSTED`.

All three are DENY. Only the first says something about the credential; the other two say that its status
is unknown, and a verifier MUST NOT report them as a revocation.

Checks that fetch anything over the network come after the invocation has been authenticated and
scoped, so a caller without a valid invocation cannot make the verifier fetch URLs.

A relying party MAY declare that a call has no counterparty, no amount, or both. A call without an amount
is subject to no spending limit only when the relying party declares that it moves no money; counterparty
restrictions are lifted only when it declares both.

The result is ALLOW, or DENY with one of these codes and, where it applies, the depth `at` of the mandate
that failed (0 for the root):

`CONFIGURATION`, `MALFORMED`, `INVOCATION_MISMATCH`, `ROOT_INVALID`, `PID_ISSUER_UNTRUSTED`,
`PID_REVOKED`, `TX_DATA_MISMATCH`, `LIFETIME_POLICY`, `DELEGATION_SIGNATURE_INVALID`,
`DELEGATION_PARENT_MISMATCH`, `DELEGATION_NOT_ALLOWED`, `ATTENUATION_VIOLATION`, `NOT_YET_VALID`,
`EXPIRED`, `REVOKED`, `INVOCATION_SIGNATURE_INVALID`, `INVOCATION_MANDATE_MISMATCH`, `INVOCATION_STALE`,
`AUDIENCE_MISMATCH`, `REPLAY`, `ACTION_NOT_PERMITTED`, `COUNTERPARTY_NOT_PERMITTED`, `CURRENCY_MISMATCH`,
`LIMIT_PER_OPERATION`, `LIMIT_TOTAL`, `LIMIT_PERIOD`, `LIMIT_OPERATIONS`, `DISPLAY_MISMATCH`, `ROOT_POLICY`, `ATTESTATION_UNTRUSTED`,
`ATTESTATION_INVALID`, `ATTESTATION_REVOKED`, `ROLE_EXCEEDED`, `CATALOG_UNKNOWN`, `PROFILE_EXCEEDED`, `STATUS_UNAVAILABLE`, `STATUS_UNTRUSTED`,
`IDEMPOTENCY_CONFLICT`, `IDEMPOTENCY_IN_PROGRESS`, `IDEMPOTENCY_UNRESOLVED`, `ALREADY_EXECUTED`,
`IDEMPOTENCY_REQUIRED`, `DUPLICATE_SUSPECTED`, `MANDATE_TOO_BROAD`, `CONFIRMATION_REQUIRED`,
`CONFIRMATION_INVALID`, `INTERNAL`.

A verifier MUST deny when in doubt: an unreachable status list, a store that fails and an unknown member
all lead to DENY.

A verifier that accepts roots only from some platforms compares the root key binding `aud` with a list of
accepted values. A root obtained over the Digital Credentials API (section 3.1) has `aud`
`origin:<origin>`, so such a verifier lists those values too (for example `origin:https://platform.example`).
Listing an origin trusts every page served from it: the `aud` is the same whether the platform's request
was signed or not (A.4), so the verifier relies on the platform to keep that origin under its control.

### 6.1 Payment safeguards

A relying party that moves money MAY apply these policies. They add refusals to the checks above and never
allow what those checks refuse; agents and wallets sign nothing new. A call moves money unless the relying
party declared that it moves none.

- **Required idempotency.** A call that moves money without `idem` is refused with `IDEMPOTENCY_REQUIRED`,
  after the scope checks (step 7). The relying party keeps idempotency keys (section 5.1).
- **Duplicates.** The relying party remembers each payment under the hash of the canonical JSON of
  `{ "typ": "plenipo-duplicate", "root": hash(canonical JSON of the root mandate), "fp": <fingerprint> }`,
  where the fingerprint is that of section 5.1; the audience is left out, so the same payment through two
  channels of one relying party is one payment. Between steps 9 and 10, a call whose record is held by an
  attempt that executed, is running or has an unknown outcome is refused with `DUPLICATE_SUSPECTED`; its
  nonce is consumed first, so a captured copy of an earlier call is answered `REPLAY`. Records follow the life of idempotency keys: claimed atomically, kept for the
  relying party's duplicate window when executed, freed when the payment certainly did not run, and settled
  by the reconciliation of the spending reservation. The retry of one intention with the same `idem` is
  answered by step 9 and never reaches this check. A new root approved by the person starts a new scope.
- **Similar payments.** The relying party MAY keep a second record without the arguments, under the hash of the
  canonical JSON of `{ "typ": "plenipo-similar", "root": <as above>, "action", "counterparty"?, "account"?,
  "amount": { "value", "currency" } }`, where `account` is the IBAN the relying party pays when it names one.
  A payment whose record is held by an attempt that executed, is running or has an unknown outcome needs the
  wallet confirmation of section 6.2, and is refused without it with `CONFIRMATION_REQUIRED`: the same invoice
  entered twice under two references, which the duplicate record lets through. The record has the same life
  as a duplicate record, in its own window; a payment allowed with a confirmation leaves the earlier record
  in place. An exact duplicate is still refused with `DUPLICATE_SUSPECTED`.
- **Narrow mandates.** A relying party MAY refuse, with `MANDATE_TOO_BROAD`, a payment under a chain in which
  no mandate restricts counterparties, no mandate sets a total limit, or a mandate names counterparties by
  wildcard; and, with `COUNTERPARTY_NOT_PERMITTED`, a counterparty with a punycode (`xn--`) label, which a
  person may read as another name.

`IDEMPOTENCY_REQUIRED` is answered with 400, as the IETF draft on the Idempotency-Key header does for a missing key, `DUPLICATE_SUSPECTED` with 409 and `MANDATE_TOO_BROAD` with 403.

### 6.2 Wallet confirmation

A mandate with `limits.confirm_above` lets the agent act alone up to that amount and asks the person to
confirm in the wallet each payment above it. The confirmation is itself a root authorisation (section 3) of a
one-time mandate that the agent's platform requests for exactly that payment:

- `actions` and `counterparties` hold the action and the counterparty of the payment, one each;
- `accounts`, when the chain lists payee accounts, holds the one account the relying party pays;
- `limits` is `{ currency, per_operation: value, total: value, max_operations: 1 }` for the amount of the
  payment, with no limit per period;
- `agent` is the key of the agent that signs the invocation (the leaf of the chain);
- no `delegation`, no `principal`, and `exp - nbf` at most 600 seconds.

The agent sends it with the call (sections 7 and 8). The relying party verifies it like a root, without the
PID status check, which the chain already made: the same PID provider and the same person as the root of the
chain (the principal claims of section 3 are equal), a provider it trusts, an audience it accepts, a
mandate valid now. Every member above must match the call exactly: amount, currency, action, counterparty,
account and agent. A payment above the threshold without a confirmation is refused with
`CONFIRMATION_REQUIRED`; a confirmation that does not verify, does not match or was already used, with
`CONFIRMATION_INVALID`.

A confirmation is good for one payment. The relying party spends it with the nonce store, under the key
`plenipo-confirmation:` followed by the hash of its mandate, after the nonce of the invocation (step 11),
and only when the call is otherwise allowed; its nonce store keeps used keys for at least 600 seconds plus
the clock skew it tolerates, and a verifier with a shorter retention refuses with `CONFIGURATION`. Under
delegation the lowest threshold of the chain applies, and attenuation (section 4) keeps a sub-agent from
dropping or raising it.

**Actions confirmed on every call.** When a catalog the relying party holds (section 2.5) has an entry with
`confirm: "always"` whose `action` covers the call's action, the call needs a confirmation whatever its amount,
including calls that move no money. Every catalog version the relying party holds counts, expired ones
included, and the rule applies under every root, including a root that names no catalog or another one:
irreversibility is a property of the action at that relying party, and a confirmation used as a root gets no
second call. For a call that moves money the confirmation is the one above. For a call that moves no money
(`expected.amount` is `null`, or the invocation states no amount) the one-time mandate has:

- `actions` holding the call's action, and `counterparties` holding its counterparty, or absent when the call
  has none;
- `accounts` holding one account whose IBAN is the one the relying party names for the call (`expected.account`,
  a payee to add or an IBAN to change to), or absent when it names none; the holder name is what the wallet shows
  and is not compared;
- no `limits`, no `delegation`, no `principal`, and `exp - nbf` at most 600 seconds.

It is spent like a payment confirmation. The arguments of the call other than the account are not bound by the
confirmation: what the person reads is its `purpose`, and a platform states there what cannot be undone.

`CONFIRMATION_REQUIRED` is answered with 403 and `CONFIRMATION_INVALID` with 401.

## 7. HTTP binding

An agent sends two request headers:

- `Plenipo-Chain`: base64url of the JSON `{ "root": …, "delegations": [ … ] }`, at most 64 KiB by default;
- `Plenipo-Invocation`: the invocation JWS, at most 8 KiB by default.

For a payment above `confirm_above` it adds `Plenipo-Confirmation`: base64url of the JSON
`{ "transaction_data": …, "presentation": … }` of the wallet confirmation (section 6.2). A gateway removes
the three headers before it forwards the request.

A denial is answered with `application/problem+json` (RFC 9457). Its `type` is
`https://plenipo.net/problems/` followed by the code in lowercase, for example
`https://plenipo.net/problems/limit_per_operation`.

When a protected API reports whether it executed the operation, it does so with the response header
`Plenipo-Outcome: executed | not-executed | unknown`. The gateway commits the spending reservation on
`executed`, releases it on `not-executed` and leaves it pending for reconciliation on `unknown`; it ends
the attempt holding the idempotency key the same way.

`IDEMPOTENCY_IN_PROGRESS`, `IDEMPOTENCY_UNRESOLVED` and `ALREADY_EXECUTED` are answered with 409, and
`IDEMPOTENCY_CONFLICT` with 422; an in-progress answer carries `Retry-After`. Instead of the 409 for
`ALREADY_EXECUTED`, a relying party MAY answer with the stored response of the first attempt, marked
with the response header `Plenipo-Replay: true`.

## 8. MCP binding

An MCP client passes the chain and the invocation in the request `_meta` under `plenipo/authorization`
as `{ "chain": …, "invocation": … }`, with `"confirmation": …` added for a payment above `confirm_above`
(section 6.2). A tool reports its outcome in the result `_meta` under
`plenipo/outcome`, with the same values as the HTTP header. A stored result returned for
`ALREADY_EXECUTED` carries `plenipo/replay: true` in its `_meta`.

## 9. Extensions

These extensions are implemented and experimental. They follow drafts that are still changing, a verifier
accepts them only when configured to, and their formats may change in a minor release:

- Delegate SD-JWT links, a second wire format for delegations ([delegation.md](delegation.md));
- TS12 e-mandate roots, transaction data type `urn:eudi:sca:emandate:1` ([root.md](root.md));
- mandates on behalf of a legal person, with the representation attestation
  `urn:plenipo:representation:1` ([root.md](root.md));
- profile `it-wallet-1` for the Italian IT-Wallet System ([it-wallet.md](it-wallet.md)): the request
  uses an `x509_hash` client identifier (OpenID4VP 1.0, section 5.9.3: the base64url SHA-256 of the DER
  leaf certificate, which signs the request object and is first in its `x5c`), `response_mode`
  `direct_post.jwt`, the PID type `urn:eudi:pid:it:1` unless configured otherwise, and states a purpose
  for every requested claim. The mandate, its transaction data and the root verification are those of
  sections 2 and 3, unchanged. A verifier under this profile accepts the configured Italian PID types;
- profile `it-wallet-2` for the EUDIW path of the IT-Wallet specification 1.5.0 ([it-wallet.md](it-wallet.md)):
  `it-wallet-1` plus `verifier_info` with the registrar dataset and the registration certificate, DCQL
  `trusted_authorities` of type `etsi_tl`, a request object whose `iss` is the client identifier, and a
  `wallet_nonce` echoed when the wallet fetches the request with `request_uri_method=post`. Mandates and
  roots are unchanged.
- decision receipts ([receipts.md](receipts.md)): the verifier signs what it decided (`plenipo-receipt+jwt`) and how
  the call ended (`plenipo-outcome+jwt`), with no PID data and salted payees, so that anyone can check a decision
  offline. A DENY is receipted only after the invocation was verified (step 6 of section 6). Receipts change nothing
  in mandates, roots, delegations or invocations. Format 0.2 says who decided (`by`: the verifier, or the
  service after the verifier allowed, with a closed list of codes) and how a payment was confirmed (`confirmed`);
  vectors in `test-vectors/receipts-0.1.json` and `receipts-0.2.json`.

## 10. Test vectors

[`test-vectors/plenipo-0.2.json`](../test-vectors/plenipo-0.2.json) holds chains, invocations and the
decisions a conforming verifier reaches, with the trusted PID provider key and the verifier clock for
each. `npm run vectors` regenerates them; the committed file is the reference. The runner in
[`conformance/`](../conformance/README.md) checks an implementation against them, by default the package
as published on npm. [`test-vectors/plenipo-0.3.json`](../test-vectors/plenipo-0.3.json) holds the cases of the
profile 0.3 draft on limits per period and on catalogs; a verifier of profile 0.2 refuses those mandates. The file
of profile 0.2 also holds amounts of the wrong shape (a string, a negative or fractional value, `true`, `null`, 2^53,
a lowercase currency, no currency), refused as `MALFORMED`, and the integer 1000 written `1000.0` and `1e3`, which JSON
reads as the same value and a verifier accepts. For the
catalog cases the file lists `catalogIssuers`, and a vector lists in `verifier.catalogs` the signed catalog versions
the verifier holds, loaded against those issuers at `verifier.now`, with `verifier.requireCatalog` when the verifier
accepts only mandates built under a catalog profile.

[`test-vectors/plenipo-0.3-sequences.json`](../test-vectors/plenipo-0.3-sequences.json) holds sequence vectors, for
what a single call cannot show: cumulative totals and counts of payments, a reservation released or left pending,
replay and stale invocations, idempotency keys and duplicates, revocation of a mandate or of the PID between two
calls, revocation of the root or of a middle delegation that stops the agent at the end of the chain, a wallet
confirmation spent once, and delegations that break attenuation. A sequence vector lists `steps`,
verified in order against the same stores, each with its own `now` and, after an ALLOW, the `outcome` with which the
step is settled. The file carries the status lists the steps read, keyed by URI, and the keys that may sign the
status lists of mandates (`statusIssuers`); a URI that is not in the vector cannot be obtained, so no vector needs
the network. `npm run vectors:sequences` regenerates the file.

## 11. Versioning

The mandate member `v` names the format. A change that a verifier of the previous version would
misread changes `v`; additions that a verifier must understand to stay safe are new extensions, refused
by verifiers that do not implement them.

Changes from profile 0.1: invocations with members a verifier does not know are refused; the invocation
member `idem` and the idempotency rules (section 5.1, step 9 of section 6) are new, with four deny codes;
section 6 describes the maximum age of status lists. Mandates, roots and delegations are unchanged
(`v` stays `0.1`). A verifier of profile 0.1 ignores `idem`, which is why agents send it only to relying
parties that keep idempotency keys.

Draft of profile 0.3 (library 0.10.0): the mandate members `accounts` (section 2.3) and
`limits.max_operations`, and the deny code `LIMIT_OPERATIONS`. Library 0.11.0 adds `limits.confirm_above`,
the wallet confirmation of section 6.2 with its header and `_meta` member, and the deny codes
`CONFIRMATION_REQUIRED` and `CONFIRMATION_INVALID`; a verifier of 0.10 refuses a mandate with
`confirm_above` as an unknown member, so a threshold the person set is never ignored. A verifier of profile 0.2 refuses a mandate that carries either member (section 2: unknown
members are refused), so an account or a count the person approved is never ignored. Library
0.15.0 adds `limits.per_day`, `limits.per_week` and `limits.per_month` (section 2.4) and the deny code
`LIMIT_PERIOD`; a verifier of 0.14.1 or earlier refuses a mandate that carries one, as an unknown member. Library
0.16.0 adds the mandate member `catalog`, the catalogs of section 2.5 and the deny codes `CATALOG_UNKNOWN` and
`PROFILE_EXCEEDED`; a verifier of 0.15 or earlier refuses a mandate that names a catalog, as an unknown member.

Later additions within profile 0.2 (library 0.9.0): the payment safeguards of section 6.1 and their deny codes
`IDEMPOTENCY_REQUIRED`, `DUPLICATE_SUSPECTED` and `MANDATE_TOO_BROAD`. They are relying party policy: what
agents and wallets sign does not change.

Earlier additions within profile 0.2 (library 0.6.0): the deny code `STATUS_UNTRUSTED`, which takes the
place of `PID_REVOKED`, `REVOKED` and `ATTESTATION_REVOKED` when a status list cannot be trusted (section 6),
and the `exp` of the request object (section 3). Neither changes what agents or wallets sign.
