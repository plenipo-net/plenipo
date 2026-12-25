# Plenipo for Java agents

The agent side of [Plenipo](https://github.com/plenipo-net/plenipo/blob/main/docs/spec.md) in Java: hold the agent key and the mandate chain the
person approved, sign what the agent is about to do, send it over HTTP or MCP, and delegate a narrower mandate to
another agent. The same functions as the [Python package](../python/README.md), with Java names, held to the same
tests. Verification stays on the bank side, in the TypeScript library of this repository or in its service
([`server/`](../server/README.md)).

Status: 0.2.2, experimental, on Maven Central since 25 December 2026. Java 17 or later, no dependency outside the JDK. The library
does no network I/O: it signs and encodes, and the agent sends the request with the HTTP or MCP client it already uses.

```xml
<dependency>
  <groupId>net.plenipo</groupId>
  <artifactId>plenipo</artifactId>
  <version>0.2.2</version>
</dependency>
```

The artifacts are signed with the key `B86C7C5605DA1F15C3AF1A0A6DE56D88402B7CC6` (keys.openpgp.org, keyserver.ubuntu.com).

## JSON values

Mandates, chains, limits and arguments are plain JSON values: `Map<String, Object>` (use a `LinkedHashMap` to keep
the order), `List<Object>`, `String`, numbers, `Boolean` and `null`. `Json.parse` and `Json.write` read and write
them without a JSON library, so the package adds nothing to your classpath. What is hashed goes through
`Encoding.canonicalize` (RFC 8785).

## Keys

An agent signs through a `Signer`: anything with a `publicJwk()` and a `sign(byte[])` that returns an ES256
signature as raw `r || s` (64 bytes).

```java
AgentKey key = AgentKey.generate();      // P-256 key in memory
String pem = key.toPem();                // store it where your agent keeps secrets
key = AgentKey.fromPem(pem);             // PKCS#8 or SEC 1, unencrypted
key.publicJwk();                         // what goes in the mandate request as the agent key
```

For an encrypted key, load it from a `KeyStore` and use `AgentKey.of(privateKey, publicKey)`. When the private key
lives in a KMS or an HSM, write a small adapter. Most services return DER signatures: `Keys.derToRaw` converts them.

```java
final class AwsKmsSigner implements Signer {
    private final KmsClient kms;
    private final String keyId;
    private final Map<String, Object> jwk;

    AwsKmsSigner(KmsClient kms, String keyId) throws Exception {
        this.kms = kms;
        this.keyId = keyId;
        byte[] der = kms.getPublicKey(r -> r.keyId(keyId)).publicKey().asByteArray();
        PublicKey pub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der));
        this.jwk = Keys.publicJwkFromKey(pub);
    }

    public Map<String, Object> publicJwk() { return jwk; }

    public byte[] sign(byte[] data) {
        try {
            // a digest, so a large delegation stays within the KMS size limit
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
            SignResponse r = kms.sign(b -> b.keyId(keyId).message(SdkBytes.fromByteArray(digest))
                .messageType(MessageType.DIGEST).signingAlgorithm(SigningAlgorithmSpec.ECDSA_SHA_256));
            return Keys.derToRaw(r.signature().asByteArray());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
```

## Chain and delegation

The platform hands the agent its chain once the person has approved the mandate: a root and, for a sub-agent, the
delegations above it.

```java
Chain chain = Chain.fromJson(chainJson);   // { "root": ..., "delegations": [...] }
chain.leaf();                              // the mandate this agent acts under
chain.hash();                              // chain_hash, for the invocation

Map<String, Object> child = Mandates.builder(subAgentJwk, List.of("accounts.read"))
    .counterparties(List.of("acquaviva.example"))
    .limits(Map.of("currency", "EUR", "per_operation", 1000, "total", 2000))
    .nbf(((Number) chain.leaf().get("nbf")).longValue())
    .exp(((Number) chain.leaf().get("exp")).longValue())
    .build();
Chain subChain = Plenipo.delegate(key, chain, child);   // give subChain to the sub-agent
```

`delegate` refuses, before signing, what a verifier would deny: a signer that is not the agent of the leaf mandate,
a child mandate that is not well formed, a parent with no hop left, a sixth delegation, and a child that widens the
parent (section 4 of the spec). Delegations are compact JWS; the Delegate SD-JWT format of `docs/delegation.md` is not
supported yet, as in Python.

## Invocations

Before each call the agent signs an invocation: what it is about to do, for which relying party, under which chain
(section 5 of the spec). `Agent` holds the key and the chain together.

```java
Agent agent = new Agent(key, Chain.fromJson(chainJson));   // refuses a chain whose leaf names another key

Map<String, Object> payment = new LinkedHashMap<>();
payment.put("payee", "acquaviva.example");
payment.put("amount_cents", 1234);
payment.put("reference", "water bill");
String idem = Plenipo.newIdempotencyKey();                 // keep it: the same key for every retry of this payment

Invocation inv = agent.invoke(InvocationRequest.of("https://bank.example/psd2", "payments.transfer")
    .counterparty("acquaviva.example")
    .amount(1234, "EUR")                                   // minor units
    .args(payment)                                         // bound through args_hash
    .idempotencyKey(idem));

// HTTP binding (section 7): two headers next to the request
HttpRequest.Builder req = HttpRequest.newBuilder(URI.create("https://bank.example/psd2/v1/payments"))
    .POST(HttpRequest.BodyPublishers.ofString(Json.write(payment)));
inv.httpHeaders().forEach(req::header);

// MCP binding (section 8): the same in the _meta of the tools/call request
Map<String, Object> meta = inv.mcpMeta();
```

A retry after a timeout signs a new invocation with the same `idem` and the same arguments: a service that keeps
idempotency keys answers with the result of the attempt that ran, never runs it twice, and refuses the key for
different arguments. Above `limits.confirm_above` the person confirms the payment in the wallet; pass that
confirmation with `.confirmation(...)` and it travels in `Plenipo-Confirmation` or `_meta`.

## Receipts (experimental)

A verifier that signs its decisions returns a receipt with each call (`Plenipo-Receipt`, or `_meta['plenipo/receipt']`
over MCP). An agent can keep it and check it offline:

```java
VerifiedReceipt r = Receipts.verifyReceipt(receipt,
    List.of(Map.of("iss", "https://verifier.bank.example", "jwk", bankJwk)), disclosures);
r.payload().get("result");      // ALLOW or DENY, with code, by and confirmed (format 0.2)
r.revealed().get("counterparty"); // the payee, when its disclosure was given
```

`Receipts.verifyOutcomeReceipt` checks how the action ended. A refusal throws `ReceiptException` with a code:
`MALFORMED`, `SIGNATURE_INVALID` or `UNTRUSTED`.

## Kept aligned with Python

Java and Python carry the same version number when they do the same thing, and a change to one comes with the same
change to the other (see [CONTRIBUTING.md](../CONTRIBUTING.md)). Both suites check the same things against the
TypeScript library through one bridge ([python/tests/interop/ts.mjs](../python/tests/interop/ts.mjs)): mandate
rules with their messages, attenuation, `mandate_hash`, `chain_hash` and `args_hash` on one corpus, and delegations
and invocations signed in Java or Python accepted by the TypeScript verifier over HTTP and MCP.

```bash
npm ci && npm run build      # at the repository root, for the interop tests
cd java && mvn verify        # Java 17+, the interop tests skip without Node or the built library
```

Licence Apache 2.0, as the rest of the repository.
