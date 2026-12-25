# Plenipo for Python agents

The agent side of [Plenipo](https://github.com/plenipo-net/plenipo/blob/main/docs/spec.md) in Python: hold the agent key and the mandate chain the
person approved, sign what the agent is about to do, send it over HTTP or MCP, and delegate a narrower
mandate to another agent. Verification stays on the bank side, in the TypeScript library of this repository.

Status: 0.2.2, experimental, released with the Java package 0.2.2 ([#40](https://github.com/plenipo-net/plenipo/issues/40)).
Install it with `pip install plenipo`. The library does no network
I/O: it signs and encodes, and the agent sends the request with the HTTP or MCP client it already uses.

Python 3.11 or later. One dependency, `cryptography`. The same functions exist in Java, in [java/](../java/README.md),
held to the same tests; a change to one package comes with the same change to the other.

## Keys

An agent signs through a `Signer`: anything with a `public_jwk` and a `sign(data) -> bytes` that returns an
ES256 signature as raw `r || s` (64 bytes).

```python
from plenipo import AgentKey

key = AgentKey.generate()          # P-256 key in memory
pem = key.to_pem()                 # store it where your agent keeps secrets
key = AgentKey.from_pem(pem)
key.public_jwk                     # what goes in the mandate request as the agent key
```

When the private key lives in a KMS or an HSM, write a small adapter. Most services return DER signatures:
`der_to_raw` converts them.

```python
import hashlib
from cryptography.hazmat.primitives import serialization
from plenipo import der_to_raw, public_jwk_from_key

class AwsKmsSigner:
    """An ECC_NIST_P256 key in AWS KMS, used through boto3."""

    def __init__(self, kms, key_id):
        self.kms, self.key_id = kms, key_id
        der = kms.get_public_key(KeyId=key_id)["PublicKey"]
        self.public_jwk = public_jwk_from_key(serialization.load_der_public_key(der))

    def sign(self, data: bytes) -> bytes:
        digest = hashlib.sha256(data).digest()  # a digest, so a large delegation stays within the KMS size limit
        r = self.kms.sign(KeyId=self.key_id, Message=digest, MessageType="DIGEST", SigningAlgorithm="ECDSA_SHA_256")
        return der_to_raw(r["Signature"])
```

## Chain and delegation

The platform hands the agent its chain once the person has approved the mandate: a root and, for a
sub-agent, the delegations above it.

```python
from plenipo import Chain, create_mandate, delegate

chain = Chain.from_json(chain_json)      # { "root": ..., "delegations": [...] }
chain.leaf                               # the mandate this agent acts under
chain.hash()                             # chain_hash, for the invocation

child = create_mandate(
    agent_jwk=sub_agent_jwk,
    actions=["accounts.read"],
    counterparties=chain.leaf["counterparties"],
    limits={"currency": "EUR", "per_operation": 1000, "total": 2000},
    nbf=chain.leaf["nbf"], exp=chain.leaf["exp"],
)
sub_chain = delegate(key, chain, child)  # give sub_chain to the sub-agent
```

`delegate` refuses, before signing, what a verifier would deny: a signer that is not the agent of the leaf
mandate, a child mandate that is not well formed, a parent with no hop left, a sixth delegation, and a child
that widens the parent (section 4 of the spec). Delegations are compact JWS; the Delegate SD-JWT format of
`docs/delegation.md` is not supported yet.

## Invocations

Before each call the agent signs an invocation: what it is about to do, for which relying party, under
which chain (section 5 of the spec). `Agent` holds the key and the chain together.

```python
from plenipo import Agent, AgentKey, Chain, new_idempotency_key

agent = Agent(key, Chain.from_json(chain_json))   # refuses a chain whose leaf names another key

payment = {"payee": "acquaviva.example", "amount_cents": 1234, "reference": "water bill"}
idem = new_idempotency_key()                       # keep it: the same key for every retry of this payment
inv = agent.invoke(
    aud="https://bank.example/psd2",               # the relying party
    action="payments.transfer",
    counterparty="acquaviva.example",
    amount={"value": 1234, "currency": "EUR"},     # minor units
    args=payment,                                  # bound through args_hash: the call must carry these arguments
    idempotency_key=idem,
)

# HTTP binding (section 7): two headers next to the request
requests.post("https://bank.example/psd2/v1/payments", json=payment, headers=inv.http_headers())

# MCP binding (section 8): the same in the _meta of the tools/call request
request = {"method": "tools/call", "params": {"name": "pay", "arguments": payment, "_meta": inv.mcp_meta()}}
```

A retry after a timeout signs a new invocation with the same `idem` and the same arguments: a service that
keeps idempotency keys answers with the result of the attempt that ran, never runs it twice, and refuses the
key for different arguments. Above `limits.confirm_above` the person confirms the payment in the wallet; pass
that confirmation as `invoke(..., confirmation=...)` and it travels in `Plenipo-Confirmation` or `_meta`.

`agent.delegate(child)` is `delegate(agent.key, agent.chain, child)`. The functions `invoke` and `delegate`
are there too, for agents that keep the key and the chain apart.

## Receipts (experimental)

A verifier that signs its decisions returns a receipt with each call (`Plenipo-Receipt`, or `_meta['plenipo/receipt']`
over MCP). An agent can keep it and check it offline:

```python
from plenipo import verify_receipt

checked = verify_receipt(receipt, trusted_verifiers=[{"iss": "https://verifier.bank.example", "jwk": bank_jwk}], disclosures=disclosures)
checked["payload"]["result"], checked["revealed"].get("counterparty")
```

`verify_outcome_receipt` checks the outcome receipt. See `docs/receipts.md`.

## Example

`examples/sandbox_agent.py` runs against the [sandbox](https://github.com/plenipo-net/plenipo/blob/main/docs/sandbox.md):
it asks the platform for a mandate, you approve it in the sandbox wallet, then the agent reads the balance,
pays a bill and is refused a payment above the limit. It talks to the public sandbox unless
`PLENIPO_PLATFORM`, `PLENIPO_BANK` and `PLENIPO_BANK_AUD` point at a local one. It keeps the agent key in
`.sandbox-agent*.json` next to the script: a test key, still a private key, kept out of git.

## Tests

```bash
cd python
uv run --group dev pytest                # or: pip install -e . pytest && pytest
```

`tests/test_vectors.py` checks `chain_hash`, `parent_hash` and canonical JSON against
`test-vectors/plenipo-0.2.json`. `tests/test_interop.py` needs the TypeScript library built at the
repository root (`npm ci && npm run build`) and Node 22: it compares mandate validation, attenuation and
hashes with the TypeScript implementation, and has the TypeScript verifier decide on invocations and
delegations signed in Python: over the HTTP headers, through `guardTool` over MCP, with idempotency keys and
with a wallet confirmation. It is skipped when the build is missing. CI runs both in the conformance job.
