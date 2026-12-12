# Plenipo for Python agents

The agent side of [Plenipo](https://github.com/plenipo-net/plenipo/blob/main/docs/spec.md) in Python: hold the agent key and the mandate chain the
person approved, and delegate a narrower mandate to another agent. Verification stays on the bank side,
in the TypeScript library of this repository.

Status: work in progress for [#40](https://github.com/plenipo-net/plenipo/issues/40). This part covers
encoding, keys and the chain; signed invocations and the HTTP and MCP bindings follow.

Python 3.11 or later. One dependency, `cryptography`.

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

## Tests

```bash
cd python
uv run --group dev pytest                # or: pip install -e . pytest && pytest
```

`tests/test_vectors.py` checks `chain_hash`, `parent_hash` and canonical JSON against
`test-vectors/plenipo-0.2.json`. `tests/test_interop.py` needs the TypeScript library built at the
repository root (`npm ci && npm run build`) and Node 22: it compares mandate validation, attenuation and
hashes with the TypeScript implementation, and has the TypeScript verifier accept delegations signed in
Python. It is skipped when the build is missing. CI runs both in the conformance job.
