"""Against the TypeScript library of this repository: the same rules, the same hashes, and delegations signed
here accepted by its verifier. Needs Node 22 and `npm ci && npm run build` at the repository root (or
PLENIPO_TS pointing at another built checkout); skipped otherwise."""
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from plenipo import (AgentKey, Chain, attenuation_violations, b64url, create_mandate, delegate, mandate_hash,
                     sign_jwt, validate_mandate)
from es256 import FakeKms, KmsSigner

TS = Path(os.environ.get("PLENIPO_TS", Path(__file__).resolve().parents[2]))
BRIDGE = Path(__file__).parent / "interop" / "ts.mjs"
pytestmark = pytest.mark.skipif(not (TS / "dist" / "index.js").exists() or not shutil.which("node"),
                                reason="TypeScript library not built, or no Node")
AUD = "https://bank.example"
NOW = int(time.time())


def node(mode, data):
    r = subprocess.run(["node", str(BRIDGE), mode], input=json.dumps(data), capture_output=True, text=True,
                       env={**os.environ, "PLENIPO_TS": str(TS)})
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def private_jwk(key: AgentKey) -> dict:
    d = key.private_key.private_numbers().private_value.to_bytes(32, "big")
    return {**key.public_jwk, "d": b64url(d)}


JWK = AgentKey.generate().public_jwk
GOOD = {"v": "0.1", "id": "m-0000001", "agent": {"jwk": JWK}, "actions": ["payments.transfer"], "nbf": NOW, "exp": NOW + 3600}
MANDATES = [
    GOOD,
    {**GOOD, "counterparties": ["*.example", "acquaviva.example"], "limits": {"currency": "EUR", "per_operation": 100, "total": 500, "max_operations": 3, "confirm_above": 50}, "delegation": {"max_depth": 2}, "purpose": "Pay the bills", "status": {"status_list": {"uri": "https://platform.example/status", "idx": 7}}},
    {**GOOD, "accounts": [{"iban": "IT60X0542811101000000123456", "name": "AcquaViva S.p.A."}]},
    {**GOOD, "v": "0.2"},
    {**GOOD, "id": "short"},
    {**GOOD, "agent": {"jwk": {**JWK, "d": "x"}}},
    {**GOOD, "agent": {}},
    {**GOOD, "actions": []},
    {**GOOD, "actions": ["Pay", "a.*.b", "*"]},
    {**GOOD, "counterparties": []},
    {**GOOD, "counterparties": ["bad host", "*.ok.example"]},
    {**GOOD, "accounts": [{"iban": "IT60 X054 2811 1010 0000 0123 456", "name": "x"}]},
    {**GOOD, "accounts": [{"iban": "IT61X0542811101000000123456", "name": "x"}]},
    {**GOOD, "accounts": [{"iban": "IT60X0542811101000000123456", "name": " x"}, {"iban": "IT60X0542811101000000123456", "name": "y"}]},
    {**GOOD, "accounts": []},
    {**GOOD, "limits": {"currency": "eur", "per_operation": -1, "max_operations": 0}},
    {**GOOD, "limits": {"currency": "EUR"}},
    {**GOOD, "limits": {"currency": "EUR", "total": 1.5}},
    {**GOOD, "exp": NOW},
    {**GOOD, "exp": NOW + 91 * 86400},
    {**GOOD, "nbf": "now"},
    {**GOOD, "delegation": {"max_depth": 6}},
    {**GOOD, "purpose": "two  spaces"},
    {**GOOD, "purpose": "line\nbreak"},
    {**GOOD, "purpose": "zero​width"},
    {**GOOD, "purpose": "x" * 501},
    {**GOOD, "purpose": "\U0001f600" * 251},
    {**GOOD, "status": {"status_list": {"uri": "http://platform.example/status", "idx": 1}}},
    {**GOOD, "daily_cap": 5, "limits": {"currency": "EUR", "total": 1, "daily": 2}},
    {**GOOD, "purpose": "Bollette di casa: luce, acqua e telefono, €"},
]
PARENT = MANDATES[1]
PAIRS = [
    (PARENT, {**PARENT, "id": "c-0000001", "delegation": {"max_depth": 1}}),
    (PARENT, {**PARENT, "actions": ["payments.*"]}),
    (PARENT, {**PARENT, "counterparties": ["sub.acquaviva.example", "*.x.example"]}),
    (PARENT, {k: v for k, v in PARENT.items() if k != "counterparties"}),
    (PARENT, {**PARENT, "limits": {"currency": "USD", "per_operation": 200}}),
    (PARENT, {**PARENT, "nbf": NOW - 1, "exp": NOW + 7200, "delegation": {"max_depth": 2}}),
    (MANDATES[2], {**MANDATES[2], "accounts": [{"iban": "IT60X0542811101000000123456", "name": "Other"}]}),
    (MANDATES[2], {**MANDATES[2], "accounts": [{"iban": "DE89370400440532013000", "name": "x"}]}),
    (MANDATES[2], GOOD),
]


def test_same_rules_and_hashes_as_typescript():
    chains = [{"root": {"transaction_data": "td", "presentation": "p"}, "delegations": []},
              {"root": {"transaction_data": "td", "presentation": "p", "mandate": GOOD, "presentations": ["a", "b"]}, "delegations": ["x.y.z"]}]
    ts = node("crosscheck", {"mandates": MANDATES, "pairs": PAIRS, "chains": chains})
    assert [validate_mandate(m) for m in MANDATES] == ts["validate"]
    assert [mandate_hash(m) for m in MANDATES] == ts["mandateHash"]
    assert [attenuation_violations(p, c) for p, c in PAIRS] == ts["attenuation"]
    assert [Chain.from_json(c).hash() for c in chains] == ts["chainHash"]
    assert sum(1 for e in ts["validate"] if not e) == 4  # the corpus has good mandates as well as bad ones


@pytest.fixture(scope="module")
def approved():
    """A root approved by the TypeScript test wallet, for an agent key held in Python."""
    key = AgentKey.generate()
    out = node("root", {"agentJwk": key.public_jwk, "mandate": {
        "actions": ["payments.transfer", "accounts.read"], "counterparties": ["acquaviva.example", "lumen-energia.example"],
        "limits": {"currency": "EUR", "per_operation": 15000, "total": 30000}, "ttlSeconds": 86400, "maxDepth": 2}})
    return key, Chain.from_json(out["chain"]), out["trusted"]


def act(trusted, chain, key, **inv):
    return node("act", {"trusted": trusted, "chain": chain.to_json(), "privateJwk": private_jwk(key),
                        "mandateId": chain.leaf["id"], "aud": AUD, **inv})


def child_of(parent, jwk, **kw):
    return create_mandate(agent_jwk=jwk, **{"actions": ["accounts.read"], "counterparties": ["acquaviva.example"],
                                            "limits": {"currency": "EUR", "per_operation": 0, "total": 0},
                                            "nbf": parent["nbf"], "exp": parent["exp"], **kw})


READ = {"action": "accounts.read", "counterparty": "acquaviva.example", "amount": {"value": 0, "currency": "EUR"}}


def test_root_agent_acts(approved):
    key, chain, trusted = approved
    assert act(trusted, chain, key, **READ) == {"decision": "ALLOW"}


@pytest.mark.parametrize("kms", [False, True], ids=["memory", "kms"])
def test_delegation_signed_in_python_is_accepted(approved, kms):
    key, chain, trusted = approved
    if kms:  # the delegating agent's key is held by a KMS: approve a root for that key
        signer = KmsSigner(FakeKms())
        out = node("root", {"agentJwk": signer.public_jwk, "mandate": {
            "actions": ["payments.transfer", "accounts.read"], "counterparties": ["acquaviva.example"],
            "limits": {"currency": "EUR", "per_operation": 100}, "ttlSeconds": 3600, "maxDepth": 1}})
        key, chain, trusted = signer, Chain.from_json(out["chain"]), out["trusted"]
    sub_key = AgentKey.generate()
    sub = delegate(key, chain, child_of(chain.leaf, sub_key.public_jwk))
    assert act(trusted, sub, sub_key, **READ) == {"decision": "ALLOW"}
    assert act(trusted, sub, sub_key, action="payments.transfer", counterparty="acquaviva.example",
               amount={"value": 100, "currency": "EUR"}) == {"decision": "DENY", "code": "ACTION_NOT_PERMITTED", "at": 1}


def test_two_hops(approved):
    key, chain, trusted = approved
    b, c = AgentKey.generate(), AgentKey.generate()
    sub = delegate(key, chain, child_of(chain.leaf, b.public_jwk, max_depth=1))
    subsub = delegate(b, sub, child_of(sub.leaf, c.public_jwk))
    assert act(trusted, subsub, c, **READ) == {"decision": "ALLOW"}


def test_verifier_checks_what_python_signed(approved):
    """A delegation signed by a key the parent mandate does not name is refused: the check is real."""
    key, chain, trusted = approved
    stranger, sub_key = AgentKey.generate(), AgentKey.generate()
    parent = chain.leaf
    forged = sign_jwt(stranger, {"alg": "ES256", "typ": "plenipo-delegation+jwt"},
                      {"mandate": child_of(parent, sub_key.public_jwk), "parent_id": parent["id"],
                       "parent_hash": mandate_hash(parent), "iat": NOW})
    d = act(trusted, chain.extend(forged), sub_key, **READ)
    assert (d["decision"], d.get("code")) == ("DENY", "DELEGATION_SIGNATURE_INVALID")
