"""Delegation (docs/spec.md section 4): what the agent signs, and everything it refuses to sign."""
import time

import pytest

from plenipo import AgentKey, Chain, b64url, canonicalize, create_mandate, decode_jwt, delegate, mandate_hash, sign_jwt
from es256 import FakeKms, KmsSigner, verify_es256

NOW = int(time.time())


def root_chain(agent_jwk, **kw):
    """A chain whose root carries the mandate as transaction data. The presentation is not checked here."""
    m = create_mandate(agent_jwk=agent_jwk, **{
        "actions": ["payments.transfer", "accounts.read"], "counterparties": ["acquaviva.example", "*.lumen.example"],
        "limits": {"currency": "EUR", "per_operation": 15000, "total": 30000}, "nbf": NOW, "exp": NOW + 86400,
        "max_depth": 2, **kw})
    td = b64url(canonicalize({"type": "plenipo_mandate", "credential_ids": ["pid"], "mandate": m}))
    return Chain({"transaction_data": td, "presentation": "not-checked"})


def child_of(parent, agent_jwk, **kw):
    base = {"actions": ["accounts.read"], "counterparties": ["acquaviva.example"],
            "limits": {"currency": "EUR", "per_operation": 1000, "total": 2000}, "nbf": parent["nbf"], "exp": parent["exp"]}
    return create_mandate(agent_jwk=agent_jwk, **{**base, **kw})


@pytest.mark.parametrize("make", [AgentKey.generate, lambda: KmsSigner(FakeKms())], ids=["memory", "kms"])
def test_delegation_is_signed_by_the_leaf_agent(make):
    a, b = make(), AgentKey.generate()
    chain = root_chain(a.public_jwk)
    child = child_of(chain.leaf, b.public_jwk)
    sub = delegate(a, chain, child, now=NOW)
    assert len(sub.delegations) == 1 and sub.leaf == child and sub.hash() != chain.hash()
    header, payload = decode_jwt(sub.delegations[0])
    assert header == {"alg": "ES256", "typ": "plenipo-delegation+jwt"}
    assert payload == {"mandate": child, "parent_id": chain.leaf["id"], "parent_hash": mandate_hash(chain.leaf), "iat": NOW}
    verify_es256(sub.delegations[0], a.public_jwk)


def test_second_hop():
    a, b, c = AgentKey.generate(), AgentKey.generate(), AgentKey.generate()
    chain = root_chain(a.public_jwk)
    sub = delegate(a, chain, child_of(chain.leaf, b.public_jwk, actions=["accounts.read", "payments.transfer"], max_depth=1))
    subsub = delegate(b, sub, child_of(sub.leaf, c.public_jwk))
    _, p = decode_jwt(subsub.delegations[1])
    assert p["parent_hash"] == mandate_hash(sub.leaf)
    verify_es256(subsub.delegations[1], b.public_jwk)


@pytest.mark.parametrize("change,message", [
    ({"actions": ["payments.*"]}, "action payments.* is not covered"),
    ({"counterparties": ["telenord.example"]}, "counterparty telenord.example is not covered"),
    ({"counterparties": None}, "parent restricts counterparties"),
    ({"limits": {"currency": "EUR", "per_operation": 20000, "total": 2000}}, "limits.per_operation 20000 exceeds"),
    ({"limits": {"currency": "EUR", "per_operation": 1000}}, "parent sets limits.total"),
    ({"limits": {"currency": "USD", "per_operation": 1000, "total": 2000}}, "currency USD differs"),
    ({"exp_shift": 1}, "child expires after parent"),
    ({"max_depth": 2}, "child max_depth 2 exceeds 1"),
])
def test_widening_is_refused(change, message):
    a, b = AgentKey.generate(), AgentKey.generate()
    chain = root_chain(a.public_jwk)
    kw = dict(change)
    if "exp_shift" in kw:
        kw = {"exp": chain.leaf["exp"] + kw.pop("exp_shift")}
    child = child_of(chain.leaf, b.public_jwk, **kw)
    with pytest.raises(ValueError, match=message):
        delegate(a, chain, child)


def test_wildcard_counterparty_narrows():
    a, b = AgentKey.generate(), AgentKey.generate()
    chain = root_chain(a.public_jwk)
    delegate(a, chain, child_of(chain.leaf, b.public_jwk, counterparties=["billing.lumen.example"]))


def test_signer_must_be_the_leaf_agent():
    a, b = AgentKey.generate(), AgentKey.generate()
    chain = root_chain(a.public_jwk)
    with pytest.raises(ValueError, match="not the agent named in the leaf"):
        delegate(b, chain, child_of(chain.leaf, b.public_jwk))


def test_no_hop_left():
    a, b = AgentKey.generate(), AgentKey.generate()
    chain = root_chain(a.public_jwk, max_depth=0)
    with pytest.raises(ValueError, match="does not allow sub-delegation"):
        delegate(a, chain, child_of(chain.leaf, b.public_jwk))


def test_at_most_five_delegations():
    a = AgentKey.generate()
    chain = root_chain(a.public_jwk, max_depth=5)
    # five delegations signed directly, each to the same key, to reach the limit without max_depth running out
    for depth in range(4, -1, -1):
        child = child_of(chain.leaf, a.public_jwk, max_depth=depth, id=f"hop-{depth}-{NOW}")
        chain = delegate(a, chain, child)
    assert len(chain.delegations) == 5
    forced = Chain(chain.root, chain.delegations)
    with pytest.raises(ValueError, match="does not allow sub-delegation|at most 5"):
        delegate(a, forced, child_of(chain.leaf, a.public_jwk))


def test_sixth_delegation_refused_even_with_depth_left():
    a = AgentKey.generate()
    chain = root_chain(a.public_jwk, max_depth=5)
    leaf = chain.leaf
    fake = [sign_jwt(a, {"alg": "ES256", "typ": "plenipo-delegation+jwt"},
                     {"mandate": leaf, "parent_id": leaf["id"], "parent_hash": mandate_hash(leaf), "iat": NOW})] * 5
    with pytest.raises(ValueError, match="at most 5 delegations"):
        delegate(a, Chain(chain.root, fake), child_of(leaf, a.public_jwk, max_depth=4))


@pytest.mark.parametrize("child_change,message", [
    ({"purpose": " leading space"}, "purpose must not start or end with spaces"),
    ({"actions": ["Payments.Transfer"]}, "invalid action"),
    ({"counterparties": []}, "counterparties must be a non-empty array"),
])
def test_malformed_child_is_refused(child_change, message):
    a, b = AgentKey.generate(), AgentKey.generate()
    chain = root_chain(a.public_jwk)
    with pytest.raises(ValueError, match=message):
        child_of(chain.leaf, b.public_jwk, **child_change)


def test_unknown_member_in_child_is_refused():
    a, b = AgentKey.generate(), AgentKey.generate()
    chain = root_chain(a.public_jwk)
    child = {**child_of(chain.leaf, b.public_jwk), "daily_cap": 100}
    with pytest.raises(ValueError, match="unknown member daily_cap"):
        delegate(a, chain, child)


def test_private_key_in_child_is_refused():
    a, b = AgentKey.generate(), AgentKey.generate()
    chain = root_chain(a.public_jwk)
    child = child_of(chain.leaf, b.public_jwk)
    child["agent"]["jwk"] = {**child["agent"]["jwk"], "d": "secret"}
    with pytest.raises(ValueError, match="private key"):
        delegate(a, chain, child)


def test_child_with_a_lone_surrogate_is_refused_before_signing():
    a, b = AgentKey.generate(), AgentKey.generate()
    chain = root_chain(a.public_jwk)
    child = {**child_of(chain.leaf, b.public_jwk), "purpose": "Pay \ud83d"}
    with pytest.raises(ValueError):
        delegate(a, chain, child, now=NOW)


def test_catalog_member_is_validated_and_stays_on_the_root():
    from plenipo.scope import validate_mandate

    ref = {"uri": "https://bank.example/catalog", "hash": "A" * 43, "profile": "retail"}
    base = {
        "v": "0.1",
        "id": "mandate-catalog-1",
        "agent": {"jwk": {"kty": "EC", "crv": "P-256", "x": "x", "y": "y"}},
        "actions": ["payments.sepa"],
        "nbf": 1,
        "exp": 100,
    }
    assert validate_mandate({**base, "catalog": ref}) == []
    assert "catalog.hash must be the base64url SHA-256 of the signed catalog" in validate_mandate({**base, "catalog": {**ref, "hash": "x"}})
    assert "catalog.uri must be an https URI without fragment or credentials" in validate_mandate(
        {**base, "catalog": {**ref, "uri": "http://bank.example/catalog"}}
    )
    assert "unknown member catalog.extra" in validate_mandate({**base, "catalog": {**ref, "extra": 1}})
