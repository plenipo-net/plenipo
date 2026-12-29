"""Invocations (docs/spec.md section 5) and their bindings (sections 7 and 8): what the agent signs and sends."""
import json
import time

import pytest

from plenipo import (Agent, AgentKey, Chain, INVOCATION_TYP, META_KEY, args_hash, b64url, b64url_decode, canonicalize,
                     create_mandate, decode_jwt, invoke, new_idempotency_key, sha256)
from plenipo.invocation import IDEMPOTENCY_KEY_RE
from es256 import FakeKms, KmsSigner, verify_es256

NOW = int(time.time())
AUD = "https://bank.example/psd2"
PAY = {"payee": "acquaviva.example", "amount_cents": 1234, "reference": "water"}


def chain_for(jwk, **kw):
    m = create_mandate(agent_jwk=jwk, **{"actions": ["payments.transfer", "accounts.read"],
                                         "counterparties": ["acquaviva.example"],
                                         "limits": {"currency": "EUR", "per_operation": 15000}, "nbf": NOW,
                                         "exp": NOW + 3600, "max_depth": 1, **kw})
    td = b64url(canonicalize({"type": "plenipo_mandate", "credential_ids": ["pid"], "mandate": m}))
    return Chain({"transaction_data": td, "presentation": "not-checked"})


@pytest.mark.parametrize("make", [AgentKey.generate, lambda: KmsSigner(FakeKms())], ids=["memory", "kms"])
def test_payload_in_the_order_of_create_invocation(make):
    key = make()
    chain = chain_for(key.public_jwk)
    idem = new_idempotency_key()
    inv = invoke(key, chain, aud=AUD, action="payments.transfer", counterparty="acquaviva.example",
                 amount={"value": 1234, "currency": "EUR"}, args=PAY, nonce="n-1", idempotency_key=idem, now=NOW)
    header, payload = decode_jwt(inv.token)
    assert header == {"alg": "ES256", "typ": INVOCATION_TYP}
    assert list(payload.items()) == [
        ("mandate", chain.leaf["id"]), ("action", "payments.transfer"), ("counterparty", "acquaviva.example"),
        ("amount", {"value": 1234, "currency": "EUR"}), ("aud", AUD), ("nonce", "n-1"), ("iat", NOW),
        ("args_hash", sha256(canonicalize(PAY))), ("chain_hash", chain.hash()), ("idem", idem)]
    verify_es256(inv.token, key.public_jwk)


def test_optional_members_are_left_out():
    key = AgentKey.generate()
    inv = invoke(key, chain_for(key.public_jwk), aud=AUD, action="accounts.read")
    _, payload = decode_jwt(inv.token)
    assert set(payload) == {"mandate", "action", "aud", "nonce", "iat", "chain_hash"}
    assert len(payload["nonce"]) == 36  # a random UUID when the relying party issued none


@pytest.mark.parametrize("counterparty", ["", 7])
def test_empty_or_non_string_counterparty_is_refused(counterparty):
    key = AgentKey.generate()
    with pytest.raises(ValueError, match="non-empty string"):
        invoke(key, chain_for(key.public_jwk), aud=AUD, action="payments.create", counterparty=counterparty)


@pytest.mark.parametrize("amount", [
    {"value": 1000, "currency": "EUR", "unit": "major"},
    {"value": 50.5, "currency": "EUR"},
    {"value": -1, "currency": "EUR"},
    {"value": True, "currency": "EUR"},
    {"value": 1000, "currency": "eur"},
    {"value": 1000},
    [1000, "EUR"],
])
def test_amount_the_verifier_would_refuse_is_not_signed(amount):
    key = AgentKey.generate()
    with pytest.raises(ValueError, match="amount"):
        invoke(key, chain_for(key.public_jwk), aud=AUD, action="payments.create", counterparty="acquaviva.example", amount=amount)


def test_args_hash():
    assert args_hash(None) == args_hash({}) == sha256("{}")
    assert args_hash({"b": 1, "a": [1, "€"]}) == sha256('{"a":[1,"€"],"b":1}')


def test_idempotency_key():
    keys = {new_idempotency_key() for _ in range(100)}
    assert len(keys) == 100 and all(IDEMPOTENCY_KEY_RE.match(k) and len(k) == 32 for k in keys)


@pytest.mark.parametrize("kw, why", [
    ({"idempotency_key": "x" * 32}, "requires args"),
    ({"idempotency_key": "short", "args": {}}, "16 to 128"),
    ({"idempotency_key": "with spaces in it!", "args": {}}, "16 to 128"),
    ({"idempotency_key": "x" * 129, "args": {}}, "16 to 128"),
])
def test_bad_idempotency_key_is_refused(kw, why):
    key = AgentKey.generate()
    with pytest.raises(ValueError, match=why):
        invoke(key, chain_for(key.public_jwk), aud=AUD, action="payments.transfer", **kw)


def test_only_the_leaf_agent_signs():
    key, other = AgentKey.generate(), AgentKey.generate()
    with pytest.raises(ValueError, match="leaf mandate"):
        invoke(other, chain_for(key.public_jwk), aud=AUD, action="accounts.read")


def test_http_headers():
    key = AgentKey.generate()
    chain = chain_for(key.public_jwk, purpose="Bollette di casa, €")
    inv = invoke(key, chain, aud=AUD, action="accounts.read")
    h = inv.http_headers()
    assert set(h) == {"Plenipo-Chain", "Plenipo-Invocation"} and h["Plenipo-Invocation"] == inv.token
    assert "=" not in h["Plenipo-Chain"]
    assert json.loads(b64url_decode(h["Plenipo-Chain"])) == chain.to_json()
    confirmation = {"transaction_data": "td", "presentation": "p", "other": "dropped"}
    h = invoke(key, chain, aud=AUD, action="accounts.read", confirmation=confirmation).http_headers()
    assert json.loads(b64url_decode(h["Plenipo-Confirmation"])) == {"transaction_data": "td", "presentation": "p"}


def test_mcp_meta():
    key = AgentKey.generate()
    chain = chain_for(key.public_jwk)
    inv = invoke(key, chain, aud="bank-mcp", action="accounts.read")
    assert inv.mcp_meta() == {META_KEY: {"chain": chain.to_json(), "invocation": inv.token}}
    c = {"transaction_data": "td", "presentation": "p", "other": "dropped"}
    meta = invoke(key, chain, aud="bank-mcp", action="accounts.read", confirmation=c).mcp_meta()[META_KEY]
    assert meta["confirmation"] == {"transaction_data": "td", "presentation": "p"}  # as in the HTTP binding


def test_agent():
    key, sub = AgentKey.generate(), AgentKey.generate()
    chain = chain_for(key.public_jwk)
    with pytest.raises(ValueError, match="another agent key"):
        Agent(sub, chain)
    agent = Agent(key, chain)
    assert agent.mandate == chain.leaf
    _, payload = decode_jwt(agent.invoke(aud=AUD, action="accounts.read", nonce="n", now=NOW).token)
    assert payload["mandate"] == chain.leaf["id"] and payload["chain_hash"] == chain.hash()
    child = create_mandate(agent_jwk=sub.public_jwk, actions=["accounts.read"], counterparties=["acquaviva.example"],
                           limits={"currency": "EUR", "per_operation": 0}, nbf=NOW, exp=NOW + 3600)
    sub_agent = Agent(sub, agent.delegate(child, now=NOW))
    assert sub_agent.mandate == child and len(sub_agent.chain.delegations) == 1
    with pytest.raises(ValueError, match="widens"):  # the checks of delegate() apply
        agent.delegate({**child, "actions": ["payments.transfer", "cards.block"]})
