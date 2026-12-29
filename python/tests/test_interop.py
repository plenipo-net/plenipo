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

from plenipo import (Agent, AgentKey, Chain, amount_problems, args_hash, attenuation_violations, b64url, create_mandate, delegate,
                     invoke, mandate_hash, new_idempotency_key, sign_jwt, validate_mandate)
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
    {**GOOD, "limits": {"currency": "EUR", "per_day": 100, "per_week": 300, "per_month": 900}},
    {**GOOD, "limits": {"currency": "EUR", "per_month": -1, "per_day": 1.5, "per_year": 5}},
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
    # A line break at the end of a value: a JavaScript pattern without the m flag refuses it, re.match did not.
    {**GOOD, "actions": ["payments.transfer\n"]},
    {**GOOD, "counterparties": ["acquaviva.example\n"]},
    {**GOOD, "limits": {"currency": "EUR\n", "total": 1}},
    {**GOOD, "accounts": [{"iban": "IT60X0542811101000000123456\n", "name": "x"}]},
    {**GOOD, "catalog": {"uri": "https://cat.example/", "hash": "A" * 43 + "\n", "profile": "retail\n"}},
    # Catalog URIs: only the form the WHATWG parser writes back is accepted.
    *({**GOOD, "catalog": {"uri": u, "hash": "A" * 43, "profile": "retail"}} for u in (
        "https://cat.example", "https://cat.example/", "https://Cat.example/x", "https://cat.example:443/x",
        "https://cat.example:8443/x", "https://cat.example/a b", "https://u@cat.example/", "https://cat.example/x#f",
        "https://cat.example/%7e", "https://cat.example/~", "https://cat.example/x?q=1", "https://cat.example/./x",
        "https://cat.example/a/../b", "https://xn--caf-dma.example/", "https://café.example/", "HTTPS://cat.example/",
        "https://cat.example/x?q=a b", "https://cat_1.example/", "https://192.168.0.1/", "https://192.168.000.1/",
        "https://cat.example/{x}", "http://cat.example/")),
    *({**GOOD, "status": {"status_list": {"uri": u, "idx": 1}}} for u in (
        "https://s.example", "https://u@s.example/x", "https://s.example:8443/x", "HTTPS://s.example/x",
        "https://S.example/x#a", "https://s.example:99999/x", "ftp://s.example/x")),
    # Values of the wrong type in error messages, as `shown` in src/scope.ts writes them.
    {k: v for k, v in GOOD.items() if k != "v"},
    {**GOOD, "v": ["0.1"]},
    {**GOOD, "v": 0.1},
    {**GOOD, "actions": [5, None, True, {"a": 1}, ["x"], 1.5]},
    {**GOOD, "counterparties": [7, False]},
    # An integral number written with a fraction is an integer for JavaScript.
    {**GOOD, "nbf": float(NOW), "limits": {"currency": "EUR", "total": 100.0}},
]
PARENT = MANDATES[1]
MONTHLY = {**GOOD, "limits": {"currency": "EUR", "per_month": 900}}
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
    (MONTHLY, {**MONTHLY, "limits": {"currency": "EUR", "per_month": 900, "per_day": 10}}),
    (MONTHLY, {**MONTHLY, "limits": {"currency": "EUR", "per_month": 901}}),
    (MONTHLY, {**MONTHLY, "limits": {"currency": "EUR", "per_day": 1}}),
    (MONTHLY, {**MONTHLY, "limits": {"per_month": 900}}),
]

ARGS = [None, {}, [], {"payee": "acquaviva.example", "amount_cents": 1234, "note": "€ \U0001f600 \n"},
        {"b": [1.5, 1e21, -0.0, True, None], "a": {"z": 1, "é": 2, "\U0001f600": 3}}, "text", 0,
        [2.0**60, 1e20, 0.1 + 0.2, 5e-324, 123456789.125, -1e-7]]


AMOUNTS = [{"value": 1000, "currency": "EUR"}, {"value": 1000.0, "currency": "EUR"}, {"value": 0, "currency": "JPY"},
           {"value": 2**53 - 1, "currency": "KWD"}, {"value": 2**53, "currency": "EUR"}, {"value": -1, "currency": "EUR"},
           {"value": 50.5, "currency": "EUR"}, {"value": "1000", "currency": "EUR"}, {"value": True, "currency": "EUR"},
           {"value": None, "currency": "EUR"}, {"value": 1000, "currency": "eur"}, {"value": 1000, "currency": "EURO"},
           {"value": 1000}, {"currency": "EUR"}, {}, {"value": 1000, "currency": "EUR", "unit": "major"},
           {"value": 1000, "currency": "EUR", "scale": 2, "unit": "minor"}]


def test_same_amount_rule_as_typescript():
    ts = node("crosscheck", {"mandates": [], "pairs": [], "chains": [], "amounts": AMOUNTS})
    assert [amount_problems(a) for a in AMOUNTS] == ts["amounts"]
    assert sum(1 for e in ts["amounts"] if not e) == 4


def test_same_rules_and_hashes_as_typescript():
    chains = [{"root": {"transaction_data": "td", "presentation": "p"}, "delegations": []},
              {"root": {"transaction_data": "td", "presentation": "p", "mandate": GOOD, "presentations": ["a", "b"]}, "delegations": ["x.y.z"]}]
    ts = node("crosscheck", {"mandates": MANDATES, "pairs": PAIRS, "chains": chains, "args": ARGS})
    assert [validate_mandate(m) for m in MANDATES] == ts["validate"]
    assert [mandate_hash(m) for m in MANDATES] == ts["mandateHash"]
    assert [attenuation_violations(p, c) for p, c in PAIRS] == ts["attenuation"]
    assert [Chain.from_json(c).hash() for c in chains] == ts["chainHash"]
    assert [args_hash(a) for a in ARGS] == ts["argsHash"]
    assert sum(1 for e in ts["validate"] if not e) == 19  # the corpus has good mandates as well as bad ones


def test_lone_surrogate_as_typescript():
    """A purpose with a lone surrogate: both validators count it as one UTF-16 unit, both refuse to hash it."""
    m = {**GOOD, "purpose": "Pay \ud83d"}
    ts = node("crosscheck", {"mandates": [m], "pairs": [], "chains": []})
    assert validate_mandate(m) == ts["validate"][0] == []
    assert ts["mandateHash"] == [None]
    with pytest.raises(ValueError, match="lone surrogate"):
        mandate_hash(m)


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


# Invocations signed here, verified by the TypeScript library: over the HTTP binding, the MCP binding, with
# idempotency keys and with a wallet confirmation.

PAYEE = "acquaviva.example"


def eur(cents):
    return {"value": cents, "currency": "EUR"}


def bill(cents, ref="water"):
    return {"payee": PAYEE, "amount_cents": cents, "reference": ref}


def pay(agent, cents, *, idem=None, args=None, aud=AUD, **kw):
    a = bill(cents) if args is None else args
    return agent.invoke(aud=aud, action="payments.transfer", counterparty=PAYEE, amount=eur(cents), args=a,
                        idempotency_key=idem, **kw)


def verify(trusted, *calls, idempotency=False):
    return node("verify", {"trusted": trusted, "aud": AUD, "idempotency": idempotency, "calls": list(calls)})


def http(inv, expected=None):
    return {"headers": inv.http_headers(), **({"expected": expected} if expected else {})}


@pytest.mark.parametrize("kms", [False, True], ids=["memory", "kms"])
def test_invocations_signed_in_python_over_http(approved, kms):
    key, chain, trusted = approved
    if kms:
        signer = KmsSigner(FakeKms())
        out = node("root", {"agentJwk": signer.public_jwk, "mandate": {
            "actions": ["payments.transfer", "accounts.read"], "counterparties": [PAYEE],
            "limits": {"currency": "EUR", "per_operation": 15000, "total": 30000}, "ttlSeconds": 3600}})
        key, chain, trusted = signer, Chain.from_json(out["chain"]), out["trusted"]
    agent = Agent(key, chain)
    read = agent.invoke(aud=AUD, action="accounts.read", args={})
    no_money = {"action": "accounts.read", "counterparty": None, "amount": None, "args": {}}
    assert verify(trusted,
                  http(read, no_money),
                  http(read, no_money),
                  http(pay(agent, 1234), {"action": "payments.transfer", "counterparty": PAYEE, "amount": eur(1234), "args": bill(1234)}),
                  http(pay(agent, 18000)),
                  http(agent.invoke(aud=AUD, action="payments.transfer", counterparty="evil.example", amount=eur(100))),
                  http(pay(agent, 100, aud="https://other-bank.example")),
                  http(pay(agent, 100), {"args": bill(100, "a different reference")}),
                  ) == [
        {"decision": "ALLOW"},
        {"decision": "DENY", "code": "REPLAY"},
        {"decision": "ALLOW"},
        {"decision": "DENY", "code": "LIMIT_PER_OPERATION", "at": 0},
        {"decision": "DENY", "code": "COUNTERPARTY_NOT_PERMITTED", "at": 0},
        {"decision": "DENY", "code": "AUDIENCE_MISMATCH"},
        {"decision": "DENY", "code": "INVOCATION_MISMATCH"},
    ]


def test_idempotency_keys(approved):
    """The same key on every retry of one payment: a retry after it ran is not run again; the key cannot be
    reused for another payment."""
    key, chain, trusted = approved
    agent = Agent(key, chain)
    idem = new_idempotency_key()
    assert verify(trusted,
                  http(pay(agent, 500, idem=idem)),
                  http(pay(agent, 500, idem=idem)),
                  http(pay(agent, 700, idem=idem, args=bill(700))),
                  http(pay(agent, 500, idem=new_idempotency_key())),
                  idempotency=True) == [
        {"decision": "ALLOW"},
        {"decision": "DENY", "code": "ALREADY_EXECUTED"},
        {"decision": "DENY", "code": "IDEMPOTENCY_CONFLICT"},
        {"decision": "ALLOW"},
    ]


def test_sub_agent_invokes_through_python_delegation(approved):
    key, chain, trusted = approved
    sub_key = AgentKey.generate()
    sub = Agent(sub_key, Agent(key, chain).delegate(child_of(chain.leaf, sub_key.public_jwk)))
    assert verify(trusted,
                  http(sub.invoke(aud=AUD, action="accounts.read", counterparty=PAYEE, amount=eur(0))),
                  http(pay(sub, 100))) == [
        {"decision": "ALLOW"},
        {"decision": "DENY", "code": "ACTION_NOT_PERMITTED", "at": 1},
    ]


def test_wallet_confirmation_above_the_threshold():
    key = AgentKey.generate()
    out = node("root", {"agentJwk": key.public_jwk, "mandate": {
        "actions": ["payments.transfer"], "counterparties": [PAYEE],
        "limits": {"currency": "EUR", "per_operation": 15000, "confirm_above": 5000}, "ttlSeconds": 3600},
        "confirm": {"action": "payments.transfer", "counterparty": PAYEE, "amount": eur(8000)}})
    agent, trusted = Agent(key, Chain.from_json(out["chain"])), out["trusted"]
    assert verify(trusted,
                  http(pay(agent, 8000)),
                  http(pay(agent, 8000, confirmation=out["confirmation"])),
                  http(pay(agent, 4000))) == [
        {"decision": "DENY", "code": "CONFIRMATION_REQUIRED"},
        {"decision": "ALLOW"},
        {"decision": "ALLOW"},
    ]


def test_mcp_binding_with_guard_tool(approved):
    """A tool wrapped with guardTool, called with the _meta built here: it runs once per payment, a retry
    gets the stored result, and a call outside the mandate never reaches the tool."""
    key, chain, trusted = approved
    agent = Agent(key, chain)
    idem = new_idempotency_key()
    calls = [(bill(1234), pay(agent, 1234, aud="bank-mcp", idem=idem)),
             (bill(1234), pay(agent, 1234, aud="bank-mcp", idem=idem)),
             (bill(18000), pay(agent, 18000, aud="bank-mcp", idem=new_idempotency_key())),
             (bill(999), pay(agent, 100, aud="bank-mcp", args=bill(999), idem=new_idempotency_key()))]
    r = node("mcp", {"trusted": trusted, "aud": "bank-mcp", "tool": {"action": "payments.transfer", "money": True},
                     "calls": [{"args": a, "meta": inv.mcp_meta()} for a, inv in calls]})
    first, retry, over, mismatch = r["results"]
    assert r["executed"] == 1
    assert first["content"][0]["text"] == retry["content"][0]["text"] == "done 1" and retry["_meta"]["plenipo/replay"]
    assert over["structuredContent"]["plenipo"]["code"] == "LIMIT_PER_OPERATION"
    assert mismatch["structuredContent"]["plenipo"]["code"] == "INVOCATION_MISMATCH"
