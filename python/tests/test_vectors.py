"""What an agent computes must match, byte for byte, the test vectors of the profile (docs/spec.md section 10)."""
import json
from pathlib import Path

import pytest

from plenipo import Chain, canonicalize, decode_jwt, mandate_hash

VECTORS_DIR = Path(__file__).resolve().parents[2] / "test-vectors"
VECTORS = [v for name in ("plenipo-0.2.json", "plenipo-0.3.json") for v in json.loads((VECTORS_DIR / name).read_text())["vectors"]]
WITH_DELEGATIONS = [v for v in VECTORS if v["chain"]["delegations"]]


@pytest.mark.parametrize("v", VECTORS, ids=[v["id"] for v in VECTORS])
def test_chain_hash(v):
    _, payload = decode_jwt(v["invocation"])
    assert Chain.from_json(v["chain"]).hash() == payload["chain_hash"]


@pytest.mark.parametrize("v", WITH_DELEGATIONS, ids=[v["id"] for v in WITH_DELEGATIONS])
def test_parent_hash(v):
    chain = Chain.from_json(v["chain"])
    parent = chain.root_mandate
    for d in chain.delegations:
        _, payload = decode_jwt(d)
        assert payload["parent_id"] == parent["id"]
        assert payload["parent_hash"] == mandate_hash(parent)
        parent = payload["mandate"]


@pytest.mark.parametrize("v", VECTORS, ids=[v["id"] for v in VECTORS])
def test_leaf(v):
    _, payload = decode_jwt(v["invocation"])
    assert Chain.from_json(v["chain"]).leaf["id"] == payload["mandate"]


@pytest.mark.parametrize(
    "value,expected",
    [
        # RFC 8785 appendix B and section 3.2.3
        (1e30, "1e+30"), (4.50, "4.5"), (2e-3, "0.002"), (0.000001, "0.000001"), (1e-7, "1e-7"),
        (-0.0, "0"), (9007199254740991, "9007199254740991"), (333333333.3333333, "333333333.3333333"),
        (1e21, "1e+21"), (1e20, "100000000000000000000"), (5e-324, "5e-324"),
        ({"b": 1, "a": [True, None, "€\n"]}, '{"a":[true,null,"€\\n"],"b":1}'),
        ({"€": 1, "\U0001f600": 2, "דּ": 3}, '{"€":1,"\U0001f600":2,"דּ":3}'),
    ],
)
def test_canonicalize(value, expected):
    assert canonicalize(value) == expected


@pytest.mark.parametrize("value", [float("nan"), float("inf"), 2**53, {1: "a"}, object()])
def test_canonicalize_refuses(value):
    with pytest.raises((TypeError, ValueError)):
        canonicalize(value)


LONE = "\ud83d"  # a high surrogate without its low half: not a character, so it has no UTF-8 encoding


@pytest.mark.parametrize("value", ["a" + LONE, {"purpose": "a" + LONE}, {"a" + LONE: 1}, ["\ude00"]],
                         ids=["string", "value", "key", "low"])
def test_canonicalize_refuses_a_lone_surrogate(value):
    """JSON.stringify would escape it as \\udXXX; the canonicalize package under the TypeScript library refuses
    it, and so does this one, so a broken string never gets a hash (test_interop checks the TypeScript side)."""
    with pytest.raises(ValueError, match="lone surrogate"):
        canonicalize(value)


def test_a_surrogate_pair_is_one_character():
    pair = "\ud83d\ude00".encode("utf-16", "surrogatepass").decode("utf-16")
    assert pair == "\U0001f600" and canonicalize(pair) == '"\U0001f600"'
