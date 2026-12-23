"""Decision receipts (experimental): the vectors of test-vectors/receipts-0.1.json and receipts-0.2.json, checked offline in Python."""
import json
from pathlib import Path

import pytest

from plenipo import ReceiptError, verify_outcome_receipt, verify_receipt

VECTORS = Path(__file__).resolve().parents[2] / "test-vectors"
FILE = json.loads((VECTORS / "receipts-0.1.json").read_text())
FILE_0_2 = json.loads((VECTORS / "receipts-0.2.json").read_text())
CASES = [(FILE, v) for v in FILE["vectors"]] + [(FILE_0_2, v) for v in FILE_0_2["vectors"]]


@pytest.mark.parametrize("f,v", CASES, ids=[f"{f['format'].split()[1]}-{v['id']}" for f, v in CASES])
def test_receipt_vector(f, v):
    typ = json.loads(__import__("base64").urlsafe_b64decode(v["receipt"].split(".")[0] + "==")).get("typ")

    def check():
        if typ == "plenipo-outcome+jwt":
            return {"kind": "outcome", "payload": verify_outcome_receipt(v["receipt"], f["trustedVerifiers"])}
        return {"kind": "decision", **verify_receipt(v["receipt"], f["trustedVerifiers"], v.get("disclosures"))}

    if not v["expect"]["valid"]:
        with pytest.raises(ReceiptError) as e:
            check()
        assert e.value.code == v["expect"]["error"]
        return
    got = check()
    assert got["kind"] == v["expect"]["kind"]
    if "result" in v["expect"]:
        assert got["payload"]["result"] == v["expect"]["result"]
    if "code" in v["expect"]:
        assert got["payload"]["code"] == v["expect"]["code"]
    for k in ("by", "confirmed"):
        if k in v["expect"]:
            assert got["payload"][k] == v["expect"][k]
    if "revealed" in v["expect"]:
        assert got["revealed"] == v["expect"]["revealed"]


def test_a_bad_key_of_the_same_verifier_is_skipped():
    v = next(x for x in FILE["vectors"] if x["id"] == "allow")
    good = FILE["trustedVerifiers"][0]
    bad = {"iss": good["iss"], "jwk": {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}}
    assert verify_receipt(v["receipt"], [bad, good])["payload"]["result"] == "ALLOW"
    with pytest.raises(ReceiptError) as e:
        verify_receipt(v["receipt"], [bad])
    assert e.value.code == "SIGNATURE_INVALID"
