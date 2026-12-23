"""Decision receipts (experimental): the vectors of test-vectors/receipts-0.1.json, checked offline in Python."""
import json
from pathlib import Path

import pytest

from plenipo import ReceiptError, verify_outcome_receipt, verify_receipt

FILE = json.loads((Path(__file__).resolve().parents[2] / "test-vectors" / "receipts-0.1.json").read_text())


@pytest.mark.parametrize("v", FILE["vectors"], ids=[v["id"] for v in FILE["vectors"]])
def test_receipt_vector(v):
    typ = json.loads(__import__("base64").urlsafe_b64decode(v["receipt"].split(".")[0] + "==")).get("typ")

    def check():
        if typ == "plenipo-outcome+jwt":
            return {"kind": "outcome", "payload": verify_outcome_receipt(v["receipt"], FILE["trustedVerifiers"])}
        return {"kind": "decision", **verify_receipt(v["receipt"], FILE["trustedVerifiers"], v.get("disclosures"))}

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
