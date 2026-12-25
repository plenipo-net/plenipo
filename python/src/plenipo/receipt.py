"""Decision receipts (experimental, docs/receipts.md): check offline what a verifier decided.

A receipt is a compact JWS signed by the verifier, `typ: plenipo-receipt+jwt` for a decision and
`plenipo-outcome+jwt` for how the action ended. An agent can keep them; anyone who trusts the verifier's key can
check them later. The payee is a salted digest unless the verifier chose to show it: its disclosure reveals it.

Format 0.2 says who decided (`by`: the verifier, or the service after the verifier allowed, with a code from a
closed list) and how a payment above a threshold was confirmed (`confirmed`: wallet or sca). Both formats are
accepted.
"""
from __future__ import annotations

import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .encoding import b64url_decode, sha256

RECEIPT_TYP = "plenipo-receipt+jwt"
OUTCOME_RECEIPT_TYP = "plenipo-outcome+jwt"
RECEIPT_VERSION = "0.2"
RECEIPT_VERSIONS = ("0.1", "0.2")
SERVICE_DENY_CODES = ("POLICY_DENIED", "PLATFORM_NOT_ADMITTED", "STEP_UP_DENIED", "STEP_UP_EXPIRED", "INVOCATION_MISMATCH", "SERVICE_REFUSED")
MAX_RECEIPT_LENGTH = 16 * 1024

_RECEIPT_MEMBERS = {
    "v", "iss", "iat", "jti", "service", "result", "code", "at", "invocation_hash", "chain_hash", "mandates", "action",
    "amount", "counterparty", "account", "principal", "reservation", "operation_reservation", "catalog", "audit",
}
_RECEIPT_MEMBERS_0_2 = {"by", "confirmed"}
_OUTCOME_MEMBERS = {"v", "iss", "iat", "jti", "receipt", "outcome"}


class ReceiptError(Exception):
    """Why a receipt is refused: `code` is MALFORMED, SIGNATURE_INVALID or UNTRUSTED."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _public_key(jwk: Any) -> ec.EllipticCurvePublicKey | None:
    """The P-256 key of a JWK, or None when it is not one: like the TypeScript checker, a bad key is skipped."""
    try:
        if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
            return None
        x = int.from_bytes(b64url_decode(jwk["x"]), "big")
        y = int.from_bytes(b64url_decode(jwk["y"]), "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    except (KeyError, TypeError, ValueError):
        return None


def _verify(token: str, typ: str, trusted_verifiers: list[dict]) -> dict:
    if not isinstance(token, str) or len(token) > MAX_RECEIPT_LENGTH or token.count(".") != 2:
        raise ReceiptError("MALFORMED", "not a receipt token, or too long")
    h, p, s = token.split(".")
    try:
        header = json.loads(b64url_decode(h))
        payload = json.loads(b64url_decode(p))
        signature = b64url_decode(s)
    except ValueError as e:
        raise ReceiptError("MALFORMED", "the receipt cannot be decoded") from e
    if not isinstance(header, dict) or header.get("typ") != typ or header.get("alg") != "ES256":
        raise ReceiptError("MALFORMED", f"expected typ {typ} and alg ES256")
    if not isinstance(payload, dict):
        raise ReceiptError("MALFORMED", "the receipt payload is not an object")
    keys = [t.get("jwk") for t in trusted_verifiers if isinstance(t, dict) and t.get("iss") == payload.get("iss")]
    if not keys:
        raise ReceiptError("UNTRUSTED", f"the receipt is signed by {payload.get('iss')}, which is not a trusted verifier")
    if len(signature) != 64:
        raise ReceiptError("SIGNATURE_INVALID", "an ES256 signature is 64 bytes")
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    for jwk in keys:
        key = _public_key(jwk)
        if key is None:
            continue
        try:
            key.verify(der, f"{h}.{p}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
            return payload
        except InvalidSignature:
            continue
    raise ReceiptError("SIGNATURE_INVALID", "the receipt signature does not verify with the keys of its verifier")


def _int(x: Any) -> bool:
    """As Number.isInteger in the TypeScript checker."""
    return not isinstance(x, bool) and (isinstance(x, int) or (isinstance(x, float) and x.is_integer()))


def _sd_or_value(x: Any) -> bool:
    return isinstance(x, dict) and len(x) == 1 and next(iter(x)) in ("_sd", "value") and isinstance(next(iter(x.values())), str)


def _shape(p: dict) -> list[str]:
    e: list[str] = []
    v2 = p.get("v") == "0.2"
    extra = set(p) - _RECEIPT_MEMBERS - (_RECEIPT_MEMBERS_0_2 if v2 else set())
    if extra:
        e.append(f"unknown member {', '.join(sorted(extra))}")
    if p.get("v") not in RECEIPT_VERSIONS:
        e.append("unsupported version")
    if v2:
        if p.get("by") not in ("verifier", "service"):
            e.append("by must be verifier or service")
        if p.get("by") == "service" and (p.get("result") != "DENY" or p.get("code") not in SERVICE_DENY_CODES):
            e.append("a decision by the service is a DENY with a service deny code")
        if p.get("by") == "verifier" and p.get("code") in SERVICE_DENY_CODES and p.get("code") != "INVOCATION_MISMATCH":
            e.append("a service deny code needs by: service")
        if "confirmed" in p and (p.get("result") != "ALLOW" or p["confirmed"] not in ("wallet", "sca")):
            e.append("confirmed is wallet or sca, on an ALLOW")
    for k in ("iss", "jti", "service", "invocation_hash", "chain_hash", "action"):
        if not isinstance(p.get(k), str):
            e.append(f"{k} must be a string")
    if not _int(p.get("iat")):
        e.append("iat must be an integer")
    if p.get("result") not in ("ALLOW", "DENY"):
        e.append("result must be ALLOW or DENY")
    if p.get("result") == "DENY" and not isinstance(p.get("code"), str):
        e.append("a DENY needs a code")
    if p.get("result") == "ALLOW" and ("code" in p or "at" in p):
        e.append("an ALLOW has no code")
    if "at" in p and not _int(p["at"]):
        e.append("at must be an integer")
    a = p.get("amount")
    if "amount" in p and not (isinstance(a, dict) and set(a) == {"value", "currency"} and _int(a["value"]) and isinstance(a["currency"], str)):
        e.append("amount is malformed")
    for k in ("principal", "reservation", "operation_reservation"):
        if k in p and not isinstance(p[k], str):
            e.append(f"{k} must be a string")
    au = p.get("audit")
    if "audit" in p and not (isinstance(au, dict) and set(au) == {"seq", "hash"} and _int(au["seq"]) and isinstance(au["hash"], str)):
        e.append("audit is malformed")
    if not isinstance(p.get("mandates"), list) or not all(isinstance(m, str) for m in p["mandates"]):
        e.append("mandates must be a list of ids")
    for k in ("counterparty", "account"):
        if k in p and not _sd_or_value(p[k]):
            e.append(f"{k} must be {{ _sd }} or {{ value }}")
    if p.get("result") == "DENY" and any(k in p for k in ("principal", "reservation", "operation_reservation")):
        e.append("a DENY has no principal or reservation")
    return e


def verify_receipt(token: str, trusted_verifiers: list[dict], disclosures: list[str] | None = None) -> dict:
    """Checks a decision receipt and returns `{"payload": ..., "revealed": {...}}`; raises `ReceiptError`.

    `trusted_verifiers` is a list of `{"iss": ..., "jwk": ...}`, as a verifier publishes it. Each disclosure must
    match a digest of the receipt; `revealed` maps the member it discloses to its value.
    """
    p = _verify(token, RECEIPT_TYP, trusted_verifiers)
    problems = _shape(p)
    if problems:
        raise ReceiptError("MALFORMED", "receipt: " + "; ".join(problems))
    revealed: dict[str, str] = {}
    for d in disclosures or []:
        try:
            parsed = json.loads(b64url_decode(d))
        except ValueError as e:
            raise ReceiptError("MALFORMED", "a disclosure cannot be decoded") from e
        if not isinstance(parsed, list) or len(parsed) != 3 or not all(isinstance(x, str) for x in parsed):
            raise ReceiptError("MALFORMED", "a disclosure must be [salt, name, value]")
        _, name, value = parsed
        slot = p.get(name)
        if name not in ("counterparty", "account") or not isinstance(slot, dict) or slot.get("_sd") != sha256(d):
            raise ReceiptError("MALFORMED", f"the disclosure of {name} does not match the receipt")
        revealed[name] = value
    return {"payload": p, "revealed": revealed}


def verify_outcome_receipt(token: str, trusted_verifiers: list[dict]) -> dict:
    """Checks an outcome receipt and returns its payload; `payload["receipt"]` is the `jti` of the decision."""
    p = _verify(token, OUTCOME_RECEIPT_TYP, trusted_verifiers)
    if (
        set(p) - _OUTCOME_MEMBERS
        or p.get("v") not in RECEIPT_VERSIONS
        or not all(isinstance(p.get(k), str) for k in ("iss", "jti", "receipt"))
        or not _int(p.get("iat"))
        or p.get("outcome") not in ("executed", "not_executed", "unknown")
    ):
        raise ReceiptError("MALFORMED", "outcome receipt is malformed")
    return p
