"""Conventions of docs/spec.md section 1: base64url, RFC 8785 canonical JSON, hash()."""
from __future__ import annotations

import base64
import hashlib
import json
import math
from typing import Any


def b64url(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _number(n: int | float) -> str:
    if isinstance(n, bool):
        raise TypeError("bool is not a number")
    if isinstance(n, int):
        if abs(n) > 2**53 - 1:
            raise ValueError("integer outside the IEEE 754 safe range")
        return str(n)
    if not math.isfinite(n):
        raise ValueError("NaN and Infinity cannot be canonicalized")
    if n == 0:
        return "0"
    if n.is_integer() and abs(n) <= 2**53:  # beyond, the digits come from the shortest form, as in JavaScript
        return str(int(n))
    # ECMAScript Number::toString: shortest round-trip digits (repr gives them), then its layout rules.
    sign = "-" if n < 0 else ""
    digits, exp = _shortest(abs(n))
    k = len(digits)
    point = exp + k  # position of the decimal point relative to the digits
    if k <= point <= 21:
        body = digits + "0" * (point - k)
    elif 0 < point <= 21:
        body = digits[:point] + "." + digits[point:]
    elif -6 < point <= 0:
        body = "0." + "0" * (-point) + digits
    else:
        e = point - 1
        mant = digits[0] + ("." + digits[1:] if k > 1 else "")
        body = f"{mant}e{'+' if e >= 0 else '-'}{abs(e)}"
    return sign + body


def _shortest(x: float) -> tuple[str, int]:
    r = repr(x)
    mant, _, e = r.partition("e")
    exp = int(e) if e else 0
    whole, _, frac = mant.partition(".")
    digits = (whole + frac).lstrip("0")
    exp -= len(frac)
    stripped = digits.rstrip("0")
    exp += len(digits) - len(stripped)
    # leading zeros removed from `whole` (e.g. "0.001") do not move the exponent: exp counts from the right
    return stripped, exp


def _string(s: str) -> str:
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        # As the canonicalize package under the TypeScript library: a lone surrogate is not a character.
        raise ValueError("lone surrogate is not allowed") from None
    return json.dumps(s, ensure_ascii=False)


def canonicalize(value: Any) -> str:
    """RFC 8785 (JCS). Object keys are sorted by UTF-16 code units, as the RFC requires."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _number(value)
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize(v) for v in value) + "]"
    if isinstance(value, dict):
        for k in value:
            if not isinstance(k, str):
                raise TypeError("object keys must be strings")
        keys = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_string(k) + ":" + canonicalize(value[k]) for k in keys) + "}"
    raise TypeError(f"cannot canonicalize {type(value).__name__}")


def sha256(s: str) -> str:
    """hash(x) of the spec: SHA-256 of the UTF-8 bytes, base64url."""
    return b64url(hashlib.sha256(s.encode("utf-8")).digest())


def mandate_hash(mandate: dict) -> str:
    return sha256(canonicalize(mandate))
