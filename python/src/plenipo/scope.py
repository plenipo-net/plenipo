"""Mandate rules (docs/spec.md sections 3 and 4), ported from src/scope.ts: a well-formed mandate, and a child
that narrows its parent, never widens it."""
from __future__ import annotations

import re
import unicodedata
from typing import Any
from urllib.parse import urlsplit

MANDATE_VERSION = "0.1"
MAX_DEPTH = 5
MAX_OPERATIONS = 1_000_000
PERIOD_LIMITS = ("per_day", "per_week", "per_month")
MAX_PURPOSE_LENGTH = 500
MAX_ACCOUNTS = 20
MAX_ACCOUNT_NAME_LENGTH = 140
DEFAULT_MAX_LIFETIME = 90 * 24 * 3600

ACTION_RE = re.compile(r"^(\*|[a-z0-9_-]+(\.[a-z0-9_-]+)*(\.\*)?)$")
HOST_RE = re.compile(r"^(\*\.)?([a-z0-9-]+\.)*[a-z0-9-]+$")
CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
IBAN_RE = re.compile(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$")
MAX_SAFE_INTEGER = 2**53 - 1

MANDATE_MEMBERS = {
    "mandate": ("v", "id", "agent", "actions", "counterparties", "accounts", "limits", "nbf", "exp", "delegation", "purpose", "status", "principal", "catalog"),
    "account": ("iban", "name"),
    "agent": ("jwk",),
    "limits": ("currency", "per_operation", "total", *PERIOD_LIMITS, "max_operations", "confirm_above"),
    "delegation": ("max_depth",),
    "status": ("status_list",),
    "status_list": ("uri", "idx"),
}


def action_covers(pattern: str, action: str) -> bool:
    if pattern in ("*", action):
        return True
    if pattern.endswith(".*"):
        base = pattern[:-2]
        return action == base or action.startswith(base + ".")
    return False


def host_covers(pattern: str, host: str) -> bool:
    p, h = pattern.lower(), host.lower()
    if p == h:
        return True
    if p.startswith("*."):
        base = p[2:]
        target = h[2:] if h.startswith("*.") else h
        return target == base or target.endswith("." + base)
    return False


def max_depth(m: dict) -> int:
    return (m.get("delegation") or {}).get("max_depth", 0)


def attenuation_violations(parent: dict, child: dict) -> list[str]:
    v: list[str] = []
    for a in child["actions"]:
        if not any(action_covers(p, a) for p in parent["actions"]):
            v.append(f"action {a} is not covered by the parent")
    if "counterparties" in parent:
        if "counterparties" not in child:
            v.append("parent restricts counterparties but child does not")
        else:
            for c in child["counterparties"]:
                if not any(host_covers(p, c) for p in parent["counterparties"]):
                    v.append(f"counterparty {c} is not covered by the parent")
    if "accounts" in parent:
        if "accounts" not in child:
            v.append("parent restricts accounts but child does not")
        else:
            for a in child["accounts"]:
                p = next((x for x in parent["accounts"] if x["iban"] == a["iban"]), None)
                if p is None:
                    v.append(f"account {a['iban']} is not covered by the parent")
                elif p["name"] != a["name"]:
                    v.append(f"account {a['iban']} names another holder than the parent")
    if "limits" in parent:
        pl, cl = parent["limits"], child.get("limits")
        if cl is None:
            v.append("parent has limits but child does not")
        else:
            if cl.get("currency") != pl.get("currency"):
                v.append(f"currency {cl.get('currency')} differs from parent {pl.get('currency')}")
            for k in ("per_operation", "total", *PERIOD_LIMITS, "max_operations", "confirm_above"):
                if k not in pl:
                    continue
                if k not in cl:
                    v.append(f"parent sets limits.{k} but child does not")
                elif cl[k] > pl[k]:
                    v.append(f"limits.{k} {cl[k]} exceeds parent {pl[k]}")
    if child["nbf"] < parent["nbf"]:
        v.append("child starts before parent")
    if child["exp"] > parent["exp"]:
        v.append("child expires after parent")
    if max_depth(parent) >= 1 and max_depth(child) > max_depth(parent) - 1:
        v.append(f"child max_depth {max_depth(child)} exceeds {max_depth(parent) - 1}")
    return v


def _utf16_len(s: str) -> int:
    """String length as JavaScript counts it, so the limits match the TypeScript library."""
    return len(s.encode("utf-16-le", "surrogatepass")) // 2


def _is_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _is_safe_int(x: Any) -> bool:
    return _is_int(x) and abs(x) <= MAX_SAFE_INTEGER


def _has_control(s: str) -> bool:
    return any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in s)


def _stray_spaces(s: str) -> bool:
    return bool(s) and (s[0].isspace() or s[-1].isspace() or any(a.isspace() and b.isspace() for a, b in zip(s, s[1:])))


def normalize_iban(value: Any) -> str | None:
    """An IBAN in its electronic form (uppercase, no spaces), or None when it is not a valid IBAN (mod 97)."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    iban = value.replace(" ", "").upper()
    if not IBAN_RE.match(iban):
        return None
    rest = 0
    for ch in iban[4:] + iban[:4]:
        for d in str(ord(ch) - 55) if ch >= "A" else ch:
            rest = (rest * 10 + int(d)) % 97
    return iban if rest == 1 else None


def _unknown_members(x: dict) -> list[str]:
    found: list[str] = []

    def check(o: Any, kind: str, path: str) -> None:
        if isinstance(o, dict):
            found.extend(f"unknown member {path}{k}" for k in o if k not in MANDATE_MEMBERS[kind])

    check(x, "mandate", "")
    check(x.get("agent"), "agent", "agent.")
    check(x.get("limits"), "limits", "limits.")
    check(x.get("delegation"), "delegation", "delegation.")
    check(x.get("status"), "status", "status.")
    if isinstance(x.get("accounts"), list):
        for i, a in enumerate(x["accounts"]):
            check(a, "account", f"accounts[{i}].")
    if isinstance(x.get("status"), dict):
        check(x["status"].get("status_list"), "status_list", "status.status_list.")
    return found


def _validate_accounts(accounts: Any) -> list[str]:
    if not isinstance(accounts, list) or not accounts or len(accounts) > MAX_ACCOUNTS:
        return [f"accounts must be a non-empty array of at most {MAX_ACCOUNTS} entries when present"]
    e: list[str] = []
    seen: set[str] = set()
    for i, a in enumerate(accounts):
        if not isinstance(a, dict):
            e.append(f"accounts[{i}] is not an object")
            continue
        iban, name = a.get("iban"), a.get("name")
        if not isinstance(iban, str) or normalize_iban(iban) != iban:
            e.append(f"accounts[{i}].iban must be a valid IBAN, uppercase and without spaces")
        elif iban in seen:
            e.append(f"accounts[{i}].iban is listed twice")
        else:
            seen.add(iban)
        if not isinstance(name, str) or not name or _utf16_len(name) > MAX_ACCOUNT_NAME_LENGTH:
            e.append(f"accounts[{i}].name must be 1 to {MAX_ACCOUNT_NAME_LENGTH} characters")
        elif _has_control(name) or _stray_spaces(name):
            e.append(f"accounts[{i}].name must not contain control or format characters or stray spaces")
    return e


def _validate_limits(lim: Any) -> list[str]:
    if not isinstance(lim, dict):
        return ["limits is not an object"]
    e: list[str] = []
    if not isinstance(lim.get("currency"), str) or not CURRENCY_RE.match(lim["currency"]):
        e.append("limits.currency must be an ISO 4217 code")
    for k in ("per_operation", "total", *PERIOD_LIMITS, "confirm_above"):
        if k in lim and (not _is_safe_int(lim[k]) or lim[k] < 0):
            e.append(f"limits.{k} must be a non-negative integer in minor units")
    if "max_operations" in lim and (not _is_safe_int(lim["max_operations"]) or not 1 <= lim["max_operations"] <= MAX_OPERATIONS):
        e.append(f"limits.max_operations must be an integer from 1 to {MAX_OPERATIONS}")
    if not any(k in lim for k in ("per_operation", "total", *PERIOD_LIMITS, "max_operations", "confirm_above")):
        e.append("limits needs per_operation, total, per_day, per_week, per_month, max_operations or confirm_above")
    return e


def _is_status_reference(x: Any) -> bool:
    if not isinstance(x, dict) or not isinstance(x.get("status_list"), dict):
        return False
    sl = x["status_list"]
    uri, idx = sl.get("uri"), sl.get("idx")
    if not isinstance(uri, str) or _utf16_len(uri) > 2048 or not _is_safe_int(idx) or idx < 0:
        return False
    try:
        u = urlsplit(uri)
    except ValueError:
        return False
    return u.scheme == "https" and bool(u.hostname)


def validate_mandate(m: Any, max_lifetime_seconds: int = DEFAULT_MAX_LIFETIME) -> list[str]:
    """Problems with a mandate, as validateMandate in the TypeScript library; empty means well formed."""
    if not isinstance(m, dict):
        return ["mandate is not an object"]
    e: list[str] = []
    if m.get("v") != MANDATE_VERSION:
        e.append(f"unsupported version {m.get('v')}")
    e.extend(_unknown_members(m))
    if not isinstance(m.get("id"), str) or _utf16_len(m["id"]) < 8:
        e.append("id missing or too short")
    agent = m.get("agent")
    if not isinstance(agent, dict) or not isinstance(agent.get("jwk"), dict):
        e.append("agent.jwk missing")
    elif "d" in agent["jwk"]:
        e.append("agent.jwk contains a private key")
    actions = m.get("actions")
    if not isinstance(actions, list) or not actions:
        e.append("actions missing")
    else:
        e.extend(f"invalid action {a}" for a in actions if not isinstance(a, str) or not ACTION_RE.match(a))
    if "counterparties" in m:
        cps = m["counterparties"]
        if not isinstance(cps, list) or not cps:
            e.append("counterparties must be a non-empty array when present")
        else:
            e.extend(f"invalid counterparty {c}" for c in cps if not isinstance(c, str) or not HOST_RE.match(c.lower()))
    if "accounts" in m:
        e.extend(_validate_accounts(m["accounts"]))
    if "limits" in m:
        e.extend(_validate_limits(m["limits"]))
    nbf, exp = m.get("nbf"), m.get("exp")
    if not _is_int(nbf):
        e.append("nbf missing")
    if not _is_int(exp):
        e.append("exp missing")
    if _is_int(nbf) and _is_int(exp):
        if exp <= nbf:
            e.append("exp must be after nbf")
        if exp - nbf > max_lifetime_seconds:
            e.append(f"lifetime exceeds {max_lifetime_seconds} seconds")
    if "delegation" in m:
        d = m["delegation"]
        if not isinstance(d, dict) or not _is_int(d.get("max_depth")) or not 0 <= d["max_depth"] <= MAX_DEPTH:
            e.append(f"delegation.max_depth must be an integer between 0 and {MAX_DEPTH}")
    if "purpose" in m:
        p = m["purpose"]
        if not isinstance(p, str):
            e.append("purpose must be a string")
        elif _utf16_len(p) > MAX_PURPOSE_LENGTH:
            e.append(f"purpose must be at most {MAX_PURPOSE_LENGTH} characters")
        elif _has_control(p):
            e.append("purpose must not contain control, format or line separator characters")
        elif _stray_spaces(p):
            e.append("purpose must not start or end with spaces or contain consecutive spaces")
    if "status" in m and not _is_status_reference(m["status"]):
        e.append("status must be { status_list: { uri, idx } }")
    if "catalog" in m:
        e.extend(catalog_reference_problems(m["catalog"]))
    return e


CATALOG_HASH_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
CATALOG_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def catalog_reference_problems(r: Any) -> list[str]:
    """Problems with the catalog member of a mandate (spec section 2.5), as catalogReferenceProblems in TypeScript."""
    if not isinstance(r, dict):
        return ["catalog must be { uri, hash, profile }"]
    e = [f"unknown member catalog.{k}" for k in r if k not in ("uri", "hash", "profile")]
    uri = r.get("uri")
    ok = False
    if isinstance(uri, str) and len(uri) <= 2048:
        parsed = urlsplit(uri)
        ok = (
            parsed.scheme == "https"
            and bool(parsed.hostname)
            and "@" not in parsed.netloc
            and parsed.fragment == ""
            and "#" not in uri
            and " " not in uri
        )
    if not ok:
        e.append("catalog.uri must be an https URI without fragment or credentials")
    h = r.get("hash")
    if not isinstance(h, str) or not CATALOG_HASH_RE.match(h):
        e.append("catalog.hash must be the base64url SHA-256 of the signed catalog")
    prof = r.get("profile")
    if not isinstance(prof, str) or not CATALOG_ID_RE.match(prof):
        e.append("catalog.profile must be a profile id")
    return e
