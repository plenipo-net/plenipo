"""What the agent signs before it acts (docs/spec.md section 5), and how it travels (sections 7 and 8)."""
from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import dataclass
from typing import Any

from .chain import Chain
from .encoding import b64url, canonicalize, sha256
from .keys import Signer, sign_jwt
from .scope import amount_problems

INVOCATION_TYP = "plenipo-invocation+jwt"
IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
META_KEY = "plenipo/authorization"
"""The member of the MCP request `_meta` that carries the chain and the invocation."""


def args_hash(args: Any) -> str:
    """args_hash of the invocation: the hash of the canonical JSON of the tool or API arguments."""
    return sha256(canonicalize({} if args is None else args))


def new_idempotency_key() -> str:
    """A fresh key for one intention of the agent: reuse it for every retry of that intention, never for another."""
    return uuid.uuid4().hex


def _compact(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


@dataclass(frozen=True)
class Invocation:
    """A signed invocation with the chain it is presented with, and the wallet confirmation when one is needed."""

    token: str
    chain: Chain
    confirmation: dict | None = None
    """A root authorization (`transaction_data`, `presentation`) the person approved for this payment, when the
    amount is above `limits.confirm_above` (section 6.2)."""

    def http_headers(self) -> dict[str, str]:
        """The HTTP binding (section 7): Plenipo-Chain, Plenipo-Invocation and, when present, Plenipo-Confirmation."""
        headers = {"Plenipo-Chain": b64url(_compact(self.chain.to_json())), "Plenipo-Invocation": self.token}
        if self.confirmation is not None:
            headers["Plenipo-Confirmation"] = b64url(_compact(_confirmation(self.confirmation)))
        return headers

    def mcp_meta(self) -> dict:
        """The MCP binding (section 8): merge it into the `_meta` of the tools/call request."""
        meta: dict = {"chain": self.chain.to_json(), "invocation": self.token}
        if self.confirmation is not None:
            meta["confirmation"] = _confirmation(self.confirmation)
        return {META_KEY: meta}


def _confirmation(c: dict) -> dict:
    # The two members the verifier reads, and nothing else, so that both bindings carry the same object.
    return {"transaction_data": c["transaction_data"], "presentation": c["presentation"]}


def invoke(
    signer: Signer,
    chain: Chain,
    *,
    aud: str,
    action: str,
    counterparty: str | None = None,
    amount: dict | None = None,
    args: Any = None,
    nonce: str | None = None,
    idempotency_key: str | None = None,
    confirmation: dict | None = None,
    now: int | None = None,
) -> Invocation:
    """Signs what the agent is about to do, as createInvocation does, with the key named in the leaf mandate.

    `aud` is the relying party (its URL or MCP server name). `nonce` is the one the relying party issued, if
    any; a random one otherwise. `args` binds the call arguments through args_hash. `idempotency_key`, the
    same for every retry of one intention, needs `args`; send it only to a service that keeps such keys.
    """
    jwk = signer.public_jwk
    leaf = chain.leaf
    if leaf["agent"]["jwk"].get("x") != jwk["x"] or leaf["agent"]["jwk"].get("y") != jwk["y"]:
        raise ValueError("the signer does not hold the key of the leaf mandate")
    if idempotency_key is not None:
        if not isinstance(idempotency_key, str) or not IDEMPOTENCY_KEY_RE.fullmatch(idempotency_key):
            raise ValueError("idempotency_key must be 16 to 128 base64url characters")
        if args is None:
            raise ValueError("idempotency_key requires args, so that the key covers the operation")
    if counterparty is not None and (not isinstance(counterparty, str) or not counterparty):
        raise ValueError("counterparty must be a non-empty string, or None when the action has none")
    if amount is not None:
        problems = amount_problems(amount) if isinstance(amount, dict) else ["amount must be an object"]
        if problems:
            raise ValueError("; ".join(problems))
    payload: dict = {"mandate": leaf["id"], "action": action}
    if counterparty is not None:
        payload["counterparty"] = counterparty
    if amount is not None:
        payload["amount"] = amount
    payload["aud"] = aud
    payload["nonce"] = str(uuid.uuid4()) if nonce is None else nonce
    payload["iat"] = int(time.time()) if now is None else now
    if args is not None:
        payload["args_hash"] = args_hash(args)
    payload["chain_hash"] = chain.hash()
    if idempotency_key is not None:
        payload["idem"] = idempotency_key
    return Invocation(sign_jwt(signer, {"alg": "ES256", "typ": INVOCATION_TYP}, payload), chain, confirmation)
