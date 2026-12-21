"""The chain an agent holds (docs/spec.md sections 2 to 5) and the delegations it signs (section 4)."""
from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field

from .encoding import b64url_decode, canonicalize, mandate_hash, sha256
from .keys import Signer, decode_jwt, sign_jwt
from .scope import DEFAULT_MAX_LIFETIME, attenuation_violations, max_depth, validate_mandate

DELEGATION_TYP = "plenipo-delegation+jwt"
MAX_CHAIN_DELEGATIONS = 5


@dataclass
class Chain:
    """A mandate chain: the root authorisation the person approved in the wallet, then the delegations."""

    root: dict
    delegations: list[str] = field(default_factory=list)

    @classmethod
    def from_json(cls, data: dict | str) -> "Chain":
        d = json.loads(data) if isinstance(data, str) else data
        return cls(root=d["root"], delegations=list(d.get("delegations", [])))

    def to_json(self) -> dict:
        return {"root": self.root, "delegations": self.delegations}

    def hash(self) -> str:
        """chain_hash (section 5): the root members present, then every delegation in order."""
        root = {"transaction_data": self.root["transaction_data"], "presentation": self.root["presentation"]}
        for k in ("mandate", "presentations"):
            if k in self.root:
                root[k] = self.root[k]
        return sha256(canonicalize({"typ": "plenipo-chain", "root": root, "delegations": self.delegations}))

    @property
    def root_mandate(self) -> dict:
        if "mandate" in self.root:  # e-mandate root: the mandate travels beside the TS12 transaction data
            return self.root["mandate"]
        return json.loads(b64url_decode(self.root["transaction_data"]))["mandate"]

    @property
    def leaf(self) -> dict:
        """The mandate at the end of the chain: the one the holder of this chain acts under."""
        if not self.delegations:
            return self.root_mandate
        header, payload = decode_jwt(self.delegations[-1])
        if header.get("typ") != DELEGATION_TYP:
            raise ValueError(f"the last delegation is not a {DELEGATION_TYP}")
        return payload["mandate"]

    def extend(self, delegation: str) -> "Chain":
        return Chain(self.root, [*self.delegations, delegation])


def create_mandate(
    *,
    agent_jwk: dict,
    actions: list[str],
    counterparties: list[str] | None = None,
    accounts: list[dict] | None = None,
    limits: dict | None = None,
    nbf: int | None = None,
    exp: int | None = None,
    ttl_seconds: int = 7 * 24 * 3600,
    max_depth: int | None = None,
    purpose: str | None = None,
    status: dict | None = None,
    id: str | None = None,
    max_lifetime_seconds: int = DEFAULT_MAX_LIFETIME,
) -> dict:
    """A mandate (section 3) with the members in the order createMandate uses. Raises if it is not well formed."""
    nbf = int(time.time()) if nbf is None else nbf
    m: dict = {"v": "0.1", "id": id or str(uuid.uuid4()), "agent": {"jwk": agent_jwk}, "actions": actions}
    if counterparties is not None:  # an empty list is refused by validation, never dropped
        m["counterparties"] = counterparties
    if accounts is not None:
        m["accounts"] = [{"iban": a["iban"], "name": a["name"]} for a in accounts]
    if limits is not None:
        m["limits"] = limits
    m["nbf"] = nbf
    m["exp"] = nbf + ttl_seconds if exp is None else exp
    if max_depth is not None:
        m["delegation"] = {"max_depth": max_depth}
    if purpose:
        m["purpose"] = purpose
    if status is not None:
        m["status"] = status
    errors = validate_mandate(m, max_lifetime_seconds)
    if errors:
        raise ValueError("invalid mandate: " + "; ".join(errors))
    return m


def _same_key(a: dict, b: dict) -> bool:
    return all(a.get(k) == b.get(k) for k in ("kty", "crv", "x", "y"))


def delegate(
    signer: Signer,
    chain: Chain,
    child: dict,
    *,
    now: int | None = None,
    max_lifetime_seconds: int = DEFAULT_MAX_LIFETIME,
) -> Chain:
    """Signs `child` for a sub-agent with the key of the leaf mandate (section 4) and returns the sub-agent's chain.

    Refuses, before signing, everything a verifier would deny: a signer that is not the leaf agent, a child
    that is not well formed, a parent that allows no further hop, a sixth delegation, and a child that widens
    the parent.
    """
    parent = chain.leaf
    if not _same_key(parent["agent"]["jwk"], signer.public_jwk):
        raise ValueError("the signer is not the agent named in the leaf mandate")
    if isinstance(child, dict) and "catalog" in child:
        raise ValueError("a delegated mandate may not name a catalog: the profile binds the root")
    errors = validate_mandate(child, max_lifetime_seconds)
    if errors:
        raise ValueError("invalid child mandate: " + "; ".join(errors))
    if max_depth(parent) < 1:
        raise ValueError("parent mandate does not allow sub-delegation")
    if len(chain.delegations) >= MAX_CHAIN_DELEGATIONS:
        raise ValueError(f"a chain holds at most {MAX_CHAIN_DELEGATIONS} delegations")
    violations = attenuation_violations(parent, child)
    if violations:
        raise ValueError("child widens parent authority: " + "; ".join(violations))
    payload = {
        "mandate": child,
        "parent_id": parent["id"],
        "parent_hash": mandate_hash(parent),
        "iat": int(time.time()) if now is None else now,
    }
    return chain.extend(sign_jwt(signer, {"alg": "ES256", "typ": DELEGATION_TYP}, payload))
