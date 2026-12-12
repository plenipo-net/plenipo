"""Plenipo for agents, in Python: hold the agent key and the mandate chain, and delegate (docs/spec.md)."""
from .chain import DELEGATION_TYP, MAX_CHAIN_DELEGATIONS, Chain, create_mandate, delegate
from .encoding import b64url, b64url_decode, canonicalize, mandate_hash, sha256
from .keys import AgentKey, Signer, decode_jwt, der_to_raw, public_jwk_from_key, sign_jwt
from .scope import attenuation_violations, validate_mandate

__all__ = [
    "DELEGATION_TYP", "MAX_CHAIN_DELEGATIONS", "AgentKey", "Chain", "Signer", "attenuation_violations",
    "b64url", "b64url_decode", "canonicalize", "create_mandate", "decode_jwt", "delegate", "der_to_raw",
    "mandate_hash", "public_jwk_from_key", "sha256", "sign_jwt", "validate_mandate",
]
