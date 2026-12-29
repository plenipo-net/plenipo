"""Plenipo for agents, in Python: hold the agent key and the mandate chain, delegate, and sign invocations
(docs/spec.md)."""
from .agent import Agent
from .chain import DELEGATION_TYP, MAX_CHAIN_DELEGATIONS, Chain, create_mandate, delegate
from .encoding import b64url, b64url_decode, canonicalize, mandate_hash, sha256
from .invocation import INVOCATION_TYP, META_KEY, Invocation, args_hash, invoke, new_idempotency_key
from .keys import AgentKey, Signer, decode_jwt, der_to_raw, public_jwk_from_key, sign_jwt
from .receipt import ReceiptError, verify_outcome_receipt, verify_receipt
from .scope import amount_problems, attenuation_violations, validate_mandate

__all__ = [
    "DELEGATION_TYP", "INVOCATION_TYP", "MAX_CHAIN_DELEGATIONS", "META_KEY", "Agent", "AgentKey", "Chain",
    "Invocation", "Signer", "amount_problems", "args_hash", "attenuation_violations", "b64url", "b64url_decode", "canonicalize",
    "create_mandate", "decode_jwt", "delegate", "der_to_raw", "invoke", "mandate_hash", "new_idempotency_key",
    "public_jwk_from_key", "ReceiptError", "sha256", "sign_jwt", "validate_mandate", "verify_outcome_receipt", "verify_receipt",
]
