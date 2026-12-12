"""ES256 agent keys (P-256). The private key never leaves the agent, or never leaves its KMS/HSM."""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from .encoding import b64url, b64url_decode


@runtime_checkable
class Signer(Protocol):
    """What an agent needs from its key: the public JWK and ES256 signatures.

    `sign` receives the JWS signing input and returns the ECDSA P-256 / SHA-256
    signature as raw r || s (64 bytes). A KMS or HSM that returns DER can
    convert with `der_to_raw`.
    """

    @property
    def public_jwk(self) -> dict: ...

    def sign(self, data: bytes) -> bytes: ...


def der_to_raw(der: bytes) -> bytes:
    """A DER-encoded ECDSA P-256 signature as raw r || s (RFC 7518 section 3.4)."""
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def public_jwk_from_key(public_key: ec.EllipticCurvePublicKey) -> dict:
    """The public JWK of a P-256 key, e.g. one loaded from the PEM a KMS exports."""
    if public_key.curve.name != "secp256r1":
        raise ValueError("an agent key is a P-256 key")
    n = public_key.public_numbers()
    return {"kty": "EC", "crv": "P-256", "x": b64url(n.x.to_bytes(32, "big")), "y": b64url(n.y.to_bytes(32, "big"))}


def sign_jwt(signer: Signer, header: dict, payload: dict) -> str:
    """Compact JWS, ES256, signed by any `Signer`."""
    signing_input = b64url(json.dumps(header, separators=(",", ":"))) + "." + b64url(
        json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    )
    signature = signer.sign(signing_input.encode("ascii"))
    if len(signature) != 64:
        raise ValueError("an ES256 signature is raw r || s, 64 bytes (use der_to_raw for DER)")
    return signing_input + "." + b64url(signature)


@dataclass(frozen=True)
class AgentKey:
    """A `Signer` that holds the private key in memory."""

    private_key: ec.EllipticCurvePrivateKey

    @classmethod
    def generate(cls) -> "AgentKey":
        return cls(ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def from_pem(cls, pem: bytes, password: bytes | None = None) -> "AgentKey":
        k = serialization.load_pem_private_key(pem, password)
        if not isinstance(k, ec.EllipticCurvePrivateKey) or k.curve.name != "secp256r1":
            raise ValueError("an agent key is a P-256 key")
        return cls(k)

    def to_pem(self) -> bytes:
        return self.private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )

    @property
    def public_jwk(self) -> dict:
        return public_jwk_from_key(self.private_key.public_key())

    def sign(self, data: bytes) -> bytes:
        return der_to_raw(self.private_key.sign(data, ec.ECDSA(hashes.SHA256())))

    def sign_jwt(self, header: dict, payload: dict) -> str:
        return sign_jwt(self, header, payload)


def decode_jwt(token: str) -> tuple[dict, dict]:
    """Header and payload of a compact JWS, without checking the signature."""
    h, p, _ = token.split(".")
    return json.loads(b64url_decode(h)), json.loads(b64url_decode(p))
