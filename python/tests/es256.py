"""Test helpers: check an ES256 compact JWS, and a stand-in for a KMS."""
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from plenipo import b64url_decode, der_to_raw, public_jwk_from_key


def verify_es256(token: str, jwk: dict) -> None:
    """Raises InvalidSignature unless `token` is signed by the P-256 key `jwk`."""
    h, p, s = token.split(".")
    x, y = (int.from_bytes(b64url_decode(jwk[c]), "big") for c in ("x", "y"))
    sig = b64url_decode(s)
    assert len(sig) == 64
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key().verify(der, f"{h}.{p}".encode(), ec.ECDSA(hashes.SHA256()))


class FakeKms:
    """Holds the key out of reach, exports only the public PEM, returns DER signatures, like a cloud KMS."""

    def __init__(self):
        self._key = ec.generate_private_key(ec.SECP256R1())

    def public_pem(self) -> bytes:
        return self._key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign_der(self, data: bytes) -> bytes:
        return self._key.sign(data, ec.ECDSA(hashes.SHA256()))


class KmsSigner:
    """The adapter an integrator writes around a KMS client."""

    def __init__(self, kms: FakeKms):
        self.kms = kms
        self.public_jwk = public_jwk_from_key(serialization.load_pem_public_key(kms.public_pem()))

    def sign(self, data: bytes) -> bytes:
        return der_to_raw(self.kms.sign_der(data))
