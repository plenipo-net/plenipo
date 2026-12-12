"""The Signer protocol: the agent key in memory, or kept in a KMS/HSM behind a small adapter."""
import pytest

from plenipo import AgentKey, Signer, sign_jwt
from es256 import FakeKms, KmsSigner, verify_es256


def test_agent_key_and_adapter_are_signers():
    assert isinstance(AgentKey.generate(), Signer)
    assert isinstance(KmsSigner(FakeKms()), Signer)


@pytest.mark.parametrize("make", [AgentKey.generate, lambda: KmsSigner(FakeKms())], ids=["memory", "kms"])
def test_sign_jwt(make):
    signer = make()
    token = sign_jwt(signer, {"alg": "ES256", "typ": "x"}, {"a": 1, "€": "è"})
    verify_es256(token, signer.public_jwk)


def test_der_signature_is_refused():
    class DerSigner(KmsSigner):
        def sign(self, data):
            return self.kms.sign_der(data)

    with pytest.raises(ValueError, match="der_to_raw"):
        sign_jwt(DerSigner(FakeKms()), {"alg": "ES256"}, {})


def test_pem_round_trip():
    key = AgentKey.generate()
    assert AgentKey.from_pem(key.to_pem()).public_jwk == key.public_jwk
    assert set(key.public_jwk) == {"kty", "crv", "x", "y"}
