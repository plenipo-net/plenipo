# Changelog of plenipo-pkcs11

## 0.1.0

First version (#39). `pkcs11Signer({ module, token, pin, keyLabel, keyId })` turns a P-256 key held in an HSM
or token reached through PKCS#11 into a Plenipo `ExternalSigner`: ES256 signatures with `CKM_ECDSA` over the
SHA-256 digest of the signing input, each one checked against the public key read from `CKA_EC_POINT` before
Plenipo uses it. Works with `plenipo` 0.14 and later 0.x versions. Tested on Node 22 and 24 against SoftHSM2.
