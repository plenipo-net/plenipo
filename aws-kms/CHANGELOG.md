# Changelog of plenipo-aws-kms

## 0.1.0

First release (#38, #141, contributed by @lucarocchi). `awsKmsSigner({ client, keyId })` turns an AWS KMS key
with key spec `ECC_NIST_P256` and key usage `SIGN_VERIFY` into a Plenipo `ExternalSigner`: ES256 signatures
over the SHA-256 digest of the signing input (`MessageType: DIGEST`), each one checked against the key's
public key before Plenipo uses it. Works with `plenipo` 0.14 and later 0.x versions.
