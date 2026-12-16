# plenipo-aws-kms

A [Plenipo](../README.md) signer whose private key stays in AWS KMS. It returns an `ExternalSigner`, accepted
wherever Plenipo signs: delegations, invocations, request objects, status lists and audit log records.

```ts
import { KMSClient } from '@aws-sdk/client-kms';
import { awsKmsSigner } from 'plenipo-aws-kms';

const signer = await awsKmsSigner({ client: new KMSClient({ region: 'eu-south-1' }), keyId: 'alias/plenipo-platform' });
```

- The key: key spec `ECC_NIST_P256`, key usage `SIGN_VERIFY`; any other key is refused when the signer is built.
  Signatures are ES256.
- Permissions: `kms:GetPublicKey` and `kms:Sign` on that key.
- Calls: `GetPublicKey` once when the signer is built, then one `Sign` per signature, with the digest of the
  signing input (`MessageType: DIGEST`). Every signature is checked against the public key before Plenipo uses
  it.
- An alias is resolved once, to the key it names when the signer is built.
- No `kid` in the JWS header unless you pass `kid`: the key ARN names the AWS account.

`@aws-sdk/client-kms` and `plenipo` are peer dependencies. See
[docs/integration.md, section 9](../docs/integration.md#9-keys-in-a-kms-or-hsm).

## Tests

`npm test` needs no AWS account and no network: it replays recorded responses and checks the requests the
adapter sends. There are two recordings: `test/fixtures/p256.json`, from local-kms, and
`test/fixtures/aws-eu-north-1.json`, from a real AWS KMS key (a small input, one over 4096 bytes, one with
non-ASCII characters). With a KMS endpoint it also signs for real, checks that P-384 and P-521 keys are
refused, and runs an invocation and a delegation through `verifyAuthorization`:

```sh
docker run -d -p 5006:8080 nsmithuk/local-kms
PLENIPO_TEST_KMS_ENDPOINT=http://127.0.0.1:5006 npm test
```

To record `p256.json` again: `PLENIPO_KMS_ENDPOINT=http://127.0.0.1:5006 npm run record`.
moto (5.2, December 2026) cannot be used for either: it hashes a `DIGEST` message again before signing it.

## Releases

The package is published on npm from this repository: a tag `aws-kms-vX.Y.Z` matching the version in
`package.json` runs `.github/workflows/aws-kms-release.yml`, which tests and publishes through npm trusted
publishing, with provenance. Changes are listed in [CHANGELOG.md](CHANGELOG.md).
