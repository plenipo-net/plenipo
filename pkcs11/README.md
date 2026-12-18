# plenipo-pkcs11

A [Plenipo](../README.md) signer whose private key stays in an HSM or token reached through PKCS#11. It
returns an `ExternalSigner`, accepted wherever Plenipo signs: delegations, invocations, request objects,
status lists and audit log records.

```ts
import { pkcs11Signer } from 'plenipo-pkcs11';

const signer = await pkcs11Signer({
  module: '/usr/lib/softhsm/libsofthsm2.so', // the PKCS#11 library of your HSM
  token: 'plenipo',
  keyLabel: 'platform', // or keyId: '01', or both
  pin: process.env.HSM_PIN!, // from your secrets store, never from a file in the repository
});
// ... sign
await signer.close();
```

- The key: an EC key on P-256 (`CKA_EC_PARAMS` is the OID of prime256v1) with `CKA_SIGN`, and its public key
  object on the token with the same label and/or id. When the signer is built, it refuses any other key, a
  key without a public key object on the token, a key that needs the PIN again for each signature
  (`CKA_ALWAYS_AUTHENTICATE`), and a private and public key that are not a pair (checked with one test
  signature). Signatures are ES256.
- Calls: when the signer is built, one session and a user login, then the public key is read once from
  `CKA_EC_POINT`. One `C_SignInit` and `C_Sign` with `CKM_ECDSA` per signature, over the SHA-256 digest of
  the signing input, computed here; the token returns r‖s, the form JWS uses. Every signature is checked
  against the public key before Plenipo uses it.
- The key must be the only one that matches `keyLabel` and/or `keyId`.
- Signatures on one signer run one at a time, as a PKCS#11 session holds one operation. For more in
  parallel, build more signers on the same key.
- `close()` closes the session, and resolves without error when the session is already gone. The library
  is loaded and initialized once per process (with `CKF_OS_LOCKING_OK`, since signatures run on worker
  threads) and never finalized, so closing a signer does not affect other signers or other code that uses
  the same library. If other code initialized the library first without `CKF_OS_LOCKING_OK`, signatures
  still run on worker threads and nothing guarantees the library locks its own state: initialize it with
  that flag, or let this package initialize it.
- The PIN: PKCS#11 login is per token and per process. While another session of the process is logged in
  to the token, a new signer is not asked for the PIN again, so a wrong PIN is noticed only in a process
  where no other session is logged in. A wrong PIN uses up one of the token's attempts, and after a few
  the token locks: do not build the signer again after `CKR_PIN_INCORRECT` without fixing the PIN.
- A signer does not reconnect: after its session is lost (token removed, HSM failover, a session timeout, or
  other code logging out), every signature fails. Close it, then build a new signer, in this order: a library
  that was finalized and initialized again can give the new session the number of the old one, and closing
  the old signer late would close the new session.
- No `kid` in the JWS header unless you pass `kid`.

`plenipo` is a peer dependency. `pkcs11js` is a native module, built from source when the package is
installed: it needs a C++ toolchain (`build-essential` and Python on Linux, the Xcode command line tools on
macOS), and npm must be allowed to run its install script (newer npm versions warn about it). Tested on
Node 22 and 24, on Linux with SoftHSM2 in CI and on macOS. See
[docs/integration.md, section 9](../docs/integration.md#9-keys-in-a-kms-or-hsm).

## Tests

`npm test` runs the checks that need no PKCS#11 library. With one, the tests make their own SoftHSM
configuration and token in a temporary directory (no token on the machine is read or changed), then sign
for real, check that P-384, RSA, keys without `CKA_SIGN`, keys with `CKA_ALWAYS_AUTHENTICATE` and keys that
are not a pair are refused, check how signers share the library with other code, and run an invocation and
a delegation through `verifyAuthorization`:

```sh
apt install softhsm2   # or: brew install softhsm
PLENIPO_TEST_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so npm test
# macOS with Homebrew: PLENIPO_TEST_PKCS11_MODULE=$(brew --prefix)/lib/softhsm/libsofthsm2.so npm test
```

On macOS, a Node process that signed through Homebrew's SoftHSM can end with a segmentation fault when it
exits, after its work is done. At exit, pkcs11js unloads the library and with it OpenSSL, which SoftHSM
uses; OpenSSL had left a clean-up function for the worker thread that signed, and that thread runs it after
OpenSSL is gone. The tests are not affected. Not seen on Linux.
