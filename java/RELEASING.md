# Releasing the Java package

The package goes to Maven Central through the Central Portal, from the workflow
[`.github/workflows/java-release.yml`](../.github/workflows/java-release.yml), on a tag `java-vX.Y.Z` that matches
the version in `pom.xml`. Java and Python are released together when they carry the same version.

## Once, before the first release

1. Create an account on <https://central.sonatype.com> and add the namespace `net.plenipo`. The portal shows a
   verification key: publish it as a TXT record on the domain `plenipo.net`, then press Verify.
2. Generate a user token (<https://central.sonatype.com/usertoken>, Generate User Token). It has a username and a
   password. The token of 25 December 2026, `github-actions-plenipo`, expires after six months: renew it before the end
   of June 2027 and replace the two secrets.
3. Create a signing key for the artifacts, for example `gpg --quick-generate-key "Plenipo releases <releases@plenipo.net>" ed25519 sign 2y`,
   and publish its public half: `gpg --keyserver keys.openpgp.org --send-keys <fingerprint>`.
4. In the repository settings, create the environment `maven-central`, limited to tags `java-v*`, with four secrets:
   `CENTRAL_USERNAME` and `CENTRAL_PASSWORD` (the token), `GPG_PRIVATE_KEY` (`gpg --armor --export-secret-keys <fingerprint>`)
   and `GPG_PASSPHRASE`.

Done on 25 December 2026: namespace verified (TXT record on plenipo.net), token, key
`B86C7C5605DA1F15C3AF1A0A6DE56D88402B7CC6` on keys.openpgp.org and keyserver.ubuntu.com, environment `maven-central`
with its four secrets and the tag rule `java-v*`.

## Each release

1. The release pull request sets the version in `java/pom.xml` and, for a joint release, in `python/pyproject.toml`.
2. After the merge, create the tag `java-vX.Y.Z` on the merge commit (and `python-vX.Y.Z` for a joint release).
3. The workflow runs the tests, builds the sources and javadoc jars, signs them and publishes. A version already on
   Maven Central cannot be replaced.
