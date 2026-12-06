// The library built from this repository (`npm run build` at the root first), to check unreleased code
// against the same vectors before it is published.
import { readFileSync } from 'node:fs';
import { InMemoryNonceStore, InMemorySpendingLedger, verifyAuthorization } from '../../dist/index.js';

const pkg = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8'));

export const name = `plenipo ${pkg.version} (this repository)`;

export async function verify(vector, file) {
  const d = await verifyAuthorization(vector.chain, vector.invocation, {
    trustedIssuers: file.trustedIssuers,
    audience: vector.verifier.audience,
    now: vector.verifier.now,
    nonces: new InMemoryNonceStore(),
    ledger: new InMemorySpendingLedger(),
    ...(vector.verifier.expected ? { expected: vector.verifier.expected } : {}),
  });
  return { decision: d.decision, code: d.code, at: d.at };
}
