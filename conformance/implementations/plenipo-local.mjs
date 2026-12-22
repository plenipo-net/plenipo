// The library built from this repository (`npm run build` at the root first), to check unreleased code
// against the same vectors before it is published.
import { readFileSync } from 'node:fs';
import { InMemoryNonceStore, InMemorySpendingLedger, loadCatalog, verifyAuthorization } from '../../dist/index.js';

const pkg = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8'));

export const name = `plenipo ${pkg.version} (this repository)`;

export async function verify(vector, file) {
  // Catalogs (profile 0.3 draft): each signed catalog the verifier holds, loaded against the file's issuers.
  const catalogs = await Promise.all(
    (vector.verifier.catalogs ?? []).map((token) => loadCatalog(token, { issuers: file.catalogIssuers ?? [], now: vector.verifier.now })),
  );
  const d = await verifyAuthorization(vector.chain, vector.invocation, {
    trustedIssuers: file.trustedIssuers,
    audience: vector.verifier.audience,
    now: vector.verifier.now,
    nonces: new InMemoryNonceStore(),
    ledger: new InMemorySpendingLedger(),
    ...(vector.verifier.expected ? { expected: vector.verifier.expected } : {}),
    ...(catalogs.length ? { catalogs } : {}),
    ...(vector.verifier.requireCatalog ? { requireCatalog: true } : {}),
  });
  return { decision: d.decision, code: d.code, at: d.at };
}
