// The reference adapter: the plenipo package installed from npm (the version pinned in package.json).
// Another implementation plugs into run.mjs with a module of the same shape (see README.md).
import { readFileSync } from 'node:fs';
import * as lib from 'plenipo';
import { InMemoryNonceStore, InMemorySpendingLedger, loadCatalog, verifyAuthorization } from 'plenipo';
import { sequenceVerifier } from './sequences.mjs';

// The package exports no ./package.json: read it from the installed copy next to this runner.
const pkg = JSON.parse(readFileSync(new URL('../node_modules/plenipo/package.json', import.meta.url), 'utf8'));

export const name = `plenipo ${pkg.version} (npm)`;

/**
 * Verifies one vector as the file's notes say: the listed trusted issuers, a fresh nonce store and
 * spending ledger, no idempotency store, no revocation, at verifier.now.
 */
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

/** Sequence vectors (test-vectors/plenipo-0.3-sequences.json): one result per step, read as `sequences.mjs` says. */
export const verifySequence = sequenceVerifier(lib);
