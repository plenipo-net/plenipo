// Runs the steps of a sequence vector (test-vectors/plenipo-0.3-sequences.json) with a build of the plenipo library,
// as the notes of the file say. Shared by the npm and local adapters and by the library's own tests, so that all
// three read the vectors the same way. Another implementation writes its own `verifySequence`; this file only
// shows one reading of the notes.

/**
 * @param lib the plenipo module: the package from npm, or the build of this repository
 * @returns `verifySequence(vector, file)`, resolving to one `{ decision, code?, at? }` per step
 */
export function sequenceVerifier(lib) {
  return async function verifySequence(vector, file) {
    let clock = 0;
    const now = () => clock * 1000;
    const nonces = new lib.InMemoryNonceStore();
    const ledger = new lib.InMemorySpendingLedger();
    const idempotency = vector.verifier.idempotency ? new lib.InMemoryIdempotencyStore({ leaseSeconds: 300, retentionSeconds: 86400, now }) : undefined;
    const duplicates = vector.verifier.duplicates ? new lib.InMemoryIdempotencyStore({ leaseSeconds: 300, retentionSeconds: 86400, now }) : undefined;
    const results = [];
    for (const step of vector.steps) {
      clock = step.now;
      const lists = step.statusLists ?? vector.statusLists ?? {};
      const statusFetcher = async (uri) => {
        if (!Object.prototype.hasOwnProperty.call(lists, uri)) throw new Error(`status list ${uri} is not in the vector`);
        return lists[uri];
      };
      const d = await lib.verifyAuthorization(step.chain ?? vector.chain, step.invocation, {
        trustedIssuers: file.trustedIssuers,
        audience: vector.verifier.audience,
        now: step.now,
        nonces,
        ledger,
        statusFetcher,
        ...(file.statusIssuers ? { mandateStatusTrust: { trustedIssuers: file.statusIssuers } } : {}),
        ...(idempotency ? { idempotency } : {}),
        ...(duplicates ? { duplicates } : {}),
        ...(step.expected ? { expected: step.expected } : {}),
        ...(step.confirmation ? { confirmation: step.confirmation } : {}),
      });
      if (d.decision === 'ALLOW') await settle(d, step.outcome ?? 'executed', { ledger, idempotency, duplicates });
      results.push({ decision: d.decision, ...(d.code !== undefined ? { code: d.code } : {}), ...(d.at !== undefined ? { at: d.at } : {}) });
    }
    return results;
  };
}

/** Ends an allowed step as the gateway does for a response with that outcome. */
async function settle(d, outcome, { ledger, idempotency, duplicates }) {
  for (const r of [d.reservation, d.operation_reservation]) {
    if (r === undefined) continue;
    if (outcome === 'executed') await ledger.commit(r);
    else if (outcome === 'not_executed') await ledger.release(r);
  }
  if (d.idempotency && idempotency) await idempotency.finish(d.idempotency.key, d.idempotency.attempt, outcome);
  if (d.duplicate && duplicates) await duplicates.finish(d.duplicate.key, d.duplicate.attempt, outcome);
}
