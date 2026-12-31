/**
 * revocationReport (lesson B): after a revocation, the payments that started before it and may still settle,
 * with amount, payee and time, and which of them have an outcome nobody knows yet.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import {
  createInvocation,
  createMandate,
  generateAgentKey,
  InMemoryIdempotencyStore,
  InMemoryNonceStore,
  InMemorySpendingLedger,
  mandateHash,
  newIdempotencyKey,
  revocationReport,
  verifyAuthorization,
  type AgentKey,
  type Decision,
  type Mandate,
  type MandateChain,
  type SpendingLedger,
} from '../src/index.js';
import { createTestPidProvider, createTestWallet, type TestPidProvider, type TestWallet } from '../src/testing.js';

const AUD = 'https://bank.example';
let provider: TestPidProvider;
let wallet: TestWallet;
let agent: AgentKey;

beforeAll(async () => {
  provider = await createTestPidProvider();
  wallet = await createTestWallet();
  wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Mario', family_name: 'Rossi' }));
  agent = await generateAgentKey();
});

const mandate = (): Mandate =>
  createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.transfer', 'accounts.read'],
    counterparties: ['lumen.example', 'acquaviva.example'],
    limits: { currency: 'EUR', per_operation: 50000, total: 100000 },
  });
const pay = (c: MandateChain, m: Mandate, counterparty: string, value: number) =>
  createInvocation(agent.privateKey, {
    chain: c,
    mandateId: m.id,
    action: 'payments.transfer',
    counterparty,
    amount: { value, currency: 'EUR' },
    aud: AUD,
    args: { payee: counterparty, amount_cents: value },
    idempotencyKey: newIdempotencyKey(),
  });
function allow(d: Decision) {
  if (d.decision !== 'ALLOW') throw new Error(`expected ALLOW, got ${d.code}: ${d.reason}`);
  return d;
}

describe('revocationReport', () => {
  it('lists the payments still open under the mandate, and marks those of unknown outcome', async () => {
    const m = mandate();
    const c: MandateChain = { root: await wallet.approveMandate(m), delegations: [] };
    const ledger = new InMemorySpendingLedger();
    const idempotency = new InMemoryIdempotencyStore({ leaseSeconds: 1 });
    const o = { trustedIssuers: [provider.trusted], audience: AUD, nonces: new InMemoryNonceStore(), ledger, idempotency };

    const done = allow(await verifyAuthorization(c, await pay(c, m, 'lumen.example', 8430), o));
    const running = allow(await verifyAuthorization(c, await pay(c, m, 'acquaviva.example', 4120), o));
    const lost = allow(await verifyAuthorization(c, await pay(c, m, 'lumen.example', 25000), o));
    ledger.commit(done.reservation!);
    await idempotency.finish(done.idempotency!.key, done.idempotency!.attempt, 'executed');
    await idempotency.finish(lost.idempotency!.key, lost.idempotency!.attempt, 'unknown');

    const report = await revocationReport(m, { ledger, idempotency });
    expect(report).toMatchObject({ mandate_id: m.id, mandate_hash: mandateHash(m), currency: 'EUR', attempts_checked: true });
    expect(report.open).toEqual([
      expect.objectContaining({ reservation: running.reservation, state: 'pending', amount: { value: 4120, currency: 'EUR' }, payee: 'acquaviva.example', action: 'payments.transfer', outcome_unknown: false }),
      expect.objectContaining({ reservation: lost.reservation, payee: 'lumen.example', outcome_unknown: true }),
    ]);
    expect(report.total_open).toEqual({ value: 29120, currency: 'EUR' });
    expect(new Date((report.open as { reserved_at: string }[])[0].reserved_at).toString()).not.toBe('Invalid Date');

    // Without the idempotency store the unknown attempt is not seen as such.
    const plain = await revocationReport(m, { ledger });
    expect(plain.attempts_checked).toBe(false);
    expect((plain.open as { outcome_unknown: boolean }[]).every((r) => !r.outcome_unknown)).toBe(true);
  });

  it('says the list is not available when the ledger cannot list, or the mandate has no limits', async () => {
    const m = mandate();
    const bare: SpendingLedger = { spent: () => 0, reserve: () => 'x', commit: () => undefined, release: () => undefined };
    expect(await revocationReport(m, { ledger: bare })).toMatchObject({ open: 'unavailable', currency: 'EUR' });
    const noLimits = createMandate({ agentJwk: agent.publicJwk, actions: ['accounts.read'] });
    expect(await revocationReport(noLimits, { ledger: new InMemorySpendingLedger() })).toMatchObject({ open: 'unavailable' });
  });

  it('reports nothing pending when every payment settled', async () => {
    const m = mandate();
    const c: MandateChain = { root: await wallet.approveMandate(m), delegations: [] };
    const ledger = new InMemorySpendingLedger();
    const d = allow(await verifyAuthorization(c, await pay(c, m, 'lumen.example', 100), { trustedIssuers: [provider.trusted], audience: AUD, nonces: new InMemoryNonceStore(), ledger, idempotency: new InMemoryIdempotencyStore() }));
    ledger.release(d.reservation!);
    expect(await revocationReport(m, { ledger })).toMatchObject({ open: [], total_open: { value: 0, currency: 'EUR' } });
  });
});
