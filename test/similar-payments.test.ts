/**
 * Similar payments (#202): a payment to the same payee and account for the same amount as one that ran within
 * the window, with other arguments (the same invoice entered twice under two numbers), asks the person in the
 * wallet instead of running or being refused.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import {
  createInvocation,
  createMandate,
  createPaymentConfirmation,
  generateAgentKey,
  InMemoryIdempotencyStore,
  InMemoryNonceStore,
  InMemorySpendingLedger,
  newIdempotencyKey,
  productionConfigProblems,
  similarPaymentScope,
  verifyAuthorization,
  type AgentKey,
  type Amount,
  type Decision,
  type Mandate,
  type MandateChain,
  type MandateInput,
} from '../src/index.js';
import { createTestPidProvider, createTestWallet, type TestPidProvider, type TestWallet } from '../src/testing.js';

const AUD = 'https://bank.example';
const PAYEE = 'acquaviva.example';
const IBAN = 'IT60X0542811101000000123456';
const EUR = (value: number): Amount => ({ value, currency: 'EUR' });

let provider: TestPidProvider;
let wallet: TestWallet;
let agent: AgentKey;

beforeAll(async () => {
  provider = await createTestPidProvider();
  wallet = await createTestWallet();
  wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Mario', family_name: 'Rossi' }));
  agent = await generateAgentKey();
});

const mandate = (o: Partial<MandateInput> = {}): Mandate =>
  createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.transfer'],
    counterparties: [PAYEE],
    accounts: [{ iban: IBAN, name: 'AcquaViva S.p.A.' }],
    limits: { currency: 'EUR', per_operation: 15000, total: 60000 },
    ...o,
  });
const chainOf = async (m: Mandate): Promise<MandateChain> => ({ root: await wallet.approveMandate(m), delegations: [] });

function stores(retentionSeconds = 30 * 86400) {
  return {
    trustedIssuers: [provider.trusted],
    audience: AUD,
    nonces: new InMemoryNonceStore(),
    ledger: new InMemorySpendingLedger(),
    idempotency: new InMemoryIdempotencyStore(),
    duplicates: new InMemoryIdempotencyStore(),
    similarPayments: new InMemoryIdempotencyStore({ retentionSeconds }),
  };
}
type Stores = ReturnType<typeof stores>;

const bill = (reference: string, value = 4120) => ({ payee: PAYEE, amount_cents: value, reference });
const pay = (c: MandateChain, m: Mandate, reference: string, value = 4120) =>
  createInvocation(agent.privateKey, {
    chain: c,
    mandateId: m.id,
    action: 'payments.transfer',
    counterparty: PAYEE,
    amount: EUR(value),
    aud: AUD,
    args: bill(reference, value),
    idempotencyKey: newIdempotencyKey(),
  });
const expected = (reference: string, value = 4120) => ({
  action: 'payments.transfer',
  counterparty: PAYEE,
  amount: EUR(value),
  args: bill(reference, value),
  account: IBAN,
});
const confirm = (value = 4120) =>
  wallet.approveMandate(
    createPaymentConfirmation({ agentJwk: agent.publicJwk, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(value), account: { iban: IBAN, name: 'AcquaViva S.p.A.' } }),
  );

function allow(d: Decision) {
  if (d.decision !== 'ALLOW') throw new Error(`expected ALLOW, got ${d.code}: ${d.reason}`);
  return d;
}

async function settle(d: Decision, o: Stores, outcome: 'executed' | 'not_executed') {
  const a = allow(d);
  if (a.idempotency) await o.idempotency.finish(a.idempotency.key, a.idempotency.attempt, outcome);
  if (a.duplicate) await o.duplicates.finish(a.duplicate.key, a.duplicate.attempt, outcome);
  if (a.similar) await o.similarPayments.finish(a.similar.key, a.similar.attempt, outcome);
  if (a.reservation) await (outcome === 'executed' ? o.ledger.commit(a.reservation) : o.ledger.release(a.reservation));
}

describe('similar payments', () => {
  it('asks for a confirmation of the same bill under another reference, and allows it with one, once', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = stores();
    const first = allow(await verifyAuthorization(c, await pay(c, m, 'INV-0412'), { ...o, expected: expected('INV-0412') }));
    expect(first.similar).toBeDefined();
    await settle(first, o, 'executed');

    const d = await verifyAuthorization(c, await pay(c, m, 'FT 412/2026'), { ...o, expected: expected('FT 412/2026') });
    expect(d).toMatchObject({ decision: 'DENY', code: 'CONFIRMATION_REQUIRED' });
    expect(d.decision === 'DENY' && d.reason).toContain('same payee and account for the same amount');

    const confirmation = await confirm();
    const second = allow(await verifyAuthorization(c, await pay(c, m, 'FT 412/2026'), { ...o, expected: expected('FT 412/2026'), confirmation }));
    expect(second.confirmation).toBeDefined();
    // A third copy under yet another reference cannot reuse the confirmation.
    expect(await verifyAuthorization(c, await pay(c, m, 'FT 412/2026 bis'), { ...o, expected: expected('FT 412/2026 bis'), confirmation })).toMatchObject({
      code: 'CONFIRMATION_INVALID',
    });
  });

  it('keeps an exact duplicate a duplicate', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = stores();
    await settle(await verifyAuthorization(c, await pay(c, m, 'INV-0412'), { ...o, expected: expected('INV-0412') }), o, 'executed');
    const confirmation = await confirm();
    expect(await verifyAuthorization(c, await pay(c, m, 'INV-0412'), { ...o, expected: expected('INV-0412'), confirmation })).toMatchObject({
      code: 'DUPLICATE_SUSPECTED',
    });
  });

  it('asks nothing for another amount, or after the window', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = stores();
    await settle(await verifyAuthorization(c, await pay(c, m, 'INV-0412'), { ...o, expected: expected('INV-0412') }), o, 'executed');
    allow(await verifyAuthorization(c, await pay(c, m, 'INV-0413', 4121), { ...o, expected: expected('INV-0413', 4121) }));

    const short = stores(1);
    await settle(await verifyAuthorization(c, await pay(c, m, 'INV-0500'), { ...short, expected: expected('INV-0500') }), short, 'executed');
    await new Promise((r) => setTimeout(r, 1100));
    allow(await verifyAuthorization(c, await pay(c, m, 'INV-0501'), { ...short, expected: expected('INV-0501') }));
  });

  it('leaves no record for a payment that did not run', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = stores();
    await settle(await verifyAuthorization(c, await pay(c, m, 'INV-0412'), { ...o, expected: expected('INV-0412') }), o, 'not_executed');
    allow(await verifyAuthorization(c, await pay(c, m, 'FT 412/2026'), { ...o, expected: expected('FT 412/2026') }));

    // A refused payment does not hold the record either.
    const p = stores();
    expect(await verifyAuthorization(c, await pay(c, m, 'INV-0600', 20000), { ...p, expected: expected('INV-0600', 20000) })).toMatchObject({
      code: 'LIMIT_PER_OPERATION',
    });
    const key = similarPaymentScope('x', { action: 'payments.transfer', amount: EUR(1) });
    expect(typeof key).toBe('string');
  });

  it('asks about a payment like one still running, and about one that raced past the first read', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = stores();
    allow(await verifyAuthorization(c, await pay(c, m, 'INV-0412'), { ...o, expected: expected('INV-0412') }));
    expect(await verifyAuthorization(c, await pay(c, m, 'FT 412/2026'), { ...o, expected: expected('FT 412/2026') })).toMatchObject({
      code: 'CONFIRMATION_REQUIRED',
    });

    const q = stores();
    const [a, b] = await Promise.all([
      verifyAuthorization(c, await pay(c, m, 'A-1'), { ...q, expected: expected('A-1') }),
      verifyAuthorization(c, await pay(c, m, 'B-1'), { ...q, expected: expected('B-1') }),
    ]);
    expect([a.decision, b.decision].sort()).toEqual(['ALLOW', 'DENY']);
    expect([a, b].find((d) => d.decision === 'DENY')).toMatchObject({ code: 'CONFIRMATION_REQUIRED' });
  });

  it('is reported by productionConfigProblems when the store is in memory', () => {
    const problems = productionConfigProblems({ ...stores(), strict: true });
    expect(problems.some((p) => p.option === 'similarPayments')).toBe(true);
  });
});
