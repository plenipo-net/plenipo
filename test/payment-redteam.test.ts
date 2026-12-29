/**
 * Red team of the payment moment: wrong payee, wrong amount, paying twice, and what sits around them.
 * Every test records what the verifier does with its defaults. [OK] = the attack is stopped. [GAP] = it goes
 * through with the defaults; the options that stop it (`strict`, `requireIdempotency`, `duplicates`,
 * `productionConfigProblems`) are tested in payment-safeguards.test.ts, and the profile 0.3 members that close
 * D3 and R4 (`limits.max_operations`, `accounts`) in operations-limit.test.ts and payee-accounts.test.ts. A [GAP] that starts failing here means a
 * default changed: move the case to [OK] on purpose, never by accident.
 */
import { describe, expect, it, beforeAll } from 'vitest';
import { SignJWT } from 'jose';
import {
  createInvocation,
  createMandate,
  generateAgentKey,
  InMemoryIdempotencyStore,
  InMemoryNonceStore,
  InMemoryRevocationRegistry,
  InMemorySpendingLedger,
  mandateHash,
  nowSeconds,
  verifyAuthorization,
  DELEGATION_TYP,
  INVOCATION_TYP,
  newIdempotencyKey,
  type AgentKey,
  type Mandate,
  type MandateChain,
  type MandateInput,
} from '../src/index.js';
import { createTestPidProvider, createTestWallet, type TestPidProvider, type TestWallet } from '../src/testing.js';
import { guardTool, META_KEY } from '../src/mcp.js';
import { chainHash } from '../src/invocation.js';

const AUD = 'https://bank.example';
const PAYEE = 'acquaviva.example';

let provider: TestPidProvider;
let wallet: TestWallet;
let agent: AgentKey;
let sub: AgentKey;

beforeAll(async () => {
  provider = await createTestPidProvider();
  wallet = await createTestWallet();
  wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Mario', family_name: 'Rossi' }));
  agent = await generateAgentKey();
  sub = await generateAgentKey();
});

function mandate(o: Partial<MandateInput> = {}): Mandate {
  return createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.transfer'],
    counterparties: [PAYEE],
    limits: { currency: 'EUR', per_operation: 15000, total: 30000 },
    maxDepth: 1,
    ...o,
  });
}

async function chainOf(m: Mandate): Promise<MandateChain> {
  return { root: await wallet.approveMandate(m), delegations: [] };
}

const opts = (extra: Record<string, unknown> = {}) => ({
  trustedIssuers: [provider.trusted],
  audience: AUD,
  ledger: new InMemorySpendingLedger(),
  nonces: new InMemoryNonceStore(),
  ...extra,
});

async function inv(chain: MandateChain, m: Mandate, i: Record<string, unknown> = {}) {
  return createInvocation(agent.privateKey, {
    chain,
    mandateId: m.id,
    action: 'payments.transfer',
    counterparty: PAYEE,
    amount: { value: 5000, currency: 'EUR' },
    aud: AUD,
    ...i,
  } as never);
}

/** Signs a raw invocation payload, to send shapes `createInvocation` would never build. */
async function rawInv(chain: MandateChain, m: Mandate, payload: Record<string, unknown>) {
  const key = agent.privateKey;
  return new SignJWT({ mandate: m.id, action: 'payments.transfer', aud: AUD, nonce: crypto.randomUUID(), iat: nowSeconds(), chain_hash: chainHash(chain), ...payload })
    .setProtectedHeader({ alg: 'ES256', typ: INVOCATION_TYP })
    .sign(key as never);
}

describe('wrong party', () => {
  it('[OK] P1 payee outside the mandate is refused', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await inv(c, m, { counterparty: 'attacker.example' }), opts());
    expect(d).toMatchObject({ decision: 'DENY', code: 'COUNTERPARTY_NOT_PERMITTED' });
  });

  it('[OK] P2 restricted mandate, invocation without payee is refused', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await inv(c, m, { counterparty: undefined }), opts());
    expect(d).toMatchObject({ decision: 'DENY', code: 'COUNTERPARTY_NOT_PERMITTED' });
  });

  it('[OK] P3 non canonical host forms (uppercase, trailing dot, unicode) are refused as MALFORMED', async () => {
    const m = mandate();
    const c = await chainOf(m);
    for (const host of ['ACQUAVIVA.example', 'acquaviva.example.', 'acquavìva.example', 'acquaviva.example/x', ' acquaviva.example']) {
      const d = await verifyAuthorization(c, await rawInv(c, m, { counterparty: host, amount: { value: 100, currency: 'EUR' } }), opts());
      expect(d, host).toMatchObject({ decision: 'DENY', code: 'MALFORMED' });
    }
  });

  it('[OK] P4 lookalike suffix does not match a wildcard', async () => {
    const m = mandate({ counterparties: ['*.acquaviva.example'] });
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await inv(c, m, { counterparty: 'evilacquaviva.example' }), opts());
    expect(d).toMatchObject({ decision: 'DENY', code: 'COUNTERPARTY_NOT_PERMITTED' });
  });

  it('[GAP] P5 a wildcard covers any subdomain, including one a third party controls', async () => {
    const m = mandate({ counterparties: ['*.shop-platform.example'] });
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await inv(c, m, { counterparty: 'attacker-store.shop-platform.example' }), opts());
    expect(d.decision).toBe('ALLOW');
  });

  it('[GAP] P6 a mandate without counterparties lets the agent pay anyone', async () => {
    const m = mandate({ counterparties: undefined });
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await inv(c, m, { counterparty: 'anyone-at-all.example' }), opts());
    expect(d.decision).toBe('ALLOW');
  });

  it('[GAP] P7 punycode hosts are accepted as concrete names (homograph shown to the person)', async () => {
    const m = mandate({ counterparties: ['xn--acquavva-g6a.example'] });
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await inv(c, m, { counterparty: 'xn--acquavva-g6a.example' }), opts());
    expect(d.decision).toBe('ALLOW');
  });

  it('[OK] P8 a "no payee" route that may move money cannot lift payee restrictions', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await inv(c, m, { counterparty: undefined }), opts({ expected: { counterparty: null } }));
    expect(d).toMatchObject({ decision: 'DENY', code: 'COUNTERPARTY_NOT_PERMITTED' });
  });

  it('[GAP] P9 without `expected` the verifier trusts the payee the agent declares, not the one the bank pays', async () => {
    const m = mandate();
    const c = await chainOf(m);
    // The agent signs acquaviva.example; the request body the bank executes names another beneficiary.
    const signed = await inv(c, m);
    const loose = await verifyAuthorization(c, signed, opts());
    expect(loose.decision).toBe('ALLOW');
    const strict = await verifyAuthorization(c, await inv(c, m), opts({ expected: { counterparty: 'attacker.example' } }));
    expect(strict).toMatchObject({ decision: 'DENY', code: 'INVOCATION_MISMATCH' });
  });
});

describe('wrong amount', () => {
  it('[OK] A1 over the per-operation limit', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await inv(c, m, { amount: { value: 15001, currency: 'EUR' } }), opts());
    expect(d).toMatchObject({ decision: 'DENY', code: 'LIMIT_PER_OPERATION' });
  });

  it('[OK] A2 other currency', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await inv(c, m, { amount: { value: 100, currency: 'USD' } }), opts());
    expect(d).toMatchObject({ decision: 'DENY', code: 'CURRENCY_MISMATCH' });
  });

  it('[OK] A3 limited mandate, invocation without amount', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await inv(c, m, { amount: undefined }), opts());
    expect(d).toMatchObject({ decision: 'DENY', code: 'LIMIT_PER_OPERATION' });
  });

  it('[OK] A4 malformed amounts (decimal, negative, string, unsafe integer, lowercase currency)', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const bad = [
      { value: 50.5, currency: 'EUR' },
      { value: -100, currency: 'EUR' },
      { value: '100', currency: 'EUR' },
      { value: 2 ** 53, currency: 'EUR' },
      { value: 100, currency: 'eur' },
      { value: 1e400, currency: 'EUR' },
      { value: true, currency: 'EUR' },
      { value: null, currency: 'EUR' },
      { value: 100 },
      // A member the profile does not define: another reader could take it for a scale or a unit.
      { value: 100, currency: 'EUR', unit: 'major' },
      { value: 100, currency: 'EUR', scale: 2 },
    ];
    for (const amount of bad) {
      const d = await verifyAuthorization(c, await rawInv(c, m, { counterparty: PAYEE, amount }), opts());
      expect(d, JSON.stringify(amount)).toMatchObject({ decision: 'DENY', code: 'MALFORMED' });
    }
  });

  it('[OK] A4b createInvocation refuses to sign an amount the verifier would refuse', async () => {
    const m = mandate();
    const c = await chainOf(m);
    for (const amount of [{ value: 50.5, currency: 'EUR' }, { value: 100, currency: 'EUR', unit: 'major' }, { value: 100 }, null]) {
      await expect(
        createInvocation(agent.privateKey, { chain: c, mandateId: m.id, aud: AUD, action: 'payments.transfer', counterparty: PAYEE, amount: amount as never }),
        JSON.stringify(amount),
      ).rejects.toThrow(/amount/);
    }
  });

  it('[GAP] A5 without `expected` a 50 EUR invocation authorises whatever amount the bank then executes', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const loose = await verifyAuthorization(c, await inv(c, m), opts());
    expect(loose.decision).toBe('ALLOW');
    const strict = await verifyAuthorization(c, await inv(c, m), opts({ expected: { amount: { value: 150000, currency: 'EUR' } } }));
    expect(strict).toMatchObject({ decision: 'DENY', code: 'INVOCATION_MISMATCH' });
  });

  it('[OK] A5b the MCP guard always binds payee, amount and arguments of the actual call', async () => {
    const m = mandate();
    const c = await chainOf(m);
    let paid = 0;
    const tool = guardTool(
      async (a: { payee: string; amount_cents: number }) => {
        paid += a.amount_cents;
        return { content: [{ type: 'text', text: 'paid' }] };
      },
      { ...opts(), action: 'payments.transfer', counterparty: (a) => a.payee, amount: (a) => ({ value: a.amount_cents, currency: 'EUR' }) },
    );
    const signedArgs = { payee: PAYEE, amount_cents: 5000 };
    const invocation = await inv(c, m, { args: signedArgs });
    const r = await tool({ payee: PAYEE, amount_cents: 15000 }, { _meta: { [META_KEY]: { chain: c, invocation } } } as never);
    expect(r.isError).toBe(true);
    expect(paid).toBe(0);
  });

  it('[GAP] A6 a mandate without limits accepts any amount in any currency', async () => {
    const m = mandate({ limits: undefined });
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await inv(c, m, { amount: { value: 9_000_000_000, currency: 'JPY' } }), opts());
    expect(d.decision).toBe('ALLOW');
  });

  it('[OK] A7 zero is a valid amount (note: a 0 EUR call still passes the payee check)', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await inv(c, m, { amount: { value: 0, currency: 'EUR' } }), opts());
    expect(d.decision).toBe('ALLOW');
  });

  it('[OK] A8 the total limit holds under 20 concurrent invocations on one ledger', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = opts();
    const ds = await Promise.all(Array.from({ length: 20 }, async () => verifyAuthorization(c, await inv(c, m), o)));
    expect(ds.filter((d) => d.decision === 'ALLOW')).toHaveLength(6);
    expect(ds.filter((d) => d.decision === 'DENY' && d.code === 'LIMIT_TOTAL')).toHaveLength(14);
  });

  it('[GAP] A9 two instances with in-memory ledgers each spend the whole total', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const a = opts();
    const b = opts();
    let allowed = 0;
    for (let i = 0; i < 6; i++) {
      if ((await verifyAuthorization(c, await inv(c, m), a)).decision === 'ALLOW') allowed++;
      if ((await verifyAuthorization(c, await inv(c, m), b)).decision === 'ALLOW') allowed++;
    }
    expect(allowed * 5000).toBe(60000); // total is 30000
  });
});

describe('paying twice', () => {
  it('[OK] D1 the same invocation replayed', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = opts();
    const i = await inv(c, m);
    expect((await verifyAuthorization(c, i, o)).decision).toBe('ALLOW');
    expect(await verifyAuthorization(c, i, o)).toMatchObject({ decision: 'DENY', code: 'REPLAY' });
  });

  it('[GAP] D2 the same intention signed twice without idem pays twice', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = opts();
    const args = { payee: PAYEE, amount_cents: 5000, reference: 'bolletta-2026-11' };
    const first = await verifyAuthorization(c, await inv(c, m, { args }), o);
    const second = await verifyAuthorization(c, await inv(c, m, { args }), o);
    expect([first.decision, second.decision]).toEqual(['ALLOW', 'ALLOW']);
  });

  it('[GAP] D3 a mandate without total allows unlimited repetitions under the per-operation limit', async () => {
    const m = mandate({ limits: { currency: 'EUR', per_operation: 15000 } });
    const c = await chainOf(m);
    const o = opts();
    let allowed = 0;
    for (let i = 0; i < 25; i++) if ((await verifyAuthorization(c, await inv(c, m, { amount: { value: 15000, currency: 'EUR' } }), o)).decision === 'ALLOW') allowed++;
    expect(allowed).toBe(25); // 3,750 EUR in a burst, with no frequency or count cap
  });

  it('[GAP] D4 a retry with a new idem key is a new intention and pays again', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const store = new InMemoryIdempotencyStore();
    const o = opts({ idempotency: store });
    const args = { payee: PAYEE, amount_cents: 5000, reference: 'bolletta-2026-11' };
    const d1 = await verifyAuthorization(c, await inv(c, m, { args, idempotencyKey: newIdempotencyKey() }), o);
    if (d1.decision === 'ALLOW') await store.finish(d1.idempotency!.key, d1.idempotency!.attempt, 'executed');
    const d2 = await verifyAuthorization(c, await inv(c, m, { args, idempotencyKey: newIdempotencyKey() }), o);
    expect([d1.decision, d2.decision]).toEqual(['ALLOW', 'ALLOW']);
  });

  it('[OK] D5 a retry with the same idem after execution is ALREADY_EXECUTED', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const store = new InMemoryIdempotencyStore();
    const o = opts({ idempotency: store });
    const args = { payee: PAYEE, amount_cents: 5000, reference: 'x' };
    const key = newIdempotencyKey();
    const d1 = await verifyAuthorization(c, await inv(c, m, { args, idempotencyKey: key }), o);
    if (d1.decision !== 'ALLOW') throw new Error('expected allow');
    await store.finish(d1.idempotency!.key, d1.idempotency!.attempt, 'executed');
    expect(await verifyAuthorization(c, await inv(c, m, { args, idempotencyKey: key }), o)).toMatchObject({ code: 'ALREADY_EXECUTED' });
  });

  it('[OK] D6 same idem, different amount is IDEMPOTENCY_CONFLICT; still running is IN_PROGRESS', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = opts({ idempotency: new InMemoryIdempotencyStore() });
    const key = newIdempotencyKey();
    const args = { payee: PAYEE, amount_cents: 5000, reference: 'x' };
    expect((await verifyAuthorization(c, await inv(c, m, { args, idempotencyKey: key }), o)).decision).toBe('ALLOW');
    expect(await verifyAuthorization(c, await inv(c, m, { args, idempotencyKey: key }), o)).toMatchObject({ code: 'IDEMPOTENCY_IN_PROGRESS' });
    expect(
      await verifyAuthorization(c, await inv(c, m, { args: { ...args, amount_cents: 6000 }, amount: { value: 6000, currency: 'EUR' }, idempotencyKey: key }), o),
    ).toMatchObject({ code: 'IDEMPOTENCY_CONFLICT' });
  });

  it('[OK] D7 idem sent to a service without an idempotency store is refused', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await inv(c, m, { args: {}, idempotencyKey: newIdempotencyKey() }), opts());
    expect(d).toMatchObject({ decision: 'DENY', code: 'CONFIGURATION' });
  });

  it('[GAP] D8 two instances with in-memory nonce stores accept the same invocation twice', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const i = await inv(c, m);
    const d1 = await verifyAuthorization(c, i, opts());
    const d2 = await verifyAuthorization(c, i, opts());
    expect([d1.decision, d2.decision]).toEqual(['ALLOW', 'ALLOW']);
  });

  it('[OK] D9 a stale invocation and one for another audience', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const i = await inv(c, m);
    expect(await verifyAuthorization(c, i, opts({ now: nowSeconds() + 181 }))).toMatchObject({ code: 'INVOCATION_STALE' });
    expect(await verifyAuthorization(c, await inv(c, m, { aud: 'https://other-bank.example' }), opts())).toMatchObject({ code: 'AUDIENCE_MISMATCH' });
  });

  it('[OK] D10 the nonce of a denied invocation is not burnt, and a REPLAY after ALLOW holds', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = opts();
    const i = await inv(c, m, { amount: { value: 5000, currency: 'EUR' } });
    expect((await verifyAuthorization(c, i, { ...o, expected: { amount: { value: 1, currency: 'EUR' } } })).decision).toBe('DENY');
    expect((await verifyAuthorization(c, i, o)).decision).toBe('ALLOW');
    expect(await verifyAuthorization(c, i, o)).toMatchObject({ code: 'REPLAY' });
  });
});

describe('around the payment', () => {
  it('[OK] R1 a revoked root stops a delegated sub-agent', async () => {
    const root = mandate({ maxDepth: 1 });
    const child = createMandate({ agentJwk: sub.publicJwk, actions: ['payments.transfer'], counterparties: [PAYEE], limits: { currency: 'EUR', per_operation: 5000, total: 10000 }, nbf: root.nbf, exp: root.exp });
    const token = await new SignJWT({ mandate: child, parent_id: root.id, parent_hash: mandateHash(root), iat: nowSeconds() })
      .setProtectedHeader({ alg: 'ES256', typ: DELEGATION_TYP })
      .sign(agent.privateKey as never);
    const c: MandateChain = { root: await wallet.approveMandate(root), delegations: [token] };
    const revocation = new InMemoryRevocationRegistry();
    revocation.revoke(root.id);
    const i = await createInvocation(sub.privateKey, { chain: c, mandateId: child.id, action: 'payments.transfer', counterparty: PAYEE, amount: { value: 100, currency: 'EUR' }, aud: AUD });
    expect(await verifyAuthorization(c, i, opts({ revocation }))).toMatchObject({ decision: 'DENY', code: 'REVOKED', at: 0 });
  });

  it('[OK] R2 a sub-agent cannot widen payee or amount by signing its own delegation', async () => {
    const root = mandate({ maxDepth: 1 });
    const wide = { ...createMandate({ agentJwk: sub.publicJwk, actions: ['payments.transfer'], limits: { currency: 'EUR', per_operation: 99999, total: 999999 }, nbf: root.nbf, exp: root.exp }) };
    const token = await new SignJWT({ mandate: wide, parent_id: root.id, parent_hash: mandateHash(root), iat: nowSeconds() })
      .setProtectedHeader({ alg: 'ES256', typ: DELEGATION_TYP })
      .sign(agent.privateKey as never);
    const c: MandateChain = { root: await wallet.approveMandate(root), delegations: [token] };
    const i = await createInvocation(sub.privateKey, { chain: c, mandateId: wide.id, action: 'payments.transfer', counterparty: 'attacker.example', amount: { value: 99999, currency: 'EUR' }, aud: AUD });
    expect(await verifyAuthorization(c, i, opts())).toMatchObject({ decision: 'DENY', code: 'ATTENUATION_VIOLATION' });
  });

  it('[OK] R3 an unknown invocation member (e.g. a beneficiary IBAN the verifier would ignore) is refused', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await rawInv(c, m, { counterparty: PAYEE, amount: { value: 100, currency: 'EUR' }, iban: 'IT00X0000000000000000000000' }), opts());
    expect(d).toMatchObject({ decision: 'DENY', code: 'MALFORMED' });
  });

  it('[GAP] R4 a mandate cannot express a beneficiary account, a payment reference or a time window per payment', async () => {
    // The mandate members are fixed (spec 2): there is no IBAN, reference, frequency or per-day member.
    expect(() => createMandate({ agentJwk: agent.publicJwk, actions: ['payments.transfer'], ...({ iban: 'IT60X0542811101000000123456' } as object) } as MandateInput)).not.toThrow();
    const m = createMandate({ agentJwk: agent.publicJwk, actions: ['payments.transfer'], ...({ iban: 'IT60X0542811101000000123456' } as object) } as MandateInput);
    expect('iban' in m).toBe(false); // silently dropped by the builder, refused if forced into the wire format
  });
});
