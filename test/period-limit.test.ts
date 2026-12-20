/**
 * `limits.per_day`, `per_week`, `per_month`: how much a mandate may spend in one calendar period, in UTC.
 * The clock is fixed at 28 January 2027, 10:00 UTC, a Thursday, and moved by the tests.
 */
import { randomUUID } from 'node:crypto';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { PGlite } from '@electric-sql/pglite';
import { Redis } from 'ioredis';
import { SignJWT } from 'jose';
import {
  attenuationViolations,
  createInvocation,
  createMandate,
  createPaymentConfirmation,
  DELEGATION_TYP,
  DENY_PROBLEMS,
  generateAgentKey,
  InMemoryNonceStore,
  InMemorySpendingLedger,
  mandateHash,
  nowSeconds,
  periodLedgerKey,
  periodOf,
  toCedarRequest,
  toOpaInput,
  verifyAuthorization,
  type AgentKey,
  type Amount,
  type Decision,
  type Limits,
  type Mandate,
  type MandateChain,
  type MandateInput,
  type SpendingLedger,
} from '../src/index.js';
import { guardTool, META_KEY } from '../src/mcp.js';
import { fromIoredis, migratePostgres, PostgresSpendingLedger, RedisSpendingLedger } from '../src/stores/index.js';
import { createTestPidProvider, createTestWallet, type TestPidProvider, type TestWallet } from '../src/testing.js';
import { describeMandate, emandateViolations, mandateToEmandate } from '../src/ts12.js';
import { startRedis } from './stores-engines.js';

const AUD = 'https://bank.example';
const PAYEE = 'comune.example';
const EUR = (value: number): Amount => ({ value, currency: 'EUR' });
const at = (iso: string) => Date.parse(iso) / 1000;
const START = '2027-01-28T10:00:00Z';

const redisEngine = await startRedis();
const closing: (() => Promise<unknown> | void)[] = [];

let provider: TestPidProvider;
let wallet: TestWallet;
let agent: AgentKey;
let sub: AgentKey;

beforeAll(async () => {
  vi.useFakeTimers({ toFake: ['Date'], now: new Date(START) });
  provider = await createTestPidProvider();
  wallet = await createTestWallet();
  wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Anna', family_name: 'Bianchi' }));
  agent = await generateAgentKey();
  sub = await generateAgentKey();
});
afterEach(() => {
  vi.setSystemTime(new Date(START));
});
afterAll(async () => {
  vi.useRealTimers();
  for (const close of closing) await close();
  if (redisEngine.ok) await redisEngine.stop();
});

const mandate = (limits: Partial<Limits> = { per_month: 9000 }, o: Partial<MandateInput> = {}): Mandate =>
  createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.transfer', 'account.read'],
    counterparties: [PAYEE],
    limits: { currency: 'EUR', ...limits },
    ttlSeconds: 80 * 86400,
    maxDepth: 1,
    ...o,
  });
const chainOf = async (m: Mandate): Promise<MandateChain> => ({ root: await wallet.approveMandate(m), delegations: [] });
const pay = (c: MandateChain, m: Mandate, value: number, key = agent) =>
  createInvocation(key.privateKey, { chain: c, mandateId: m.id, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(value), aud: AUD });
const opts = <L extends SpendingLedger>(ledger: L) => ({ trustedIssuers: [provider.trusted], audience: AUD, nonces: new InMemoryNonceStore(), ledger });

function allow(d: Decision) {
  if (d.decision !== 'ALLOW') throw new Error(`expected ALLOW, got ${d.code}: ${d.reason}`);
  return d;
}

describe('periodOf', () => {
  it('names the UTC day, the week from Monday and the month', () => {
    expect(periodOf('per_day', at('2026-12-20T23:59:59Z'))).toBe('day:2026-12-20');
    expect(periodOf('per_day', at('2026-12-21T00:00:00Z'))).toBe('day:2026-12-21');
    expect(periodOf('per_month', at('2026-12-31T23:59:59Z'))).toBe('month:2026-12');
    expect(periodOf('per_month', at('2027-01-01T00:00:00Z'))).toBe('month:2027-01');
    // 20 December 2026 is a Sunday, the last day of its week; the week of 1 January starts in the old year.
    expect(periodOf('per_week', at('2026-12-20T23:59:59Z'))).toBe('week:2026-12-14');
    expect(periodOf('per_week', at('2026-12-21T00:00:00Z'))).toBe('week:2026-12-21');
    expect(periodOf('per_week', at('2027-01-01T12:00:00Z'))).toBe('week:2026-12-28');
    expect(periodOf('per_week', at('2028-03-01T12:00:00Z'))).toBe('week:2028-02-28');
  });
  it('does not depend on the time zone of an offset: 00:30 on 1 November in Rome is still October', () => {
    expect(periodOf('per_month', at('2026-11-01T00:30:00+01:00'))).toBe('month:2026-10');
  });
});

describe('mandate validation', () => {
  it('accepts a period alone or with the other limits, and refuses amounts that are not minor units', () => {
    for (const k of ['per_day', 'per_week', 'per_month'] as const) {
      expect(() => mandate({ [k]: 9000 })).not.toThrow();
      for (const v of [-1, 1.5, '9000', Number.MAX_SAFE_INTEGER + 1]) {
        expect(() => mandate({ [k]: v as number }), `${k} ${String(v)}`).toThrow(new RegExp(k));
      }
    }
    expect(() => mandate({ per_operation: 9000, total: 50000, per_day: 5000, per_week: 7000, per_month: 9000 })).not.toThrow();
    expect(() => mandate({ per_year: 9000 } as never)).toThrow(/unknown member limits.per_year/);
  });
});

describe('attenuation', () => {
  it('a child keeps every period of its parent, at the same amount or lower, and may add its own', () => {
    const parent = mandate({ per_month: 9000, per_day: 5000 });
    const child = (limits: Partial<Limits>) => ({ ...parent, delegation: undefined, limits: { currency: 'EUR', ...limits } }) as Mandate;
    expect(attenuationViolations(parent, child({ per_month: 9000, per_day: 4000, per_week: 6000 }))).toEqual([]);
    expect(attenuationViolations(parent, child({ per_month: 9001, per_day: 5000 }))).toEqual(['limits.per_month 9001 exceeds parent 9000']);
    expect(attenuationViolations(parent, child({ per_day: 5000 }))).toEqual(['parent sets limits.per_month but child does not']);
    // A day is not a substitute for a month, even when it is tighter on paper.
    expect(attenuationViolations(parent, child({ per_day: 10 }))).toEqual(['parent sets limits.per_month but child does not']);
  });
});

describe('display', () => {
  it('says the period in the words a TS12 e-mandate shows', () => {
    expect(describeMandate(mandate({ per_day: 5000, per_week: 7000, per_month: 9000 }))).toContain(
      'Limits: 50.00 EUR per calendar day (UTC), 70.00 EUR per calendar week (UTC), 90.00 EUR per calendar month (UTC).',
    );
  });
  it('maps a mandate with only a period to a TS12 payment whose amount the period caps', () => {
    const m = mandate({ per_month: 9000 });
    const p = mandateToEmandate(m);
    expect(p.payment_payload).toMatchObject({ amount: 90, currency: 'EUR' });
    expect(p.payment_payload!.recurrence!.mit_options).toEqual({ amount_variable: true });
    expect(emandateViolations(p, m)).toEqual([]);
  });
  it('shows no payment amount when no limit caps one', () => {
    expect(mandateToEmandate(mandate({ max_operations: 2 })).payment_payload).toBeUndefined();
  });
});

const ledgers: [string, () => Promise<SpendingLedger>][] = [
  ['in memory', async () => new InMemorySpendingLedger()],
  [
    'Postgres (PGlite)',
    async () => {
      const db = new PGlite();
      closing.push(() => db.close());
      await migratePostgres(db);
      return new PostgresSpendingLedger(db);
    },
  ],
];
if (redisEngine.ok) {
  const url = redisEngine.url;
  ledgers.push([
    'Redis',
    async () => {
      const redis = new Redis(url);
      closing.push(() => redis.disconnect());
      return new RedisSpendingLedger(fromIoredis(redis), { prefix: `period-${randomUUID()}` });
    },
  ]);
}

describe.each(ledgers)('verification, ledger %s', (_name, make) => {
  it('refuses beyond the month with LIMIT_PERIOD, and allows again when the next month starts', async () => {
    const m = mandate({ per_month: 9000 });
    const c = await chainOf(m);
    const ledger = await make();
    const o = opts(ledger);
    await ledger.commit(allow(await verifyAuthorization(c, await pay(c, m, 6000), o)).reservation!);
    expect(await verifyAuthorization(c, await pay(c, m, 3001), o)).toMatchObject({ decision: 'DENY', code: 'LIMIT_PERIOD' });
    await ledger.commit(allow(await verifyAuthorization(c, await pay(c, m, 3000), o)).reservation!);
    vi.setSystemTime(new Date('2027-01-31T23:59:59Z'));
    expect(await verifyAuthorization(c, await pay(c, m, 1), o)).toMatchObject({ code: 'LIMIT_PERIOD' });
    vi.setSystemTime(new Date('2027-02-01T00:00:00Z'));
    allow(await verifyAuthorization(c, await pay(c, m, 9000), o));
    expect(await verifyAuthorization(c, await pay(c, m, 1), o)).toMatchObject({ code: 'LIMIT_PERIOD' });
    expect(await ledger.spent(periodLedgerKey(m, 'per_month', at('2027-01-29T00:00:00Z')), 'EUR')).toBe(9000);
    expect(await ledger.spent(periodLedgerKey(m, 'per_month', at('2027-02-15T00:00:00Z')), 'EUR')).toBe(9000);
    expect(await ledger.spent(mandateHash(m), 'EUR')).toBe(18000);
  });

  it('a payment that did not run leaves its period, with the same reservation id as the total', async () => {
    const m = mandate({ per_day: 5000, total: 20000 });
    const c = await chainOf(m);
    const ledger = await make();
    const o = opts(ledger);
    const d = allow(await verifyAuthorization(c, await pay(c, m, 5000), o));
    expect(await verifyAuthorization(c, await pay(c, m, 5000), o)).toMatchObject({ code: 'LIMIT_PERIOD' });
    await ledger.release(d.reservation!);
    allow(await verifyAuthorization(c, await pay(c, m, 5000), o));
    // The refused call above took nothing from the total either.
    expect(await ledger.spent(mandateHash(m), 'EUR')).toBe(5000);
  });

  it('answers LIMIT_TOTAL when the total would refuse too: no later period helps', async () => {
    const m = mandate({ per_month: 5000, total: 8000 });
    const c = await chainOf(m);
    const o = opts(await make());
    allow(await verifyAuthorization(c, await pay(c, m, 4000), o));
    expect(await verifyAuthorization(c, await pay(c, m, 4500), o)).toMatchObject({ code: 'LIMIT_TOTAL' });
    expect(await verifyAuthorization(c, await pay(c, m, 3000), o)).toMatchObject({ code: 'LIMIT_PERIOD' });
    vi.setSystemTime(new Date('2027-02-01T09:00:00Z'));
    expect(await verifyAuthorization(c, await pay(c, m, 4001), o)).toMatchObject({ code: 'LIMIT_TOTAL' });
    allow(await verifyAuthorization(c, await pay(c, m, 4000), o));
  });

  it('holds under concurrent payments', async () => {
    const m = mandate({ per_week: 3000 });
    const c = await chainOf(m);
    const o = opts(await make());
    const ds = await Promise.all(Array.from({ length: 10 }, async () => verifyAuthorization(c, await pay(c, m, 1000), o)));
    expect(ds.filter((d) => d.decision === 'ALLOW')).toHaveLength(3);
    for (const d of ds) if (d.decision === 'DENY') expect(d.code).toBe('LIMIT_PERIOD');
  });
});

describe('verification', () => {
  it('enforces day, week and month together', async () => {
    const m = mandate({ per_day: 4000, per_week: 6000, per_month: 9000 });
    const c = await chainOf(m);
    const o = opts(new InMemorySpendingLedger());
    const tryAt = async (iso: string, value: number) => {
      vi.setSystemTime(new Date(iso));
      const d = await verifyAuthorization(c, await pay(c, m, value), o);
      return d.decision === 'ALLOW' ? 'ALLOW' : d.code;
    };
    expect(await tryAt('2027-02-01T10:00:00Z', 4000)).toBe('ALLOW'); // Monday
    expect(await tryAt('2027-02-01T11:00:00Z', 100)).toBe('LIMIT_PERIOD'); // the day is full
    expect(await tryAt('2027-02-02T10:00:00Z', 2000)).toBe('ALLOW');
    expect(await tryAt('2027-02-03T10:00:00Z', 100)).toBe('LIMIT_PERIOD'); // the week is full
    expect(await tryAt('2027-02-08T10:00:00Z', 3000)).toBe('ALLOW'); // next Monday
    expect(await tryAt('2027-02-15T10:00:00Z', 100)).toBe('LIMIT_PERIOD'); // the month is full
    expect(await tryAt('2027-03-01T10:00:00Z', 4000)).toBe('ALLOW');
  });

  it('a payment accepted just before nbf, within the skew, does not open one more period', async () => {
    const nbf = at('2027-02-01T00:00:00Z');
    const m = mandate({ per_day: 9000, per_month: 9000 }, { nbf, exp: nbf + 86400 });
    const c = await chainOf(m);
    const o = opts(new InMemorySpendingLedger());
    vi.setSystemTime(new Date('2027-01-31T23:59:30Z'));
    allow(await verifyAuthorization(c, await pay(c, m, 9000), o));
    vi.setSystemTime(new Date('2027-02-01T00:00:05Z'));
    expect(await verifyAuthorization(c, await pay(c, m, 1), o)).toMatchObject({ code: 'LIMIT_PERIOD' });
  });

  it('a refused payment reserves nothing, not even for a moment', async () => {
    const m = mandate({ per_day: 1000, total: 10000 });
    const c = await chainOf(m);
    const ledger = new InMemorySpendingLedger();
    const reserve = vi.spyOn(ledger, 'reserve');
    const release = vi.spyOn(ledger, 'release');
    expect(await verifyAuthorization(c, await pay(c, m, 10000), opts(ledger))).toMatchObject({ code: 'LIMIT_PERIOD' });
    expect(reserve.mock.results.map((r) => r.value)).toEqual([null]);
    expect(release).not.toHaveBeenCalled();
  });

  it('counts on every mandate of the chain, so two sub-agents share the month of the root', async () => {
    const root = mandate({ per_month: 9000 });
    const approval = await wallet.approveMandate(root);
    const other = await generateAgentKey();
    const under = async (key: AgentKey, limits: Partial<Limits>) => {
      const child = createMandate({ agentJwk: key.publicJwk, actions: ['payments.transfer'], counterparties: [PAYEE], limits: { currency: 'EUR', ...limits }, nbf: root.nbf, exp: root.exp });
      const link = await new SignJWT({ mandate: child, parent_id: root.id, parent_hash: mandateHash(root), iat: nowSeconds() })
        .setProtectedHeader({ alg: 'ES256', typ: DELEGATION_TYP })
        .sign(agent.privateKey);
      return { child, chain: { root: approval, delegations: [link] } as MandateChain };
    };
    const o = opts(new InMemorySpendingLedger());
    const a = await under(sub, { per_month: 6000 });
    const b = await under(other, { per_month: 6000 });
    allow(await verifyAuthorization(a.chain, await pay(a.chain, a.child, 6000, sub), o));
    expect(await verifyAuthorization(b.chain, await pay(b.chain, b.child, 3001, other), o)).toMatchObject({ code: 'LIMIT_PERIOD' });
    allow(await verifyAuthorization(b.chain, await pay(b.chain, b.child, 3000, other), o));
    for (const limits of [{ total: 1000 }, { per_month: 9001 }]) {
      const wide = await under(sub, limits);
      expect(await verifyAuthorization(wide.chain, await pay(wide.chain, wide.child, 100, sub), o)).toMatchObject({ code: 'ATTENUATION_VIOLATION', at: 1 });
    }
  });

  it('needs a ledger and an amount', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const { ledger: _, ...o } = opts(new InMemorySpendingLedger());
    expect(await verifyAuthorization(c, await pay(c, m, 100), o)).toMatchObject({ code: 'CONFIGURATION' });
    const bare = await createInvocation(agent.privateKey, { chain: c, mandateId: m.id, action: 'payments.transfer', counterparty: PAYEE, aud: AUD });
    expect(await verifyAuthorization(c, bare, opts(new InMemorySpendingLedger()))).toMatchObject({ code: 'LIMIT_PER_OPERATION' });
  });

  it('does not touch calls that move no money', async () => {
    const m = mandate({ per_day: 0 });
    const c = await chainOf(m);
    const o = opts(new InMemorySpendingLedger());
    const read = await createInvocation(agent.privateKey, { chain: c, mandateId: m.id, action: 'account.read', aud: AUD });
    expect(allow(await verifyAuthorization(c, read, { ...o, expected: { counterparty: null, amount: null } })).reservation).toBeUndefined();
    expect(await verifyAuthorization(c, await pay(c, m, 1), o)).toMatchObject({ code: 'LIMIT_PERIOD' });
  });

  it('refuses a wallet confirmation that carries a period nobody would enforce', async () => {
    const m = mandate({ per_month: 9000, confirm_above: 1000 });
    const c = await chainOf(m);
    const one = createPaymentConfirmation({ agentJwk: agent.publicJwk, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(5000) });
    const good = await wallet.approveMandate(one);
    const odd = await wallet.approveMandate({ ...one, limits: { ...one.limits!, per_month: 10 } });
    const o = opts(new InMemorySpendingLedger());
    expect(await verifyAuthorization(c, await pay(c, m, 5000), { ...o, confirmation: odd })).toMatchObject({ code: 'CONFIRMATION_INVALID' });
    allow(await verifyAuthorization(c, await pay(c, m, 5000), { ...o, confirmation: good }));
  });

  it('maps LIMIT_PERIOD to a 403', () => {
    expect(DENY_PROBLEMS.LIMIT_PERIOD).toMatchObject({ status: 403, code: 'limit_period' });
  });
});

describe('MCP guard', () => {
  it('gives the period back when the tool did not run and keeps it when it did', async () => {
    const m = mandate({ per_day: 100 });
    const c = await chainOf(m);
    let outcome: 'executed' | 'not-executed' = 'not-executed';
    const tool = guardTool(async () => ({ content: [{ type: 'text', text: 'ok' }], _meta: { 'plenipo/outcome': outcome } }), {
      ...opts(new InMemorySpendingLedger()),
      action: 'payments.transfer',
      counterparty: (a: { payee: string; cents: number }) => a.payee,
      amount: (a) => EUR(a.cents),
    });
    const call = async () => {
      const args = { payee: PAYEE, cents: 100 };
      const invocation = await createInvocation(agent.privateKey, { chain: c, mandateId: m.id, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(100), aud: AUD, args });
      return tool(args, { _meta: { [META_KEY]: { chain: c, invocation } } } as never);
    };
    expect((await call()).isError).toBeFalsy();
    outcome = 'executed';
    expect((await call()).isError).toBeFalsy();
    const third = await call();
    expect(third.isError).toBe(true);
    expect(JSON.stringify(third)).toContain('LIMIT_PERIOD');
  });
});

describe('policy engines', () => {
  it('get the periods and the least that is left in them', async () => {
    const m = mandate({ per_day: 5000, per_month: 9000 });
    const c = await chainOf(m);
    const ledger = new InMemorySpendingLedger();
    const d = allow(await verifyAuthorization(c, await pay(c, m, 3000), opts(ledger)));
    const input = await toOpaInput(d, { ledger });
    expect(input.limits).toEqual([{ depth: 0, mandate_id: m.id, currency: 'EUR', per_day: 5000, per_month: 9000, period_residual: 2000 }]);
    const cedar = await toCedarRequest(d, { ledger });
    expect(cedar.entities.find((e) => e.uid.id === m.id)!.attrs).toMatchObject({ per_day: 5000, per_month: 9000, period_residual: 2000 });
  });
});
