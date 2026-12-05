/**
 * Payment safeguards (#83): requireIdempotency, duplicates, strict mode and the production config check.
 * Every rule is tested for the case it refuses and for the case it lets through.
 */
import { describe, expect, it, beforeAll, vi } from 'vitest';
import { exportJWK, generateKeyPair } from 'jose';
import {
  createInvocation,
  createMandate,
  generateAgentKey,
  InMemoryIdempotencyStore,
  InMemoryNonceStore,
  InMemoryRevocationRegistry,
  InMemorySpendingLedger,
  newIdempotencyKey,
  verifyAuthorization,
  productionConfigProblems,
  assertProductionConfig,
  createGateway,
  authorizationHeaders,
  StatusListPublisher,
  StatusListCache,
  DEFAULT_STRICT_STATUS_AGE_SECONDS,
  DENY_PROBLEMS,
  type AgentKey,
  type Amount,
  type Decision,
  type Mandate,
  type MandateChain,
  type MandateInput,
  type NonceStore,
  type SpendingLedger,
  type StatusFetcher,
  type VerifyOptions,
  type GatewayRoute,
} from '../src/index.js';
import { createTestPidProvider, createTestWallet, type TestPidProvider, type TestWallet } from '../src/testing.js';
import { guardTool, META_KEY } from '../src/mcp.js';

const AUD = 'https://bank.example';
const PAYEE = 'acquaviva.example';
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

function mandate(o: Partial<MandateInput> = {}): Mandate {
  return createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.transfer', 'account.read'],
    counterparties: [PAYEE],
    limits: { currency: 'EUR', per_operation: 15000, total: 30000 },
    ...o,
  });
}

async function chainOf(m: Mandate): Promise<MandateChain> {
  return { root: await wallet.approveMandate(m), delegations: [] };
}

interface Payment {
  payee?: string;
  value?: number;
  reference?: string;
  idem?: string | null;
}

const argsOf = (p: Payment) => ({ payee: p.payee ?? PAYEE, amount_cents: p.value ?? 4120, reference: p.reference ?? 'AcquaViva Q3 2026' });

async function pay(chain: MandateChain, m: Mandate, p: Payment = {}) {
  const args = argsOf(p);
  return createInvocation(agent.privateKey, {
    chain,
    mandateId: m.id,
    action: 'payments.transfer',
    counterparty: args.payee,
    amount: EUR(args.amount_cents),
    aud: AUD,
    args,
    ...(p.idem === null ? {} : { idempotencyKey: p.idem ?? newIdempotencyKey() }),
  });
}

const expectedOf = (p: Payment) => {
  const args = argsOf(p);
  return { action: 'payments.transfer', counterparty: args.payee, amount: EUR(args.amount_cents), args };
};

function stores() {
  return {
    trustedIssuers: [provider.trusted],
    audience: AUD,
    nonces: new InMemoryNonceStore(),
    ledger: new InMemorySpendingLedger(),
    idempotency: new InMemoryIdempotencyStore(),
    duplicates: new InMemoryIdempotencyStore(),
  };
}

function allow(d: Decision) {
  if (d.decision !== 'ALLOW') throw new Error(`expected ALLOW, got ${d.code}: ${d.reason}`);
  return d;
}

/** Ends the attempts of an ALLOW decision as a service does after running the payment. */
async function settle(d: Decision, o: ReturnType<typeof stores>, outcome: 'executed' | 'not_executed' | 'unknown') {
  const a = allow(d);
  if (a.idempotency) await o.idempotency.finish(a.idempotency.key, a.idempotency.attempt, outcome);
  if (a.duplicate) await o.duplicates.finish(a.duplicate.key, a.duplicate.attempt, outcome);
  if (a.reservation) {
    if (outcome === 'executed') await o.ledger.commit(a.reservation);
    if (outcome === 'not_executed') await o.ledger.release(a.reservation);
  }
}

describe('requireIdempotency', () => {
  it('refuses a money call without idem and allows it with one', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = { ...stores(), requireIdempotency: true };
    expect(await verifyAuthorization(c, await pay(c, m, { idem: null }), { ...o, expected: expectedOf({}) })).toMatchObject({
      decision: 'DENY',
      code: 'IDEMPOTENCY_REQUIRED',
    });
    allow(await verifyAuthorization(c, await pay(c, m), { ...o, expected: expectedOf({}) }));
  });

  it('does not apply to calls the service declares as moving no money', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const inv = await createInvocation(agent.privateKey, { chain: c, mandateId: m.id, action: 'account.read', aud: AUD, args: {} });
    allow(await verifyAuthorization(c, inv, { ...stores(), requireIdempotency: true, expected: { action: 'account.read', counterparty: null, amount: null, args: {} } }));
  });

  it('needs an idempotency store', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const { idempotency: _, ...o } = stores();
    expect(await verifyAuthorization(c, await pay(c, m, { idem: null }), { ...o, requireIdempotency: true })).toMatchObject({ code: 'CONFIGURATION' });
  });
});

describe('duplicates', () => {
  it('refuses the same bill signed again with a new idem once the first ran', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = stores();
    const first = await verifyAuthorization(c, await pay(c, m), { ...o, expected: expectedOf({}) });
    await settle(first, o, 'executed');
    const again = await verifyAuthorization(c, await pay(c, m), { ...o, expected: expectedOf({}) });
    expect(again).toMatchObject({ decision: 'DENY', code: 'DUPLICATE_SUSPECTED' });
  });

  it('answers a captured copy of the call REPLAY, not as a duplicate', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = stores();
    const inv = await pay(c, m);
    await settle(await verifyAuthorization(c, inv, o), o, 'executed');
    expect(await verifyAuthorization(c, inv, o)).toMatchObject({ code: 'REPLAY' });
  });

  it('spends the nonce of a refused duplicate, so its copy is a REPLAY too', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = stores();
    await settle(await verifyAuthorization(c, await pay(c, m), o), o, 'executed');
    const second = await pay(c, m);
    expect(await verifyAuthorization(c, second, o)).toMatchObject({ code: 'DUPLICATE_SUSPECTED' });
    expect(await verifyAuthorization(c, second, o)).toMatchObject({ code: 'REPLAY' });
  });

  it('sees the same payment through another audience of the service as a duplicate', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = stores();
    await settle(await verifyAuthorization(c, await pay(c, m), o), o, 'executed');
    const rest = 'https://bank.example/psd2';
    const args = argsOf({});
    const inv = await createInvocation(agent.privateKey, { chain: c, mandateId: m.id, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(4120), aud: rest, args, idempotencyKey: newIdempotencyKey() });
    expect(await verifyAuthorization(c, inv, { ...o, audience: rest })).toMatchObject({ code: 'DUPLICATE_SUSPECTED' });
  });

  it('refuses an identical payment while the first is still running', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = stores();
    allow(await verifyAuthorization(c, await pay(c, m), o));
    expect(await verifyAuthorization(c, await pay(c, m), o)).toMatchObject({ code: 'DUPLICATE_SUSPECTED' });
  });

  it('lets the payment through again when the first certainly did not run', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = stores();
    await settle(await verifyAuthorization(c, await pay(c, m), o), o, 'not_executed');
    allow(await verifyAuthorization(c, await pay(c, m), o));
  });

  it('keeps blocking after an unknown outcome until the ledger says the money did not leave', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const ledger = new InMemorySpendingLedger() as SpendingLedger & { reservation?: (id: string) => Promise<{ state: string }> };
    const states = new Map<string, string>();
    ledger.reservation = async (id) => ({ state: states.get(id) ?? 'pending' });
    const o = { ...stores(), ledger };
    const first = allow(await verifyAuthorization(c, await pay(c, m), o));
    await o.duplicates.finish(first.duplicate!.key, first.duplicate!.attempt, 'unknown');
    expect(await verifyAuthorization(c, await pay(c, m), o)).toMatchObject({ code: 'DUPLICATE_SUSPECTED' });
    states.set(first.reservation!, 'released');
    await ledger.release(first.reservation!);
    allow(await verifyAuthorization(c, await pay(c, m), o));
  });

  it('answers the retry of the same intention ALREADY_EXECUTED, not as a duplicate', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = stores();
    const idem = newIdempotencyKey();
    await settle(await verifyAuthorization(c, await pay(c, m, { idem }), o), o, 'executed');
    expect(await verifyAuthorization(c, await pay(c, m, { idem }), o)).toMatchObject({ code: 'ALREADY_EXECUTED' });
  });

  it('treats another payee, amount or reference as another payment', async () => {
    const m = mandate({ counterparties: [PAYEE, 'lumen-energia.example'] });
    const c = await chainOf(m);
    const o = stores();
    await settle(await verifyAuthorization(c, await pay(c, m), o), o, 'executed');
    allow(await verifyAuthorization(c, await pay(c, m, { value: 4121 }), o));
    allow(await verifyAuthorization(c, await pay(c, m, { reference: 'AcquaViva Q4 2026' }), o));
    allow(await verifyAuthorization(c, await pay(c, m, { payee: 'lumen-energia.example' }), o));
  });

  it('starts anew under a mandate the person approves again', async () => {
    const o = stores();
    const m1 = mandate();
    const c1 = await chainOf(m1);
    await settle(await verifyAuthorization(c1, await pay(c1, m1), o), o, 'executed');
    const m2 = mandate();
    const c2 = await chainOf(m2);
    allow(await verifyAuthorization(c2, await pay(c2, m2), o));
  });

  it('forgets executed payments after the store retention, which is the duplicate window', async () => {
    let t = Date.now();
    const m = mandate();
    const c = await chainOf(m);
    const o = { ...stores(), duplicates: new InMemoryIdempotencyStore({ retentionSeconds: 60, now: () => t }) };
    await settle(await verifyAuthorization(c, await pay(c, m), o), o, 'executed');
    expect(await verifyAuthorization(c, await pay(c, m), o)).toMatchObject({ code: 'DUPLICATE_SUSPECTED' });
    t += 61_000;
    allow(await verifyAuthorization(c, await pay(c, m), o));
  });

  it('is enforced by the MCP guard: the handler runs once and a not-executed result frees the record', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = stores();
    let calls = 0;
    let outcome: 'executed' | 'not-executed' = 'not-executed';
    const tool = guardTool(
      async () => {
        calls++;
        return { content: [{ type: 'text', text: 'ok' }], _meta: { 'plenipo/outcome': outcome } };
      },
      { ...o, action: 'payments.transfer', counterparty: (a: ReturnType<typeof argsOf>) => a.payee, amount: (a) => EUR(a.amount_cents) },
    );
    const call = async () => tool(argsOf({}), { _meta: { [META_KEY]: { chain: c, invocation: await pay(c, m) } } } as never);
    await call(); // not executed: record freed
    outcome = 'executed';
    expect((await call()).isError).toBeFalsy();
    const dup = await call();
    expect(dup.isError).toBe(true);
    expect(JSON.stringify(dup)).toContain('DUPLICATE_SUSPECTED');
    expect(calls).toBe(2);
  });

  it('is enforced by the HTTP gateway with a 409 duplicate_suspected', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = stores();
    let calls = 0;
    const route: GatewayRoute = {
      method: 'POST',
      path: '/transfers',
      action: 'payments.transfer',
      counterparty: (r) => (r.json() as { payee: string }).payee,
      amount: (r) => EUR((r.json() as { amount_cents: number }).amount_cents),
      args: (r) => r.json(),
    };
    const gw = createGateway({
      routes: [route],
      verify: o,
      downstream: async () => {
        calls++;
        return new Response('{}', { status: 201 });
      },
    });
    const send = async () => {
      const inv = await pay(c, m);
      return gw.handle(new Request(`${AUD}/transfers`, { method: 'POST', headers: { 'content-type': 'application/json', ...authorizationHeaders(c, inv) }, body: JSON.stringify(argsOf({})) }));
    };
    expect((await send()).status).toBe(201);
    const second = await send();
    expect(second.status).toBe(409);
    expect(await second.json()).toMatchObject({ code: 'duplicate_suspected' });
    expect(calls).toBe(1);
  });
});

describe('strict mode', () => {
  const strictOpts = (extra: Partial<VerifyOptions> = {}, p: Payment = {}): VerifyOptions => ({
    ...stores(),
    strict: { singleInstance: true },
    expected: expectedOf(p),
    ...extra,
  });

  it('allows a payment under a narrow mandate', async () => {
    const m = mandate();
    const c = await chainOf(m);
    allow(await verifyAuthorization(c, await pay(c, m), strictOpts()));
  });

  it('needs a complete expected and, for payments, a ledger and idempotency and duplicate stores', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const inv = await pay(c, m);
    expect(await verifyAuthorization(c, inv, { ...stores(), strict: { singleInstance: true } })).toMatchObject({ code: 'CONFIGURATION' });
    expect(await verifyAuthorization(c, inv, { ...stores(), strict: { singleInstance: true }, expected: { action: 'payments.transfer', counterparty: PAYEE, amount: EUR(4120) } })).toMatchObject({
      code: 'CONFIGURATION',
    });
    for (const k of ['ledger', 'idempotency', 'duplicates'] as const) {
      const o = strictOpts();
      delete (o as unknown as Record<string, unknown>)[k];
      expect(await verifyAuthorization(c, inv, o), k).toMatchObject({ code: 'CONFIGURATION' });
    }
  });

  it('refuses a payment without idem', async () => {
    const m = mandate();
    const c = await chainOf(m);
    expect(await verifyAuthorization(c, await pay(c, m, { idem: null }), strictOpts())).toMatchObject({ code: 'IDEMPOTENCY_REQUIRED' });
  });

  it('refuses chains with no payee restriction, no total, or wildcard payees', async () => {
    for (const [o, at] of [
      [{ counterparties: undefined }, undefined],
      [{ limits: { currency: 'EUR', per_operation: 15000 } }, undefined],
      [{ counterparties: ['*.acquaviva.example'] }, 0],
    ] as const) {
      const m = mandate(o as Partial<MandateInput>);
      const c = await chainOf(m);
      const p = o.counterparties?.[0]?.startsWith('*') ? { payee: 'pay.acquaviva.example' } : {};
      const d = await verifyAuthorization(c, await pay(c, m, p), strictOpts({}, p));
      expect(d, JSON.stringify(o)).toMatchObject({ decision: 'DENY', code: 'MANDATE_TOO_BROAD', ...(at !== undefined ? { at } : {}) });
    }
  });

  it('accepts wildcard payees when the service opts in', async () => {
    const m = mandate({ counterparties: ['*.acquaviva.example'] });
    const c = await chainOf(m);
    const p = { payee: 'pay.acquaviva.example' };
    allow(await verifyAuthorization(c, await pay(c, m, p), strictOpts({ strict: { singleInstance: true, allowWildcardCounterparties: true } }, p)));
  });

  it('refuses punycode payees unless the service opts in', async () => {
    const host = 'xn--acquavva-g6a.example';
    const m = mandate({ counterparties: [host] });
    const c = await chainOf(m);
    const p = { payee: host };
    expect(await verifyAuthorization(c, await pay(c, m, p), strictOpts({}, p))).toMatchObject({ code: 'COUNTERPARTY_NOT_PERMITTED' });
    allow(await verifyAuthorization(c, await pay(c, m, p), strictOpts({ strict: { singleInstance: true, allowPunycodeCounterparties: true } }, p)));
  });

  it('leaves calls that move no money alone, even under a broad mandate', async () => {
    const m = mandate({ counterparties: undefined, limits: undefined });
    const c = await chainOf(m);
    const { ledger: _l, idempotency: _i, duplicates: _d, ...o } = stores();
    const inv = await createInvocation(agent.privateKey, { chain: c, mandateId: m.id, action: 'account.read', aud: AUD, args: {} });
    allow(await verifyAuthorization(c, inv, { ...o, strict: { singleInstance: true }, expected: { action: 'account.read', counterparty: null, amount: null, args: {} } }));
  });

  it('refuses in-memory stores unless the service is a single process, and accepts shared ones', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await pay(c, m), { ...stores(), strict: true, expected: expectedOf({}) });
    expect(d).toMatchObject({ decision: 'DENY', code: 'CONFIGURATION' });
    if (d.decision === 'DENY') expect(d.reason).toMatch(/nonces, ledger, idempotency, duplicates/);
    // The same stores seen through their interfaces, as a shared store would be.
    const mem = stores();
    const nonces: NonceStore = { consume: (n) => mem.nonces.consume(n), retentionSeconds: 3600 };
    const ledger: SpendingLedger = {
      spent: (k, cur) => mem.ledger.spent(k, cur),
      reserve: (e, a) => mem.ledger.reserve(e, a),
      commit: (r) => mem.ledger.commit(r),
      release: (r) => mem.ledger.release(r),
    };
    const wrap = (s: InMemoryIdempotencyStore) => {
      const w = Object.create(null) as InMemoryIdempotencyStore;
      for (const k of ['claim', 'attach', 'finish', 'resolve', 'get', 'unresolved'] as const) (w as never as Record<string, unknown>)[k] = (s[k] as (...a: never[]) => unknown).bind(s);
      return Object.assign(w, { retentionSeconds: s.retentionSeconds, leaseSeconds: s.leaseSeconds });
    };
    const shared = { ...mem, nonces, ledger, idempotency: wrap(mem.idempotency), duplicates: wrap(mem.duplicates) };
    allow(await verifyAuthorization(c, await pay(c, m), { ...shared, strict: true, expected: expectedOf({}) }));
  });

  it(`checks status lists at most ${DEFAULT_STRICT_STATUS_AGE_SECONDS} s old on payments`, async () => {
    const PLATFORM = 'https://platform.example';
    const pair = await generateKeyPair('ES256', { extractable: true });
    const publisher = new StatusListPublisher({ uri: `${PLATFORM}/status/1`, signingKey: pair.privateKey, iss: PLATFORM, size: 1024 });
    const jwk = (await exportJWK(pair.publicKey)) as Record<string, unknown>;
    const ref = publisher.allocate();
    const m = mandate({ status: ref });
    const c = await chainOf(m);
    const fetcher = vi.fn<StatusFetcher>(async () => publisher.token());
    const status = { statusFetcher: fetcher, statusCache: new StatusListCache(300), mandateStatusTrust: { trustedIssuers: [{ iss: PLATFORM, jwk }] } };
    allow(await verifyAuthorization(c, await pay(c, m), strictOpts(status)));
    publisher.revoke(ref);
    const now = Math.floor(Date.now() / 1000) + DEFAULT_STRICT_STATUS_AGE_SECONDS + 1;
    expect(await verifyAuthorization(c, await pay(c, m, { reference: 'later' }), strictOpts({ ...status, now }, { reference: 'later' }))).toMatchObject({ code: 'REVOKED' });
    expect(fetcher.mock.calls[1][1]).toEqual({ maxAgeSeconds: DEFAULT_STRICT_STATUS_AGE_SECONDS });
  });
});

describe('problem documents', () => {
  it('maps the new codes', () => {
    expect(DENY_PROBLEMS.IDEMPOTENCY_REQUIRED).toMatchObject({ status: 400, code: 'idempotency_required' });
    expect(DENY_PROBLEMS.DUPLICATE_SUSPECTED).toMatchObject({ status: 409, code: 'duplicate_suspected' });
    expect(DENY_PROBLEMS.MANDATE_TOO_BROAD).toMatchObject({ status: 403, code: 'mandate_too_broad' });
  });
});

describe('production config check', () => {
  const shared = () => {
    const nonces: NonceStore = { consume: () => true, retentionSeconds: 3600 };
    const ledger: SpendingLedger = { spent: () => 0, reserve: () => 'r', commit: () => undefined, release: () => undefined };
    const idem = new InMemoryIdempotencyStore();
    // A shared store seen through its interface: not an in-memory instance.
    const sharedIdem = Object.create(Object.getPrototypeOf(Object.prototype)) as typeof idem;
    Object.assign(sharedIdem, { claim: idem.claim.bind(idem), retentionSeconds: 86400, leaseSeconds: 300 });
    return {
      trustedIssuers: [provider.trusted],
      audience: AUD,
      nonces,
      ledger,
      idempotency: sharedIdem,
      duplicates: sharedIdem,
      strict: true,
      certificateRevocation: { policy: 'hard-fail' as const },
      acceptedRootAudiences: ['https://platform.example'],
    };
  };

  it('finds nothing in a shared, strict configuration', () => {
    expect(productionConfigProblems(shared())).toEqual([]);
    expect(() => assertProductionConfig(shared())).not.toThrow();
  });

  it('names in-memory stores, strict off and skipped status checks', () => {
    const o = {
      ...shared(),
      nonces: new InMemoryNonceStore(),
      ledger: new InMemorySpendingLedger(),
      idempotency: new InMemoryIdempotencyStore(),
      duplicates: undefined,
      revocation: new InMemoryRevocationRegistry(),
      strict: false,
      pidStatus: 'skip' as const,
      maxInvocationAgeSeconds: 900,
    };
    const options = productionConfigProblems(o).map((p) => p.option);
    expect(options).toEqual(
      expect.arrayContaining(['nonces', 'ledger', 'idempotency', 'duplicates', 'revocation', 'strict', 'pidStatus', 'maxInvocationAgeSeconds']),
    );
    expect(() => assertProductionConfig(o)).toThrow(/unsafe production configuration/);
  });

  it('accepts in-memory stores for a single instance, and no money stores for a service that moves none', () => {
    const o = { ...shared(), nonces: new InMemoryNonceStore(), ledger: undefined, idempotency: undefined, duplicates: undefined, strict: false };
    expect(productionConfigProblems(o, { singleInstance: true, movesMoney: false })).toEqual([]);
  });
});
