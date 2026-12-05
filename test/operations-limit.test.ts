/**
 * `limits.max_operations` (#89): a mandate counts the payments made under it, whatever their amounts.
 */
import { describe, expect, it, beforeAll } from 'vitest';
import { SignJWT } from 'jose';
import {
  createInvocation,
  createMandate,
  generateAgentKey,
  InMemoryNonceStore,
  InMemorySpendingLedger,
  mandateHash,
  nowSeconds,
  verifyAuthorization,
  DELEGATION_TYP,
  OPERATIONS_UNIT,
  DENY_PROBLEMS,
  type AgentKey,
  type Amount,
  type Decision,
  type Mandate,
  type MandateChain,
  type MandateInput,
} from '../src/index.js';
import { createTestPidProvider, createTestWallet, type TestPidProvider, type TestWallet } from '../src/testing.js';
import { guardTool, META_KEY } from '../src/mcp.js';
import { describeMandate } from '../src/ts12.js';

const AUD = 'https://bank.example';
const PAYEE = 'acquaviva.example';
const EUR = (value: number): Amount => ({ value, currency: 'EUR' });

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

const mandate = (o: Partial<MandateInput> = {}): Mandate =>
  createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.transfer', 'account.read'],
    counterparties: [PAYEE],
    limits: { currency: 'EUR', per_operation: 15000, total: 30000, max_operations: 2 },
    maxDepth: 1,
    ...o,
  });

const chainOf = async (m: Mandate): Promise<MandateChain> => ({ root: await wallet.approveMandate(m), delegations: [] });

const pay = (c: MandateChain, m: Mandate, value = 100, key = agent) =>
  createInvocation(key.privateKey, { chain: c, mandateId: m.id, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(value), aud: AUD });

const opts = (ledger = new InMemorySpendingLedger()) => ({ trustedIssuers: [provider.trusted], audience: AUD, nonces: new InMemoryNonceStore(), ledger });

function allow(d: Decision) {
  if (d.decision !== 'ALLOW') throw new Error(`expected ALLOW, got ${d.code}: ${d.reason}`);
  return d;
}

describe('mandate validation', () => {
  it('accepts a count alone, and refuses counts that are not whole positive numbers', () => {
    expect(() => mandate({ limits: { currency: 'EUR', max_operations: 3 } })).not.toThrow();
    for (const n of [0, -1, 1.5, 2_000_000]) {
      expect(() => mandate({ limits: { currency: 'EUR', total: 100, max_operations: n } }), String(n)).toThrow(/max_operations/);
    }
  });
});

describe('display', () => {
  it('names the count in the words a TS12 e-mandate shows', () => {
    expect(describeMandate(mandate())).toContain('at most 2 payments');
    expect(describeMandate(mandate({ limits: { currency: 'EUR', max_operations: 1 } }))).toContain('at most 1 payment.');
  });
});

describe('verification', () => {
  it('allows as many payments as the mandate says, then refuses with LIMIT_OPERATIONS', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = opts();
    for (let i = 0; i < 2; i++) {
      const d = allow(await verifyAuthorization(c, await pay(c, m), o));
      expect(d.operation_reservation).toBeDefined();
      o.ledger.commit(d.operation_reservation!);
      o.ledger.commit(d.reservation!);
    }
    expect(await verifyAuthorization(c, await pay(c, m), o)).toMatchObject({ decision: 'DENY', code: 'LIMIT_OPERATIONS' });
    expect(o.ledger.spent(`${mandateHash(m)}#operations`, OPERATIONS_UNIT)).toBe(2);
  });

  it('gives the amount back when the count refuses the call', async () => {
    const m = mandate({ limits: { currency: 'EUR', total: 30000, max_operations: 1 } });
    const c = await chainOf(m);
    const o = opts();
    allow(await verifyAuthorization(c, await pay(c, m, 500), o));
    expect(await verifyAuthorization(c, await pay(c, m, 700), o)).toMatchObject({ code: 'LIMIT_OPERATIONS' });
    expect(o.ledger.spent(mandateHash(m), 'EUR')).toBe(500);
  });

  it('holds under 10 concurrent payments', async () => {
    const m = mandate({ limits: { currency: 'EUR', max_operations: 3 } });
    const c = await chainOf(m);
    const o = opts();
    const ds = await Promise.all(Array.from({ length: 10 }, async () => verifyAuthorization(c, await pay(c, m), o)));
    expect(ds.filter((d) => d.decision === 'ALLOW')).toHaveLength(3);
  });

  it('does not count calls that move no money', async () => {
    const m = mandate({ limits: { currency: 'EUR', max_operations: 1 } });
    const c = await chainOf(m);
    const o = opts();
    for (let i = 0; i < 3; i++) {
      const read = await createInvocation(agent.privateKey, { chain: c, mandateId: m.id, action: 'account.read', aud: AUD });
      allow(await verifyAuthorization(c, read, { ...o, expected: { counterparty: null, amount: null } }));
    }
    allow(await verifyAuthorization(c, await pay(c, m), o));
  });

  it('needs a ledger', async () => {
    const m = mandate({ limits: { currency: 'EUR', max_operations: 1 } });
    const c = await chainOf(m);
    const { ledger: _, ...o } = opts();
    expect(await verifyAuthorization(c, await pay(c, m), o)).toMatchObject({ code: 'CONFIGURATION' });
  });

  it('counts on every mandate of the chain, and a delegation cannot drop or raise the count', async () => {
    const root = mandate({ limits: { currency: 'EUR', total: 30000, max_operations: 3 } });
    const sign = async (child: Mandate) =>
      new SignJWT({ mandate: child, parent_id: root.id, parent_hash: mandateHash(root), iat: nowSeconds() })
        .setProtectedHeader({ alg: 'ES256', typ: DELEGATION_TYP })
        .sign(agent.privateKey);
    const childOf = (limits: MandateInput['limits']) =>
      createMandate({ agentJwk: sub.publicJwk, actions: ['payments.transfer'], counterparties: [PAYEE], limits, nbf: root.nbf, exp: root.exp });
    const rootApproval = await wallet.approveMandate(root);
    for (const limits of [{ currency: 'EUR', total: 30000 }, { currency: 'EUR', total: 30000, max_operations: 4 }]) {
      const child = childOf(limits);
      const c: MandateChain = { root: rootApproval, delegations: [await sign(child)] };
      expect(await verifyAuthorization(c, await pay(c, child, 100, sub), opts()), JSON.stringify(limits)).toMatchObject({ code: 'ATTENUATION_VIOLATION' });
    }
    const child = childOf({ currency: 'EUR', total: 30000, max_operations: 1 });
    const c: MandateChain = { root: rootApproval, delegations: [await sign(child)] };
    const o = opts();
    allow(await verifyAuthorization(c, await pay(c, child, 100, sub), o));
    expect(await verifyAuthorization(c, await pay(c, child, 100, sub), o)).toMatchObject({ code: 'LIMIT_OPERATIONS', decision: 'DENY' });
  });

  it('maps LIMIT_OPERATIONS to a 403', () => {
    expect(DENY_PROBLEMS.LIMIT_OPERATIONS).toMatchObject({ status: 403, code: 'limit_operations' });
  });
});

describe('MCP guard', () => {
  it('commits the count when the tool ran and gives it back when it did not', async () => {
    const m = mandate({ limits: { currency: 'EUR', max_operations: 1 } });
    const c = await chainOf(m);
    const o = opts();
    let outcome: 'executed' | 'not-executed' = 'not-executed';
    const tool = guardTool(async () => ({ content: [{ type: 'text', text: 'ok' }], _meta: { 'plenipo/outcome': outcome } }), {
      ...o,
      action: 'payments.transfer',
      counterparty: (a: { payee: string; cents: number }) => a.payee,
      amount: (a) => EUR(a.cents),
    });
    const call = async () => {
      const args = { payee: PAYEE, cents: 100 };
      const invocation = await createInvocation(agent.privateKey, { chain: c, mandateId: m.id, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(100), aud: AUD, args });
      return tool(args, { _meta: { [META_KEY]: { chain: c, invocation } } } as never);
    };
    expect((await call()).isError).toBeFalsy(); // not executed: the count is given back
    outcome = 'executed';
    expect((await call()).isError).toBeFalsy();
    const third = await call();
    expect(third.isError).toBe(true);
    expect(JSON.stringify(third)).toContain('LIMIT_OPERATIONS');
  });
});
