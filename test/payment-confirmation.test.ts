/**
 * Wallet confirmation above `limits.confirm_above` (#90): a one-time mandate the same person approves for
 * exactly one payment, by the agent that makes it, for a few minutes.
 */
import { describe, expect, it, beforeAll } from 'vitest';
import { SignJWT } from 'jose';
import {
  authorizationHeaders,
  createGateway,
  createInvocation,
  createMandate,
  createPaymentConfirmation,
  generateAgentKey,
  InMemoryNonceStore,
  InMemorySpendingLedger,
  mandateHash,
  nowSeconds,
  validateMandate,
  verifyAuthorization,
  DELEGATION_TYP,
  DENY_PROBLEMS,
  type AgentKey,
  type Amount,
  type Decision,
  type GatewayRoute,
  type Mandate,
  type MandateChain,
  type MandateInput,
  type NonceStore,
  type RootAuthorization,
} from '../src/index.js';
import { createTestPidProvider, createTestWallet, type TestPidProvider, type TestWallet } from '../src/testing.js';
import { guardTool, META_KEY } from '../src/mcp.js';
import { describeMandate } from '../src/ts12.js';

const AUD = 'https://bank.example';
const PAYEE = 'lumen-energia.example';
const EUR = (value: number): Amount => ({ value, currency: 'EUR' });

let provider: TestPidProvider;
let wallet: TestWallet;
let otherWallet: TestWallet;
let untrustedWallet: TestWallet;
let agent: AgentKey;
let sub: AgentKey;
let stranger: AgentKey;

beforeAll(async () => {
  provider = await createTestPidProvider();
  const untrusted = await createTestPidProvider();
  wallet = await createTestWallet();
  wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Mario', family_name: 'Rossi' }));
  otherWallet = await createTestWallet();
  otherWallet.storePid(await provider.issuePid(otherWallet.holderJwk, { given_name: 'Luca', family_name: 'Bianchi' }));
  untrustedWallet = await createTestWallet();
  untrustedWallet.storePid(await untrusted.issuePid(untrustedWallet.holderJwk, { given_name: 'Mario', family_name: 'Rossi' }));
  agent = await generateAgentKey();
  sub = await generateAgentKey();
  stranger = await generateAgentKey();
});

const mandate = (o: Partial<MandateInput> = {}): Mandate =>
  createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.transfer'],
    counterparties: [PAYEE],
    limits: { currency: 'EUR', per_operation: 50000, total: 100000, confirm_above: 5000 },
    maxDepth: 1,
    ...o,
  });
const chainOf = async (m: Mandate): Promise<MandateChain> => ({ root: await wallet.approveMandate(m), delegations: [] });
const pay = (c: MandateChain, m: Mandate, value: number, key = agent) =>
  createInvocation(key.privateKey, { chain: c, mandateId: m.id, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(value), aud: AUD });
const confirm = (value: number, o: { key?: AgentKey; payee?: string; action?: string; w?: TestWallet; ttl?: number } = {}): Promise<RootAuthorization> =>
  (o.w ?? wallet).approveMandate(
    createPaymentConfirmation({
      agentJwk: (o.key ?? agent).publicJwk,
      action: o.action ?? 'payments.transfer',
      counterparty: o.payee ?? PAYEE,
      amount: EUR(value),
      ...(o.ttl ? { ttlSeconds: o.ttl } : {}),
    }),
  );
const opts = (extra: Record<string, unknown> = {}) => ({
  trustedIssuers: [provider.trusted],
  audience: AUD,
  nonces: new InMemoryNonceStore(),
  ledger: new InMemorySpendingLedger(),
  ...extra,
});

function allow(d: Decision) {
  if (d.decision !== 'ALLOW') throw new Error(`expected ALLOW, got ${d.code}: ${d.reason}`);
  return d;
}

describe('mandate', () => {
  it('validates the threshold, keeps it under delegation, and shows it in the TS12 words', async () => {
    expect(() => mandate({ limits: { currency: 'EUR', confirm_above: 1000 } })).not.toThrow();
    expect(validateMandate({ ...mandate(), limits: { currency: 'EUR', total: 100, confirm_above: -1 } })).not.toEqual([]);
    expect(describeMandate(mandate())).toContain('payments above 50.00 EUR confirmed in the wallet');
  });

  it('builds a confirmation for exactly one payment and refuses long ones', () => {
    const m = createPaymentConfirmation({ agentJwk: agent.publicJwk, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(8430) });
    expect(m.limits).toEqual({ currency: 'EUR', per_operation: 8430, total: 8430, max_operations: 1 });
    expect(m.purpose).toBe(`Confirm one payment of 84.30 EUR to ${PAYEE}`);
    expect(m.exp - m.nbf).toBe(300);
    expect(() => createPaymentConfirmation({ agentJwk: agent.publicJwk, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(1), ttlSeconds: 601 })).toThrow();
  });
});

describe('verification', () => {
  it('needs no confirmation up to the threshold', async () => {
    const m = mandate();
    const c = await chainOf(m);
    allow(await verifyAuthorization(c, await pay(c, m, 5000), opts()));
  });

  it('refuses a payment above the threshold without confirmation, and allows it with one', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = opts();
    expect(await verifyAuthorization(c, await pay(c, m, 8430), o)).toMatchObject({ decision: 'DENY', code: 'CONFIRMATION_REQUIRED' });
    const confirmation = await confirm(8430);
    const d = allow(await verifyAuthorization(c, await pay(c, m, 8430), { ...o, confirmation }));
    expect(d.confirmation?.mandate_id).toBeDefined();
  });

  it('spends a confirmation once, and only when the payment is allowed', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = opts();
    const confirmation = await confirm(8430);
    // Refused for another reason: the confirmation is not spent.
    expect(await verifyAuthorization(c, await pay(c, m, 8430), { ...o, confirmation, expected: { counterparty: 'other.example' } })).toMatchObject({ code: 'INVOCATION_MISMATCH' });
    allow(await verifyAuthorization(c, await pay(c, m, 8430), { ...o, confirmation }));
    expect(await verifyAuthorization(c, await pay(c, m, 8430), { ...o, confirmation })).toMatchObject({ code: 'CONFIRMATION_INVALID' });
  });

  it('refuses a confirmation for another amount, payee, action or agent', async () => {
    const m = mandate();
    const c = await chainOf(m);
    for (const [label, confirmation] of [
      ['amount', await confirm(8431)],
      ['payee', await confirm(8430, { payee: 'acquaviva.example' })],
      ['action', await confirm(8430, { action: 'payments.instant' })],
      ['agent', await confirm(8430, { key: stranger })],
    ] as const) {
      expect(await verifyAuthorization(c, await pay(c, m, 8430), opts({ confirmation })), label).toMatchObject({ code: 'CONFIRMATION_INVALID' });
    }
  });

  it('refuses a confirmation by another person or from an untrusted PID provider', async () => {
    const m = mandate();
    const c = await chainOf(m);
    expect(await verifyAuthorization(c, await pay(c, m, 8430), opts({ confirmation: await confirm(8430, { w: otherWallet }) }))).toMatchObject({ code: 'CONFIRMATION_INVALID' });
    expect(await verifyAuthorization(c, await pay(c, m, 8430), opts({ confirmation: await confirm(8430, { w: untrustedWallet }) }))).toMatchObject({ code: 'CONFIRMATION_INVALID' });
  });

  it('refuses an expired confirmation and one that lasts too long', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const confirmation = await confirm(8430, { ttl: 60 });
    const inv = await pay(c, m, 8430);
    expect(await verifyAuthorization(c, inv, opts({ confirmation, now: nowSeconds() + 61 }))).toMatchObject({ code: 'CONFIRMATION_INVALID' });
    const long = await wallet.approveMandate(
      createMandate({ agentJwk: agent.publicJwk, actions: ['payments.transfer'], counterparties: [PAYEE], limits: { currency: 'EUR', per_operation: 8430, total: 8430, max_operations: 1 }, ttlSeconds: 3600 }),
    );
    expect(await verifyAuthorization(c, await pay(c, m, 8430), opts({ confirmation: long }))).toMatchObject({ code: 'CONFIRMATION_INVALID' });
  });

  it('confirms the account too, when the mandate lists accounts', async () => {
    const account = { iban: 'IT62A0306909606100000000001', name: 'Lumen Energia S.p.A.' };
    const m = mandate({ accounts: [account] });
    const c = await chainOf(m);
    const o = opts({ expected: { account: account.iban } });
    expect(await verifyAuthorization(c, await pay(c, m, 8430), { ...o, confirmation: await confirm(8430) })).toMatchObject({ code: 'CONFIRMATION_INVALID' });
    const withAccount = await wallet.approveMandate(
      createPaymentConfirmation({ agentJwk: agent.publicJwk, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(8430), account }),
    );
    allow(await verifyAuthorization(c, await pay(c, m, 8430), { ...o, confirmation: withAccount }));
  });

  it('applies the lowest threshold of the chain to a sub-agent, which cannot drop or raise it', async () => {
    const root = mandate();
    const rootApproval = await wallet.approveMandate(root);
    const sign = async (child: Mandate) =>
      new SignJWT({ mandate: child, parent_id: root.id, parent_hash: mandateHash(root), iat: nowSeconds() })
        .setProtectedHeader({ alg: 'ES256', typ: DELEGATION_TYP })
        .sign(agent.privateKey);
    const childOf = (confirm_above?: number) =>
      createMandate({
        agentJwk: sub.publicJwk,
        actions: ['payments.transfer'],
        counterparties: [PAYEE],
        limits: { currency: 'EUR', per_operation: 50000, total: 100000, ...(confirm_above !== undefined ? { confirm_above } : {}) },
        nbf: root.nbf,
        exp: root.exp,
      });
    for (const t of [undefined, 6000]) {
      const child = childOf(t);
      const c: MandateChain = { root: rootApproval, delegations: [await sign(child)] };
      expect(await verifyAuthorization(c, await pay(c, child, 100, sub), opts()), String(t)).toMatchObject({ code: 'ATTENUATION_VIOLATION' });
    }
    const child = childOf(2000);
    const c: MandateChain = { root: rootApproval, delegations: [await sign(child)] };
    expect(await verifyAuthorization(c, await pay(c, child, 3000, sub), opts())).toMatchObject({ code: 'CONFIRMATION_REQUIRED' });
    allow(await verifyAuthorization(c, await pay(c, child, 3000, sub), opts({ confirmation: await confirm(3000, { key: sub }) })));
  });

  it('needs a nonce store that remembers confirmations while they are valid', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const seen = new Set<string>();
    const nonces: NonceStore = { consume: (n) => (seen.has(n) ? false : (seen.add(n), true)), retentionSeconds: 300 };
    expect(await verifyAuthorization(c, await pay(c, m, 8430), opts({ nonces, confirmation: await confirm(8430) }))).toMatchObject({ code: 'CONFIGURATION' });
  });

  it('maps the new codes', () => {
    expect(DENY_PROBLEMS.CONFIRMATION_REQUIRED).toMatchObject({ status: 403, code: 'confirmation_required' });
    expect(DENY_PROBLEMS.CONFIRMATION_INVALID).toMatchObject({ status: 401, code: 'confirmation_invalid' });
  });
});

describe('MCP guard and HTTP gateway', () => {
  it('reads the confirmation from the request _meta', async () => {
    const m = mandate();
    const c = await chainOf(m);
    let runs = 0;
    const tool = guardTool(async () => (runs++, { content: [{ type: 'text' as const, text: 'ok' }] }), {
      ...opts(),
      action: 'payments.transfer',
      counterparty: (a: { payee: string; cents: number }) => a.payee,
      amount: (a) => EUR(a.cents),
    });
    const args = { payee: PAYEE, cents: 8430 };
    const call = async (confirmation?: unknown) => {
      const invocation = await createInvocation(agent.privateKey, { chain: c, mandateId: m.id, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(8430), aud: AUD, args });
      return tool(args, { _meta: { [META_KEY]: { chain: c, invocation, ...(confirmation ? { confirmation } : {}) } } } as never);
    };
    expect(JSON.stringify(await call())).toContain('CONFIRMATION_REQUIRED');
    expect(JSON.stringify(await call({ transaction_data: 'x' }))).toContain('MALFORMED');
    expect((await call(await confirm(8430))).isError).toBeFalsy();
    expect(runs).toBe(1);
  });

  it('reads the confirmation from the Plenipo-Confirmation header and never forwards it', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const seen: string[] = [];
    const route: GatewayRoute = {
      method: 'POST',
      path: '/transfers',
      action: 'payments.transfer',
      counterparty: (r) => (r.json() as { payee: string }).payee,
      amount: (r) => EUR((r.json() as { cents: number }).cents),
      args: (r) => r.json(),
    };
    const gw = createGateway({
      routes: [route],
      verify: opts(),
      downstream: async (req) => {
        seen.push(...[...req.headers.keys()].filter((h) => h.startsWith('plenipo')));
        return new Response('{}', { status: 201 });
      },
    });
    const send = async (confirmation?: RootAuthorization) => {
      const body = { payee: PAYEE, cents: 8430 };
      const inv = await createInvocation(agent.privateKey, { chain: c, mandateId: m.id, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(8430), aud: AUD, args: body });
      return gw.handle(new Request(`${AUD}/transfers`, { method: 'POST', headers: { 'content-type': 'application/json', ...authorizationHeaders(c, inv, confirmation) }, body: JSON.stringify(body) }));
    };
    const first = await send();
    expect(first.status).toBe(403);
    expect(await first.json()).toMatchObject({ code: 'confirmation_required' });
    expect((await send(await confirm(8430))).status).toBe(201);
    expect(seen).toEqual([]);
  });
});
