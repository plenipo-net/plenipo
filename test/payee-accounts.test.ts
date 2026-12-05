/**
 * Payee accounts in the mandate (#88): the account the service pays must be one the person approved.
 */
import { describe, expect, it, beforeAll } from 'vitest';
import { SignJWT } from 'jose';
import {
  createInvocation,
  createMandate,
  createGateway,
  authorizationHeaders,
  generateAgentKey,
  InMemoryNonceStore,
  InMemorySpendingLedger,
  mandateHash,
  normalizeIban,
  nowSeconds,
  validateMandate,
  verifyAuthorization,
  DELEGATION_TYP,
  type AgentKey,
  type Amount,
  type Decision,
  type GatewayRoute,
  type Mandate,
  type MandateChain,
  type MandateInput,
} from '../src/index.js';
import { createTestPidProvider, createTestWallet, type TestPidProvider, type TestWallet } from '../src/testing.js';
import { guardTool, META_KEY } from '../src/mcp.js';
import { describeMandate } from '../src/ts12.js';

const AUD = 'https://bank.example';
const PAYEE = 'acquaviva.example';
const ACQUAVIVA = { iban: 'IT40S0542811101000000123456', name: 'AcquaViva S.p.A.' };
const OTHER = { iban: 'IT62A0306909606100000000001', name: 'Lumen Energia S.p.A.' };
const ATTACKER_IBAN = 'IT07X0542811101000000654321';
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
    accounts: [ACQUAVIVA],
    limits: { currency: 'EUR', per_operation: 15000, total: 30000 },
    maxDepth: 1,
    ...o,
  });

const chainOf = async (m: Mandate): Promise<MandateChain> => ({ root: await wallet.approveMandate(m), delegations: [] });
const pay = (c: MandateChain, m: Mandate, key = agent) =>
  createInvocation(key.privateKey, { chain: c, mandateId: m.id, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(4120), aud: AUD });
const opts = (account?: string | null) => ({
  trustedIssuers: [provider.trusted],
  audience: AUD,
  nonces: new InMemoryNonceStore(),
  ledger: new InMemorySpendingLedger(),
  ...(account !== undefined ? { expected: { account } } : {}),
});

function allow(d: Decision) {
  if (d.decision !== 'ALLOW') throw new Error(`expected ALLOW, got ${d.code}: ${d.reason}`);
  return d;
}

describe('IBAN and mandate validation', () => {
  it('normalizes IBANs and checks the mod-97 digits', () => {
    expect(normalizeIban('it40 s054 2811 1010 0000 0123 456')).toBe(ACQUAVIVA.iban);
    expect(normalizeIban('IT41S0542811101000000123456')).toBeUndefined();
    expect(normalizeIban('IT40S05428')).toBeUndefined();
    expect(normalizeIban(42)).toBeUndefined();
  });

  it('refuses accounts that are not exact electronic IBANs, duplicates, odd names or unknown members', () => {
    const base = mandate();
    for (const accounts of [
      [],
      [{ iban: 'IT40 S054 2811 1010 0000 0123 456', name: 'X' }],
      [{ iban: 'IT41S0542811101000000123456', name: 'X' }],
      [ACQUAVIVA, ACQUAVIVA],
      [{ iban: ACQUAVIVA.iban, name: '' }],
      [{ iban: ACQUAVIVA.iban, name: 'Acqua‮Viva' }],
      [{ ...ACQUAVIVA, bic: 'BPMOIT22' }],
      Array.from({ length: 21 }, () => ACQUAVIVA),
    ]) {
      expect(validateMandate({ ...base, accounts }), JSON.stringify(accounts).slice(0, 60)).not.toEqual([]);
    }
  });

  it('shows the accounts in the words a TS12 e-mandate shows', () => {
    expect(describeMandate(mandate())).toContain(`Payee accounts: ${ACQUAVIVA.iban} (${ACQUAVIVA.name}).`);
  });
});

describe('verification', () => {
  it('allows a payment to an approved account and returns the approved entry for Verification of Payee', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const d = allow(await verifyAuthorization(c, await pay(c, m), opts('IT40 S054 2811 1010 0000 0123 456')));
    expect(d.payee_account).toEqual(ACQUAVIVA);
  });

  it('refuses a payment the service would send to another account (a tampered payee register)', async () => {
    const m = mandate();
    const c = await chainOf(m);
    expect(await verifyAuthorization(c, await pay(c, m), opts(ATTACKER_IBAN))).toMatchObject({ decision: 'DENY', code: 'COUNTERPARTY_NOT_PERMITTED', at: 0 });
  });

  it('refuses a payment when the service names no account or an invalid one', async () => {
    const m = mandate();
    const c = await chainOf(m);
    for (const account of [undefined, null, 'IT41S0542811101000000123456']) {
      expect(await verifyAuthorization(c, await pay(c, m), opts(account)), String(account)).toMatchObject({ code: 'COUNTERPARTY_NOT_PERMITTED' });
    }
  });

  it('leaves calls that move no money alone', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const read = await createInvocation(agent.privateKey, { chain: c, mandateId: m.id, action: 'account.read', aud: AUD });
    allow(await verifyAuthorization(c, read, { ...opts(), expected: { counterparty: null, amount: null } }));
  });

  it('ignores the declared account when no mandate lists accounts', async () => {
    const m = mandate({ accounts: undefined });
    const c = await chainOf(m);
    const d = allow(await verifyAuthorization(c, await pay(c, m), opts(ATTACKER_IBAN)));
    expect(d.payee_account).toBeUndefined();
  });

  it('checks every mandate of the chain; a delegation cannot add, drop or rename accounts', async () => {
    const root = mandate({ accounts: [ACQUAVIVA, OTHER] });
    const rootApproval = await wallet.approveMandate(root);
    const sign = async (child: Mandate) =>
      new SignJWT({ mandate: child, parent_id: root.id, parent_hash: mandateHash(root), iat: nowSeconds() })
        .setProtectedHeader({ alg: 'ES256', typ: DELEGATION_TYP })
        .sign(agent.privateKey);
    const childOf = (accounts?: MandateInput['accounts']) =>
      createMandate({ agentJwk: sub.publicJwk, actions: ['payments.transfer'], counterparties: [PAYEE], ...(accounts ? { accounts } : {}), limits: { currency: 'EUR', per_operation: 15000, total: 30000 }, nbf: root.nbf, exp: root.exp });
    for (const accounts of [undefined, [{ iban: ATTACKER_IBAN, name: 'Mallory' }], [{ iban: ACQUAVIVA.iban, name: 'Someone else' }]]) {
      const child = childOf(accounts);
      const c: MandateChain = { root: rootApproval, delegations: [await sign(child)] };
      expect(await verifyAuthorization(c, await pay(c, child, sub), opts(ACQUAVIVA.iban)), JSON.stringify(accounts)).toMatchObject({ code: 'ATTENUATION_VIOLATION' });
    }
    const child = childOf([ACQUAVIVA]);
    const c: MandateChain = { root: rootApproval, delegations: [await sign(child)] };
    allow(await verifyAuthorization(c, await pay(c, child, sub), opts(ACQUAVIVA.iban)));
    expect(await verifyAuthorization(c, await pay(c, child, sub), opts(OTHER.iban))).toMatchObject({ code: 'COUNTERPARTY_NOT_PERMITTED', at: 1 });
  });
});

describe('MCP guard and HTTP gateway', () => {
  it('reads the account from the call in the guard; without an extractor a payment is refused', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const register = new Map([[PAYEE, ACQUAVIVA.iban]]);
    let paid = 0;
    const base = { ...opts(), action: 'payments.transfer', counterparty: (a: { payee: string; cents: number }) => a.payee, amount: (a: { payee: string; cents: number }) => EUR(a.cents) };
    const handler = async () => {
      paid++;
      return { content: [{ type: 'text' as const, text: 'ok' }] };
    };
    const withAccount = guardTool(handler, { ...base, account: (a) => register.get(a.payee) });
    const without = guardTool(handler, base);
    const call = async (tool: typeof without) => {
      const args = { payee: PAYEE, cents: 4120 };
      const invocation = await createInvocation(agent.privateKey, { chain: c, mandateId: m.id, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(4120), aud: AUD, args });
      return tool(args, { _meta: { [META_KEY]: { chain: c, invocation } } } as never);
    };
    expect((await call(withAccount)).isError).toBeFalsy();
    expect((await call(without)).isError).toBe(true);
    register.set(PAYEE, ATTACKER_IBAN);
    expect((await call(withAccount)).isError).toBe(true);
    expect(paid).toBe(1);
  });

  it('reads the account in a gateway route', async () => {
    const m = mandate();
    const c = await chainOf(m);
    let calls = 0;
    const route: GatewayRoute = {
      method: 'POST',
      path: '/transfers',
      action: 'payments.transfer',
      counterparty: (r) => (r.json() as { payee: string }).payee,
      amount: (r) => EUR((r.json() as { cents: number }).cents),
      account: (r) => (r.json() as { iban: string }).iban,
      args: (r) => r.json(),
    };
    const gw = createGateway({ routes: [route], verify: opts(), downstream: async () => (calls++, new Response('{}', { status: 201 })) });
    const send = async (iban: string) => {
      const body = { payee: PAYEE, cents: 4120, iban };
      const inv = await createInvocation(agent.privateKey, { chain: c, mandateId: m.id, action: 'payments.transfer', counterparty: PAYEE, amount: EUR(4120), aud: AUD, args: body });
      return gw.handle(new Request(`${AUD}/transfers`, { method: 'POST', headers: { 'content-type': 'application/json', ...authorizationHeaders(c, inv) }, body: JSON.stringify(body) }));
    };
    expect((await send(ACQUAVIVA.iban)).status).toBe(201);
    const bad = await send(ATTACKER_IBAN);
    expect(bad.status).toBe(403);
    expect(calls).toBe(1);
    expect(() => createGateway({ routes: [{ ...route, account: 'x' as never }], verify: opts() })).toThrow(/account/);
  });
});
