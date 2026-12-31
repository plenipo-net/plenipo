/**
 * Catalog entries with `confirm: "always"` (#199): actions that cannot be undone ask the person in the wallet on
 * every call, whatever the amount, with the mechanism of `limits.confirm_above` (spec section 6.2).
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { exportJWK, generateKeyPair } from 'jose';
import {
  catalogProblems,
  catalogReference,
  createCallConfirmation,
  createInvocation,
  createMandate,
  createPaymentConfirmation,
  generateAgentKey,
  InMemoryNonceStore,
  InMemorySpendingLedger,
  loadCatalog,
  signCatalog,
  verifyAuthorization,
  type AgentKey,
  type Amount,
  type CatalogPayload,
  type Decision,
  type LoadedCatalog,
  type Mandate,
  type MandateChain,
  type MandateInput,
} from '../src/index.js';
import { createTestPidProvider, createTestWallet, type TestPidProvider, type TestWallet } from '../src/testing.js';

const AUD = 'https://bank.example';
const URI = 'https://bank.example/catalog';
const PAYEE = 'lumen.example';
const IBAN = 'IT60X0542811101000000123456';
const EUR = (value: number): Amount => ({ value, currency: 'EUR' });

let provider: TestPidProvider;
let wallet: TestWallet;
let otherWallet: TestWallet;
let agent: AgentKey;
let catalog: LoadedCatalog;

function payload(): CatalogPayload {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: 'https://bank.example',
    sub: URI,
    version: 1,
    iat: now - 60,
    entries: [
      { id: 'sepa', action: 'payments.sepa', label: { en: 'SEPA credit transfer' }, moves_money: true },
      { id: 'payee-add', action: 'payees.add', label: { en: 'Add a payee' }, moves_money: false, confirm: 'always' },
      { id: 'close', action: 'accounts.close', label: { en: 'Close an account' }, moves_money: true, confirm: 'always' },
      { id: 'read', action: 'accounts.read', label: { en: 'Balance' }, moves_money: false },
    ],
    profiles: [
      {
        id: 'retail',
        label: { en: 'Private customer' },
        entries: ['sepa', 'payee-add', 'close', 'read'],
        limits: { currency: 'EUR', per_operation: 50000, total: 100000, confirm_above: 50000 },
      },
    ],
  };
}

beforeAll(async () => {
  provider = await createTestPidProvider();
  wallet = await createTestWallet();
  wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Mario', family_name: 'Rossi' }));
  otherWallet = await createTestWallet();
  otherWallet.storePid(await provider.issuePid(otherWallet.holderJwk, { given_name: 'Luca', family_name: 'Bianchi' }));
  agent = await generateAgentKey();
  const { publicKey, privateKey } = await generateKeyPair('ES256', { extractable: true });
  const token = await signCatalog(payload(), privateKey);
  catalog = await loadCatalog(token, { issuers: [{ uri: URI, iss: 'https://bank.example', jwk: await exportJWK(publicKey) }] });
});

const mandate = (o: Partial<MandateInput> = {}): Mandate =>
  createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.sepa', 'payees.add', 'accounts.close', 'accounts.read'],
    counterparties: [PAYEE],
    limits: { currency: 'EUR', per_operation: 50000, total: 100000, confirm_above: 50000 },
    catalog: catalogReference(catalog, 'retail'),
    ...o,
  });
const chainOf = async (m: Mandate, w = wallet): Promise<MandateChain> => ({ root: await w.approveMandate(m), delegations: [] });
const opts = (extra: Record<string, unknown> = {}) => ({
  trustedIssuers: [provider.trusted],
  audience: AUD,
  nonces: new InMemoryNonceStore(),
  ledger: new InMemorySpendingLedger(),
  catalogs: [catalog],
  ...extra,
});
const call = (c: MandateChain, m: Mandate, action: string, o: { counterparty?: string; amount?: Amount } = {}) =>
  createInvocation(agent.privateKey, { chain: c, mandateId: m.id, action, aud: AUD, ...o });

function allow(d: Decision) {
  if (d.decision !== 'ALLOW') throw new Error(`expected ALLOW, got ${d.code}: ${d.reason}`);
  return d;
}

describe('catalog shape', () => {
  it('accepts confirm "always" and refuses any other value', () => {
    expect(catalogProblems(payload())).toEqual([]);
    const p = payload();
    (p.entries[1] as unknown as Record<string, unknown>).confirm = 'sometimes';
    expect(catalogProblems(p)).toContain('catalog.entries[1].confirm must be "always" when present');
    (p.entries[1] as unknown as Record<string, unknown>).confirm = true;
    expect(catalogProblems(p).length).toBe(1);
  });
});

describe('a call that moves no money', () => {
  it('is refused without a confirmation and allowed once with one', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = opts({ expected: { action: 'payees.add', counterparty: PAYEE, amount: null, account: IBAN } });
    const d = await verifyAuthorization(c, await call(c, m, 'payees.add', { counterparty: PAYEE }), o);
    expect(d).toMatchObject({ decision: 'DENY', code: 'CONFIRMATION_REQUIRED' });
    expect(d.decision === 'DENY' && d.reason).toContain('always needs a confirmation');

    const confirmation = await wallet.approveMandate(
      createCallConfirmation({ agentJwk: agent.publicJwk, action: 'payees.add', counterparty: PAYEE, account: { iban: IBAN, name: 'Lumen Energia S.p.A.' } }),
    );
    allow(await verifyAuthorization(c, await call(c, m, 'payees.add', { counterparty: PAYEE }), { ...o, confirmation }));
    expect(await verifyAuthorization(c, await call(c, m, 'payees.add', { counterparty: PAYEE }), { ...o, confirmation })).toMatchObject({
      code: 'CONFIRMATION_INVALID',
    });
  });

  it('refuses a confirmation for another account, another payee, another action or another person', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = opts({ expected: { action: 'payees.add', counterparty: PAYEE, amount: null, account: IBAN } });
    const inv = () => call(c, m, 'payees.add', { counterparty: PAYEE });
    const make = (x: Parameters<typeof createCallConfirmation>[0], w = wallet) => w.approveMandate(createCallConfirmation(x));
    const other = { iban: 'DE89370400440532013000', name: 'Someone' };
    for (const confirmation of [
      await make({ agentJwk: agent.publicJwk, action: 'payees.add', counterparty: PAYEE, account: other }),
      await make({ agentJwk: agent.publicJwk, action: 'payees.add', counterparty: PAYEE }),
      await make({ agentJwk: agent.publicJwk, action: 'payees.add', counterparty: 'other.example', account: { iban: IBAN, name: 'x' } }),
      await make({ agentJwk: agent.publicJwk, action: 'accounts.read', counterparty: PAYEE, account: { iban: IBAN, name: 'x' } }),
      await make({ agentJwk: agent.publicJwk, action: 'payees.add', counterparty: PAYEE, account: { iban: IBAN, name: 'x' } }, otherWallet),
    ]) {
      expect(await verifyAuthorization(c, await inv(), { ...o, confirmation })).toMatchObject({ code: 'CONFIRMATION_INVALID' });
    }
  });

  it('refuses a confirmation that carries limits or an account the service does not name', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = opts({ expected: { action: 'payees.add', counterparty: PAYEE, amount: null } });
    const withLimits = await wallet.approveMandate(
      createMandate({ agentJwk: agent.publicJwk, actions: ['payees.add'], counterparties: [PAYEE], limits: { currency: 'EUR', total: 1 }, ttlSeconds: 300 }),
    );
    const withAccount = await wallet.approveMandate(
      createCallConfirmation({ agentJwk: agent.publicJwk, action: 'payees.add', counterparty: PAYEE, account: { iban: IBAN, name: 'x' } }),
    );
    for (const confirmation of [withLimits, withAccount]) {
      expect(await verifyAuthorization(c, await call(c, m, 'payees.add', { counterparty: PAYEE }), { ...o, confirmation })).toMatchObject({
        code: 'CONFIRMATION_INVALID',
      });
    }
    const plain = await wallet.approveMandate(createCallConfirmation({ agentJwk: agent.publicJwk, action: 'payees.add', counterparty: PAYEE }));
    allow(await verifyAuthorization(c, await call(c, m, 'payees.add', { counterparty: PAYEE }), { ...o, confirmation: plain }));
  });

  it('asks nothing for an action without the flag', async () => {
    const m = mandate();
    const c = await chainOf(m);
    allow(await verifyAuthorization(c, await call(c, m, 'accounts.read'), opts({ expected: { action: 'accounts.read', counterparty: null, amount: null } })));
  });
});

describe('a call that moves money', () => {
  it('asks for a confirmation below every amount threshold', async () => {
    const m = mandate();
    const c = await chainOf(m);
    const o = opts();
    const inv = () => call(c, m, 'accounts.close', { counterparty: PAYEE, amount: EUR(100) });
    expect(await verifyAuthorization(c, await inv(), o)).toMatchObject({ code: 'CONFIRMATION_REQUIRED' });
    const confirmation = await wallet.approveMandate(
      createPaymentConfirmation({ agentJwk: agent.publicJwk, action: 'accounts.close', counterparty: PAYEE, amount: EUR(100) }),
    );
    allow(await verifyAuthorization(c, await inv(), { ...o, confirmation }));
  });

  it('leaves other payments below the threshold alone', async () => {
    const m = mandate();
    const c = await chainOf(m);
    allow(await verifyAuthorization(c, await call(c, m, 'payments.sepa', { counterparty: PAYEE, amount: EUR(100) }), opts()));
  });
});

describe('roots outside the catalog', () => {
  it('asks for the confirmation also under a root that names no catalog', async () => {
    const m = mandate({ catalog: undefined });
    const c = await chainOf(m);
    const o = opts({ expected: { action: 'payees.add', counterparty: PAYEE, amount: null } });
    expect(await verifyAuthorization(c, await call(c, m, 'payees.add', { counterparty: PAYEE }), o)).toMatchObject({ code: 'CONFIRMATION_REQUIRED' });
  });

  it('gives no second call to a confirmation used as a root', async () => {
    const confirmationMandate = createCallConfirmation({ agentJwk: agent.publicJwk, action: 'payees.add', counterparty: PAYEE });
    const confirmation = await wallet.approveMandate(confirmationMandate);
    const c: MandateChain = { root: confirmation, delegations: [] };
    const o = opts({ expected: { action: 'payees.add', counterparty: PAYEE, amount: null } });
    const inv = () => call(c, confirmationMandate, 'payees.add', { counterparty: PAYEE });
    expect(await verifyAuthorization(c, await inv(), o)).toMatchObject({ code: 'CONFIRMATION_REQUIRED' });
    allow(await verifyAuthorization(c, await inv(), { ...o, confirmation }));
    expect(await verifyAuthorization(c, await inv(), { ...o, confirmation })).toMatchObject({ code: 'CONFIRMATION_INVALID' });
  });
});
