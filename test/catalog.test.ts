/**
 * Catalogs of delegable permissions and customer profiles (spec section 2.5): a bank signs what an agent may
 * receive and within which caps for each profile; a root mandate names the catalog version and profile it was
 * built under, and the verifier checks it against them without fetching anything.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import {
  authorizationDetails,
  CATALOG_TYP,
  CatalogError,
  catalogReference,
  createInvocation,
  createMandate,
  delegateMandate,
  DENY_PROBLEMS,
  generateAgentKey,
  InMemoryNonceStore,
  InMemorySpendingLedger,
  loadCatalog,
  profileViolations,
  sha256,
  signCatalog,
  validateMandate,
  verifyAuthorization,
  type AgentKey,
  type CatalogIssuer,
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

let provider: TestPidProvider;
let wallet: TestWallet;
let agent: AgentKey;
let sub: AgentKey;
let bankKey: CryptoKey;
let issuers: CatalogIssuer[];
let v1: LoadedCatalog;
let v2: LoadedCatalog;

function payload(version: number, over: Partial<CatalogPayload> = {}): CatalogPayload {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: 'https://bank.example',
    sub: URI,
    version,
    iat: now - 60,
    entries: [
      {
        id: 'sepa-transfer',
        action: 'payments.sepa',
        label: { it: 'Bonifico SEPA', en: 'SEPA credit transfer' },
        moves_money: true,
        endpoints: ['POST /psd2/v1/payments/sepa-credit-transfers'],
        rar: { type: 'payment_initiation', actions: ['initiate'] },
      },
      { id: 'balance', action: 'accounts.read', label: { it: 'Saldo e movimenti' }, moves_money: false, rar: { type: 'account_information' } },
      { id: 'instant', action: 'payments.instant', label: { it: 'Bonifico istantaneo' }, moves_money: true },
    ],
    profiles: [
      {
        id: 'retail',
        label: { it: 'Cliente privato' },
        entries: ['sepa-transfer', 'balance'],
        limits: { currency: 'EUR', per_operation: 15000, per_month: 30000, confirm_above: 5000 },
        max_lifetime_seconds: 30 * 86400,
        max_delegation_depth: 1,
      },
      {
        id: 'utilities',
        label: { it: 'Bollette' },
        entries: ['sepa-transfer'],
        counterparties: ['*.example'],
        limits: { currency: 'EUR', total: 50000 },
      },
    ],
    ...over,
  };
}

beforeAll(async () => {
  provider = await createTestPidProvider();
  wallet = await createTestWallet();
  wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi' }));
  agent = await generateAgentKey();
  sub = await generateAgentKey();
  const kp = await generateKeyPair('ES256', { extractable: true });
  bankKey = kp.privateKey;
  issuers = [{ uri: URI, iss: 'https://bank.example', jwk: await exportJWK(kp.publicKey) }];
  v1 = await loadCatalog(await signCatalog(payload(1), bankKey), { issuers });
  v2 = await loadCatalog(await signCatalog(payload(2), bankKey), { issuers });
});

const mandate = (profile: string, o: Partial<MandateInput> = {}, catalog = v1): Mandate =>
  createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.sepa', 'accounts.read'],
    counterparties: [PAYEE],
    limits: { currency: 'EUR', per_operation: 10000, per_month: 20000, confirm_above: 5000 },
    ttlSeconds: 7 * 86400,
    maxDepth: 1,
    catalog: catalogReference(catalog, profile),
    ...o,
  });
const chainOf = async (m: Mandate): Promise<MandateChain> => ({ root: await wallet.approveMandate(m), delegations: [] });
const pay = (c: MandateChain, m: Mandate, value: number, key = agent) =>
  createInvocation(key.privateKey, { chain: c, mandateId: m.id, action: 'payments.sepa', counterparty: PAYEE, amount: { value, currency: 'EUR' }, aud: AUD });
const opts = (o: Record<string, unknown> = {}) => ({
  trustedIssuers: [provider.trusted],
  audience: AUD,
  nonces: new InMemoryNonceStore(),
  ledger: new InMemorySpendingLedger(),
  catalogs: [v1, v2],
  ...o,
});
function deny(d: Decision) {
  if (d.decision !== 'DENY') throw new Error('expected DENY');
  return d;
}

describe('signing and loading a catalog', () => {
  it('loads a catalog signed by the key trusted for its URI, hashed over the signed text', async () => {
    const token = await signCatalog(payload(3), bankKey);
    const c = await loadCatalog(token, { issuers });
    expect(c).toMatchObject({ uri: URI, iss: 'https://bank.example', version: 3, hash: sha256(token) });
    expect(c.payload.profiles.map((p) => p.id)).toEqual(['retail', 'utilities']);
  });

  it('refuses a catalog signed by another key, for another URI, or with another typ', async () => {
    const other = await generateKeyPair('ES256');
    await expect(loadCatalog(await signCatalog(payload(1), other.privateKey), { issuers })).rejects.toThrow(/does not verify/);
    await expect(loadCatalog(await signCatalog(payload(1, { sub: 'https://bank.example/other' }), bankKey), { issuers })).rejects.toThrow(/no trusted issuer/);
    const wrongTyp = await new SignJWT(payload(1) as never).setProtectedHeader({ alg: 'ES256', typ: 'JWT' }).sign(bankKey);
    await expect(loadCatalog(wrongTyp, { issuers })).rejects.toThrow(CATALOG_TYP);
  });

  it('refuses an expired version, and one whose shape is wrong even when the signature holds', async () => {
    const now = Math.floor(Date.now() / 1000);
    const expired = await new SignJWT(payload(1, { iat: now - 100, exp: now - 10 }) as never).setProtectedHeader({ alg: 'ES256', typ: CATALOG_TYP }).sign(bankKey);
    await expect(loadCatalog(expired, { issuers })).rejects.toThrow(/expired/);
    const bad = { ...payload(1), profiles: [{ ...payload(1).profiles[0], entries: ['missing'] }] };
    const forged = await new SignJWT(bad as never).setProtectedHeader({ alg: 'ES256', typ: CATALOG_TYP }).sign(bankKey);
    await expect(loadCatalog(forged, { issuers })).rejects.toThrow(/not an entry of the catalog/);
    await expect(signCatalog(bad, bankKey)).rejects.toThrow(CatalogError);
  });

  it('refuses unknown members, duplicate ids and labels a wallet could show misleadingly', async () => {
    const p = payload(1);
    await expect(signCatalog({ ...p, extra: 1 } as never, bankKey)).rejects.toThrow(/unknown member catalog.extra/);
    await expect(signCatalog({ ...p, entries: [p.entries[0], p.entries[0]] }, bankKey)).rejects.toThrow(/used twice/);
    const rtl = { ...p.entries[0], label: { it: 'Bonifico\u202eSEPA' } };
    await expect(signCatalog({ ...p, entries: [rtl, ...p.entries.slice(1)] }, bankKey)).rejects.toThrow(/control or format/);
  });
});

describe('the catalog member of a mandate', () => {
  it('is validated for shape and names an exact version', () => {
    const m = mandate('retail');
    expect(m.catalog).toEqual({ uri: URI, hash: v1.hash, profile: 'retail' });
    expect(validateMandate({ ...m, catalog: { ...m.catalog, hash: 'short' } })).toContain('catalog.hash must be the base64url SHA-256 of the signed catalog');
    expect(validateMandate({ ...m, catalog: { ...m.catalog, uri: 'http://bank.example/catalog' } })).toContain(
      'catalog.uri must be an https URI without fragment or credentials',
    );
    expect(validateMandate({ ...m, catalog: { ...m.catalog, extra: 1 } })).toContain('unknown member catalog.extra');
    expect(() => catalogReference(v1, 'gold')).toThrow(/no profile gold/);
  });

  it('cannot be carried by a delegated mandate', async () => {
    const parent = mandate('retail');
    const child = { ...mandate('retail', { agentJwk: sub.publicJwk, maxDepth: 0 }) };
    await expect(delegateMandate({ parent, parentAgentKey: agent.privateKey, child })).rejects.toThrow(/may not name a catalog/);
  });
});

describe('profileViolations', () => {
  it('is empty for a mandate within the profile', () => {
    expect(profileViolations(mandate('retail'), v1, 'retail')).toEqual([]);
  });

  it('names every way a mandate goes beyond its profile', () => {
    const m = mandate('retail', {
      actions: ['payments.sepa', 'payments.instant'],
      limits: { currency: 'EUR', total: 90000, per_month: 40000 },
      ttlSeconds: 60 * 86400,
      maxDepth: 2,
    });
    expect(profileViolations(m, v1, 'retail')).toEqual([
      'action payments.instant is not in profile retail',
      'a payment of up to 40000 exceeds the profile\'s 15000',
      'limits.per_month 40000 exceeds the profile\'s 30000',
      'profile retail sets limits.confirm_above, the mandate does not',
      "the mandate lasts longer than the profile's 2592000 seconds",
      "delegation depth 2 exceeds the profile's 1",
    ]);
  });

  it('a wildcard action is outside a profile that lists single operations', () => {
    expect(profileViolations(mandate('retail', { actions: ['payments.*'] }), v1, 'retail')).toContain('action payments.* is not in profile retail');
  });

  it('applies payee patterns and the currency of the profile', () => {
    expect(profileViolations(mandate('utilities', { actions: ['payments.sepa'], limits: { currency: 'EUR', total: 30000 } }), v1, 'utilities')).toEqual([]);
    expect(profileViolations(mandate('utilities', { actions: ['payments.sepa'], counterparties: undefined, limits: { currency: 'EUR', total: 30000 } }), v1, 'utilities')).toEqual([
      'profile utilities restricts payees, the mandate does not',
    ]);
    expect(profileViolations(mandate('utilities', { actions: ['payments.sepa'], counterparties: ['lumen.test'], limits: { currency: 'CHF', total: 30000 } }), v1, 'utilities')).toEqual([
      'payee lumen.test is outside profile utilities',
      'the mandate is in CHF, profile utilities in EUR',
    ]);
  });
});

describe('verification', () => {
  it('allows a payment under a mandate within its profile, and says which catalog version it checked', async () => {
    const m = mandate('retail');
    const c = await chainOf(m);
    const d = await verifyAuthorization(c, await pay(c, m, 4000), opts());
    expect(d).toMatchObject({ decision: 'ALLOW', catalog: { uri: URI, version: 1, profile: 'retail' } });
  });

  it('refuses a root that names a version the service does not hold: CATALOG_UNKNOWN', async () => {
    const m = mandate('retail');
    const c = await chainOf(m);
    const d = deny(await verifyAuthorization(c, await pay(c, m, 4000), opts({ catalogs: [v2] })));
    expect(d).toMatchObject({ code: 'CATALOG_UNKNOWN', at: 0 });
    // Retiring a version is removing it from the list: its mandates stop working at once.
    expect(deny(await verifyAuthorization(c, await pay(c, m, 4000), opts({ catalogs: undefined }))).code).toBe('CATALOG_UNKNOWN');
  });

  it('refuses a root outside its profile: PROFILE_EXCEEDED, even if the person approved it', async () => {
    const m = mandate('retail', { limits: { currency: 'EUR', per_operation: 20000, per_month: 20000, confirm_above: 5000 } });
    const c = await chainOf(m);
    const d = deny(await verifyAuthorization(c, await pay(c, m, 4000), opts()));
    expect(d.code).toBe('PROFILE_EXCEEDED');
    expect(d.reason).toMatch(/exceeds the profile's 15000/);
    expect(DENY_PROBLEMS.PROFILE_EXCEEDED.status).toBe(403);
    expect(DENY_PROBLEMS.CATALOG_UNKNOWN.status).toBe(403);
  });

  it('with requireCatalog, refuses a root that names no catalog', async () => {
    const m = createMandate({ agentJwk: agent.publicJwk, actions: ['payments.sepa'], counterparties: [PAYEE], limits: { currency: 'EUR', per_operation: 1000 } });
    const c = await chainOf(m);
    expect(await verifyAuthorization(c, await pay(c, m, 500), opts())).toMatchObject({ decision: 'ALLOW' });
    expect(deny(await verifyAuthorization(c, await pay(c, m, 500), opts({ requireCatalog: true }))).code).toBe('CATALOG_UNKNOWN');
  });

  it('a delegation stays inside the profile through attenuation, and cannot name a catalog of its own', async () => {
    const root = mandate('retail');
    const child = createMandate({
      agentJwk: sub.publicJwk,
      actions: ['payments.sepa'],
      counterparties: [PAYEE],
      limits: { currency: 'EUR', per_operation: 5000, per_month: 10000, confirm_above: 5000 },
      ttlSeconds: 86400,
    });
    const c: MandateChain = { root: await wallet.approveMandate(root), delegations: [await delegateMandate({ parent: root, parentAgentKey: agent.privateKey, child })] };
    const inv = await pay(c, child, 3000, sub);
    expect(await verifyAuthorization(c, inv, opts())).toMatchObject({ decision: 'ALLOW', catalog: { profile: 'retail' } });

    // A parent agent that signs a child naming a catalog by hand is refused by the verifier.
    const forged = { ...child, catalog: root.catalog };
    const token = await new SignJWT({ mandate: forged, parent_id: root.id, parent_hash: (await import('../src/encoding.js')).mandateHash(root), iat: Math.floor(Date.now() / 1000) } as never)
      .setProtectedHeader({ alg: 'ES256', typ: 'plenipo-delegation+jwt' })
      .sign(agent.privateKey);
    const c2: MandateChain = { root: c.root, delegations: [token] };
    const d = deny(await verifyAuthorization(c2, await pay(c2, forged, 3000, sub), opts()));
    expect(d).toMatchObject({ code: 'ATTENUATION_VIOLATION', at: 1 });
  });
});

describe('authorizationDetails', () => {
  it('gives the RAR objects of the profile entries the mandate covers', () => {
    expect(authorizationDetails(mandate('retail'), v1)).toEqual([{ type: 'payment_initiation', actions: ['initiate'] }, { type: 'account_information' }]);
    expect(authorizationDetails(mandate('retail', { actions: ['accounts.read'] }), v1)).toEqual([{ type: 'account_information' }]);
    // Another version of the catalog than the one the mandate names gives nothing.
    expect(authorizationDetails(mandate('retail'), v2)).toEqual([]);
  });
});
