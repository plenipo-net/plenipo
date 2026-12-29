/**
 * Generates the interoperability test vectors in test-vectors/. Run with `npm run vectors`, which writes every
 * file, or `npm run vectors -- 0.3` for one profile: plenipo-0.2.json is the reference for profile 0.2, and
 * plenipo-0.3.json holds the cases of the profile 0.3 draft that a 0.2 verifier refuses as unknown members.
 * Vectors of several steps that share their stores are in plenipo-0.3-sequences.json, from
 * scripts/generate-sequence-vectors.ts (`npm run vectors:sequences`).
 *
 * Every vector is a chain, an invocation and the verifier inputs that decide it, with the decision a
 * conforming verifier must reach. Signatures are ECDSA and therefore not reproducible byte for byte:
 * regenerating replaces every token, and the committed file is the reference.
 */
import { writeFileSync, mkdirSync } from 'node:fs';
import { CompactSign, decodeJwt, exportJWK, generateKeyPair, SignJWT } from 'jose';
import {
  catalogReference,
  loadCatalog,
  signCatalog,
  type CatalogIssuer,
  type CatalogPayload,
  createInvocation,
  createMandate,
  delegateMandate,
  generateAgentKey,
  mandateHash,
  type Amount,
  type Mandate,
  type MandateChain,
  type TrustedIssuer,
} from '../src/index.js';
import { createTestPidProvider, createTestWallet } from '../src/testing.js';

const AUD = 'https://bank.example';

interface Vector {
  id: string;
  description: string;
  chain: MandateChain;
  invocation: string;
  verifier: {
    audience: string;
    now: number;
    expected?: { action?: string; counterparty?: string | null; amount?: Amount | null };
    /** Signed catalogs the verifier holds, each loaded against the file's catalogIssuers (spec section 2.5). */
    catalogs?: string[];
    requireCatalog?: boolean;
  };
  expect: { decision: 'ALLOW' | 'DENY'; code?: string; at?: number };
}

async function main() {
  const provider = await createTestPidProvider();
  const wallet = await createTestWallet();
  wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi' }));
  const agent = await generateAgentKey();
  const sub = await generateAgentKey();
  const stranger = await generateAgentKey();

  const bills = createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.transfer', 'accounts.read'],
    counterparties: ['acquaviva.example', 'lumen-energia.example'],
    limits: { currency: 'EUR', per_operation: 15000, total: 30000 },
    ttlSeconds: 30 * 86400,
    maxDepth: 1,
    purpose: 'Pay the household bills',
  });
  const root = await wallet.approveMandate(bills);
  const single: MandateChain = { root, delegations: [] };

  const readOnly: Mandate = createMandate({
    agentJwk: sub.publicJwk,
    actions: ['accounts.read'],
    counterparties: ['acquaviva.example', 'lumen-energia.example'],
    limits: { currency: 'EUR', per_operation: 15000, total: 30000 },
    exp: bills.exp,
  });
  const delegated: MandateChain = {
    root,
    delegations: [await delegateMandate({ parent: bills, parentAgentKey: agent.privateKey, child: readOnly })],
  };
  // A delegation signed by a key that is not the parent agent's.
  const forged: MandateChain = {
    root,
    delegations: [
      await new SignJWT({ mandate: readOnly, parent_id: bills.id, parent_hash: mandateHash(bills), iat: Math.floor(Date.now() / 1000) })
        .setProtectedHeader({ alg: 'ES256', typ: 'plenipo-delegation+jwt' })
        .sign(stranger.privateKey),
    ],
  };

  let vectors: Vector[] = [];
  const add = async (
    id: string,
    description: string,
    chain: MandateChain,
    key: CryptoKey,
    mandateId: string,
    call: { action: string; counterparty?: string; amount?: Amount; aud?: string },
    expect: Vector['expect'],
    verifier: Partial<Vector['verifier']> = {},
  ) => {
    const invocation = await createInvocation(key, { chain, mandateId, aud: call.aud ?? AUD, action: call.action, counterparty: call.counterparty, amount: call.amount });
    const iat = decodeJwt(invocation).iat as number;
    vectors.push({ id, description, chain, invocation, verifier: { audience: AUD, now: iat + 1, ...verifier }, expect });
  };
  const eur = (value: number): Amount => ({ value, currency: 'EUR' });
  const pay = (counterparty: string, value: number) => ({ action: 'payments.transfer', counterparty, amount: eur(value) });

  await add('allow-payment', 'A payment to a listed payee within the per-operation limit.', single, agent.privateKey, bills.id, pay('acquaviva.example', 8950), { decision: 'ALLOW' });
  await add('deny-counterparty', 'A payee the mandate does not list.', single, agent.privateKey, bills.id, pay('example.org', 1000), { decision: 'DENY', code: 'COUNTERPARTY_NOT_PERMITTED', at: 0 });
  await add('deny-per-operation', 'An amount above the per-operation limit.', single, agent.privateKey, bills.id, pay('lumen-energia.example', 15001), { decision: 'DENY', code: 'LIMIT_PER_OPERATION', at: 0 });
  const confirmBills = createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.transfer'],
    counterparties: ['acquaviva.example'],
    limits: { currency: 'EUR', per_operation: 15000, total: 30000, confirm_above: 5000 },
    ttlSeconds: 30 * 86400,
    purpose: 'Pay household bills with confirmation above EUR 50',
  });
  const confirmChain: MandateChain = { root: await wallet.approveMandate(confirmBills), delegations: [] };
  await add('deny-confirmation-required', 'An amount above confirm_above without wallet confirmation.', confirmChain, agent.privateKey, confirmBills.id, pay('acquaviva.example', 8950), { decision: 'DENY', code: 'CONFIRMATION_REQUIRED' });
  await add('deny-currency', 'An amount in a currency other than the limits currency.', single, agent.privateKey, bills.id, { action: 'payments.transfer', counterparty: 'acquaviva.example', amount: { value: 1000, currency: 'USD' } }, { decision: 'DENY', code: 'CURRENCY_MISMATCH', at: 0 });
  await add('deny-action', 'An action the mandate does not cover.', single, agent.privateKey, bills.id, { action: 'cards.block', counterparty: 'acquaviva.example' }, { decision: 'DENY', code: 'ACTION_NOT_PERMITTED', at: 0 });
  await add('deny-audience', 'An invocation addressed to another relying party.', single, agent.privateKey, bills.id, { ...pay('acquaviva.example', 1000), aud: 'https://other.example' }, { decision: 'DENY', code: 'AUDIENCE_MISMATCH' });
  await add('deny-wrong-signer', 'An invocation signed by a key that is not the leaf agent key.', single, stranger.privateKey, bills.id, pay('acquaviva.example', 1000), { decision: 'DENY', code: 'INVOCATION_SIGNATURE_INVALID' });
  await add('allow-read-no-money', 'A balance read the relying party declares as moving no money and having no counterparty.', single, agent.privateKey, bills.id, { action: 'accounts.read' }, { decision: 'ALLOW' }, { expected: { action: 'accounts.read', counterparty: null, amount: null } });
  await add('allow-delegated-read', 'A sub-agent with a read-only delegation reads the balance.', delegated, sub.privateKey, readOnly.id, { action: 'accounts.read', counterparty: 'acquaviva.example', amount: eur(0) }, { decision: 'ALLOW' });
  await add('deny-delegated-payment', 'The read-only sub-agent tries to pay.', delegated, sub.privateKey, readOnly.id, pay('acquaviva.example', 1000), { decision: 'DENY', code: 'ACTION_NOT_PERMITTED', at: 1 });
  await add('deny-forged-delegation', 'A delegation not signed by the parent agent.', forged, sub.privateKey, readOnly.id, { action: 'accounts.read', counterparty: 'acquaviva.example', amount: eur(0) }, { decision: 'DENY', code: 'DELEGATION_SIGNATURE_INVALID', at: 1 });
  const late = await createInvocation(agent.privateKey, { chain: single, mandateId: bills.id, aud: AUD, ...pay('acquaviva.example', 1000) });
  vectors.push({
    id: 'deny-expired',
    description: 'The verifier clock is past the mandate expiry.',
    chain: single,
    invocation: late,
    verifier: { audience: AUD, now: bills.exp + 1 },
    expect: { decision: 'DENY', code: 'EXPIRED', at: 0 },
  });

  // Invocation members (0.5): a verifier must refuse members it does not know, a key without arguments, and a
  // key it cannot keep, since a retry would otherwise run again.
  const signed = async (payload: Record<string, unknown>) =>
    new SignJWT(payload).setProtectedHeader({ alg: 'ES256', typ: 'plenipo-invocation+jwt' }).sign(agent.privateKey);
  const base = await createInvocation(agent.privateKey, { chain: single, mandateId: bills.id, aud: AUD, ...pay('acquaviva.example', 1000), args: { payee: 'acquaviva.example' } });
  const claims = decodeJwt(base) as Record<string, unknown>;
  const hand = (id: string, description: string, invocation: string, expect: Vector['expect']) =>
    vectors.push({ id, description, chain: single, invocation, verifier: { audience: AUD, now: (claims.iat as number) + 1 }, expect });
  hand('deny-unknown-member', 'An invocation with a member the profile does not define.', await signed({ ...claims, nonce: 'vector-unknown-member', priority: 'high' }), {
    decision: 'DENY',
    code: 'MALFORMED',
  });
  hand('deny-idem-without-args', 'An idempotency key without an argument hash.', await signed({ ...claims, args_hash: undefined, nonce: 'vector-idem-no-args', idem: '0123456789abcdef0123456789abcdef' }), {
    decision: 'DENY',
    code: 'MALFORMED',
  });
  hand('deny-idem-without-store', 'An idempotency key sent to a verifier that keeps no idempotency keys.', await signed({ ...claims, nonce: 'vector-idem-no-store', idem: '0123456789abcdef0123456789abcdef' }), {
    decision: 'DENY',
    code: 'CONFIGURATION',
  });

  // Amounts (section 1): a non-negative safe integer in minor units and an ISO 4217 code, and nothing else. Each
  // one is signed by the leaf agent, so only the shape of the amount can decide.
  const amountCases: Array<[string, string, unknown]> = [
    ['deny-amount-string', 'An amount whose value is a string of digits.', { value: '1000', currency: 'EUR' }],
    ['deny-amount-negative', 'A negative amount, which would give budget back.', { value: -1000, currency: 'EUR' }],
    ['deny-amount-fraction', 'An amount with a fraction of the minor unit.', { value: 89.5, currency: 'EUR' }],
    ['deny-amount-boolean', 'An amount whose value is true.', { value: true, currency: 'EUR' }],
    ['deny-amount-null', 'An amount whose value is null.', { value: null, currency: 'EUR' }],
    ['deny-amount-unsafe-integer', 'An amount of 2^53, beyond the safe integer range, where implementations would round differently.', { value: 2 ** 53, currency: 'EUR' }],
    ['deny-amount-currency-case', 'An amount in "eur": a currency code is three capital letters.', { value: 1000, currency: 'eur' }],
    ['deny-amount-no-currency', 'An amount without a currency.', { value: 1000 }],
  ];
  for (const [id, description, amount] of amountCases) {
    hand(id, description, await signed({ ...claims, nonce: `vector-${id}`, amount }), { decision: 'DENY', code: 'MALFORMED' });
  }
  // The same number written in other forms: JSON gives the value, not the spelling, so they are the integer 1000.
  const signedRaw = async (json: string) =>
    new CompactSign(new TextEncoder().encode(json)).setProtectedHeader({ alg: 'ES256', typ: 'plenipo-invocation+jwt' }).sign(agent.privateKey);
  const rawWith = (nonce: string, value: string) => {
    const text = JSON.stringify({ ...claims, nonce, amount: { value: 1000, currency: 'EUR' } });
    const out = text.replace('"value":1000,', `"value":${value},`);
    if (out === text) throw new Error('amount not found in the invocation text');
    return out;
  };
  hand('allow-amount-decimal-point', 'An amount written 1000.0, the integer 1000.', await signedRaw(rawWith('vector-amount-decimal-point', '1000.0')), { decision: 'ALLOW' });
  hand('allow-amount-exponent', 'An amount written 1e3, the integer 1000.', await signedRaw(rawWith('vector-amount-exponent', '1e3')), { decision: 'ALLOW' });

  const reference = vectors;
  vectors = [];

  // Profile 0.3 draft: limits per calendar period (UTC). With a fresh ledger, one payment above the cap decides.
  const meals = createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.transfer'],
    counterparties: ['comune.example'],
    limits: { currency: 'EUR', total: 50000, per_day: 5000, per_week: 7000, per_month: 9000 },
    ttlSeconds: 60 * 86400,
    maxDepth: 1,
    purpose: 'Pay school meals',
  });
  const mealsRoot = await wallet.approveMandate(meals);
  const mealsChain: MandateChain = { root: mealsRoot, delegations: [] };
  await add('allow-within-periods', 'A payment within the limits per day, week and month.', mealsChain, agent.privateKey, meals.id, pay('comune.example', 5000), { decision: 'ALLOW' });
  await add('deny-per-day', 'An amount above the limit per day and below the total.', mealsChain, agent.privateKey, meals.id, pay('comune.example', 5001), { decision: 'DENY', code: 'LIMIT_PERIOD' });
  await add('deny-total-before-period', 'An amount above the total as well as the limits per period: the total is reported.', mealsChain, agent.privateKey, meals.id, pay('comune.example', 50001), { decision: 'DENY', code: 'LIMIT_TOTAL' });
  const monthly = createMandate({ agentJwk: agent.publicJwk, actions: ['payments.transfer'], counterparties: ['comune.example'], limits: { currency: 'EUR', per_month: 9000 }, ttlSeconds: 60 * 86400 });
  const monthlyChain: MandateChain = { root: await wallet.approveMandate(monthly), delegations: [] };
  await add('deny-per-month-only', 'An amount above a limit per month, in a mandate with no total.', monthlyChain, agent.privateKey, monthly.id, pay('comune.example', 9001), { decision: 'DENY', code: 'LIMIT_PERIOD' });
  const childOf = (limits: Mandate['limits']) =>
    createMandate({ agentJwk: sub.publicJwk, actions: ['payments.transfer'], counterparties: ['comune.example'], limits, nbf: meals.nbf, exp: meals.exp });
  const signedBy = async (child: Mandate): Promise<MandateChain> => ({
    root: mealsRoot,
    delegations: [
      await new SignJWT({ mandate: child, parent_id: meals.id, parent_hash: mandateHash(meals), iat: Math.floor(Date.now() / 1000) })
        .setProtectedHeader({ alg: 'ES256', typ: 'plenipo-delegation+jwt' })
        .sign(agent.privateKey),
    ],
  });
  const narrower = childOf({ currency: 'EUR', total: 20000, per_day: 2000, per_week: 4000, per_month: 4000 });
  await add('deny-delegated-per-day', 'A sub-agent above its own limit per day, within that of its parent.', await signedBy(narrower), sub.privateKey, narrower.id, pay('comune.example', 2001), { decision: 'DENY', code: 'LIMIT_PERIOD' });
  const dropped = childOf({ currency: 'EUR', total: 20000, per_day: 2000, per_week: 4000 });
  await add('deny-dropped-period', 'A delegation that leaves out the limit per month of its parent.', await signedBy(dropped), sub.privateKey, dropped.id, pay('comune.example', 1000), { decision: 'DENY', code: 'ATTENUATION_VIOLATION', at: 1 });
  const unknown = { ...meals, id: 'vector-unknown-period', limits: { ...meals.limits!, per_year: 100000 } } as Mandate;
  const unknownChain: MandateChain = { root: await wallet.approveMandate(unknown), delegations: [] };
  await add('deny-unknown-period', 'A period the profile does not define is refused, not ignored.', unknownChain, agent.privateKey, unknown.id, pay('comune.example', 1000), { decision: 'DENY', code: 'MALFORMED', at: 0 });

  // Profile 0.3 draft: catalogs of delegable permissions and customer profiles (spec section 2.5). The bank
  // signs each catalog version; a root mandate names one version by hash and a profile in it.
  const CAT = 'https://bank.example/catalog';
  const bankKey = await generateKeyPair('ES256', { extractable: true });
  const catalogIssuers: CatalogIssuer[] = [{ uri: CAT, iss: AUD, jwk: await exportJWK(bankKey.publicKey) }];
  const catalogVersion = (version: number): CatalogPayload => ({
    iss: AUD,
    sub: CAT,
    version,
    iat: Math.floor(Date.now() / 1000) - 60,
    entries: [
      { id: 'sepa-transfer', action: 'payments.transfer', label: { it: 'Bonifico SEPA', en: 'SEPA credit transfer' }, moves_money: true, rar: { type: 'payment_initiation', actions: ['initiate'] } },
      { id: 'balance', action: 'accounts.read', label: { it: 'Saldo e movimenti', en: 'Balance and transactions' }, moves_money: false, rar: { type: 'account_information' } },
    ],
    profiles: [
      {
        id: 'retail',
        label: { it: 'Cliente privato', en: 'Retail customer' },
        entries: ['sepa-transfer', 'balance'],
        limits: { currency: 'EUR', per_operation: 15000, per_month: 30000 },
        max_lifetime_seconds: 30 * 86400,
        max_delegation_depth: 1,
      },
    ],
  });
  const v1Token = await signCatalog(catalogVersion(1), bankKey.privateKey);
  const v2Token = await signCatalog(catalogVersion(2), bankKey.privateKey);
  const v1 = await loadCatalog(v1Token, { issuers: catalogIssuers });
  const v2 = await loadCatalog(v2Token, { issuers: catalogIssuers });
  const holdsV1 = { catalogs: [v1Token] };
  const underCatalog = (catalog: Mandate['catalog'], limits: Mandate['limits'] = { currency: 'EUR', per_operation: 10000, per_month: 20000 }) =>
    createMandate({
      agentJwk: agent.publicJwk,
      actions: ['payments.transfer', 'accounts.read'],
      counterparties: ['acquaviva.example'],
      limits,
      ttlSeconds: 7 * 86400,
      maxDepth: 1,
      catalog,
    });
  const approved = async (m: Mandate): Promise<MandateChain> => ({ root: await wallet.approveMandate(m), delegations: [] });
  const retail = underCatalog(catalogReference(v1, 'retail'));
  const retailChain = await approved(retail);
  await add('allow-catalog-profile', 'A mandate within the profile of a catalog version the verifier holds.', retailChain, agent.privateKey, retail.id, pay('acquaviva.example', 8950), { decision: 'ALLOW' }, holdsV1);
  await add('deny-catalog-not-held', 'A mandate naming a catalog version the verifier does not hold.', retailChain, agent.privateKey, retail.id, pay('acquaviva.example', 1000), { decision: 'DENY', code: 'CATALOG_UNKNOWN', at: 0 }, { catalogs: [v2Token] });
  const newer = underCatalog(catalogReference(v2, 'retail'));
  await add('deny-catalog-hash-mismatch', 'A mandate naming version 2 of the catalog, for a verifier that holds only version 1.', await approved(newer), agent.privateKey, newer.id, pay('acquaviva.example', 1000), { decision: 'DENY', code: 'CATALOG_UNKNOWN', at: 0 }, holdsV1);
  const noProfile = underCatalog({ uri: CAT, hash: v1.hash, profile: 'gold' });
  await add('deny-catalog-unknown-profile', 'A mandate naming a profile the catalog version does not define.', await approved(noProfile), agent.privateKey, noProfile.id, pay('acquaviva.example', 1000), { decision: 'DENY', code: 'CATALOG_UNKNOWN', at: 0 }, holdsV1);
  const above = underCatalog(catalogReference(v1, 'retail'), { currency: 'EUR', per_operation: 20000, per_month: 20000 });
  await add('deny-profile-exceeded', 'A mandate whose limit per operation is above the cap of its profile, for a payment within both.', await approved(above), agent.privateKey, above.id, pay('acquaviva.example', 1000), { decision: 'DENY', code: 'PROFILE_EXCEEDED', at: 0 }, holdsV1);
  const loose = underCatalog(catalogReference(v1, 'retail'), { currency: 'EUR', per_operation: 10000 });
  await add('deny-profile-missing-cap', 'A mandate that leaves out the limit per month its profile sets.', await approved(loose), agent.privateKey, loose.id, pay('acquaviva.example', 1000), { decision: 'DENY', code: 'PROFILE_EXCEEDED', at: 0 }, holdsV1);
  await add('deny-catalog-required', 'A mandate without a catalog, for a verifier that accepts only mandates built under one.', mealsChain, agent.privateKey, meals.id, pay('comune.example', 1000), { decision: 'DENY', code: 'CATALOG_UNKNOWN', at: 0 }, { catalogs: [v1Token], requireCatalog: true });
  // createMandate refuses a delegated mandate that carries a catalog: the vector signs it by hand.
  const childWithCatalog = {
    ...createMandate({ agentJwk: sub.publicJwk, actions: ['accounts.read'], counterparties: ['acquaviva.example'], limits: { currency: 'EUR', per_operation: 10000, per_month: 20000 }, nbf: retail.nbf, exp: retail.exp }),
    catalog: retail.catalog,
  } as Mandate;
  const catalogDelegated: MandateChain = {
    root: retailChain.root,
    delegations: [
      await new SignJWT({ mandate: childWithCatalog, parent_id: retail.id, parent_hash: mandateHash(retail), iat: Math.floor(Date.now() / 1000) })
        .setProtectedHeader({ alg: 'ES256', typ: 'plenipo-delegation+jwt' })
        .sign(agent.privateKey),
    ],
  };
  await add('deny-catalog-in-delegation', 'A delegation that carries its own catalog member: only the root names a catalog.', catalogDelegated, sub.privateKey, childWithCatalog.id, { action: 'accounts.read', counterparty: 'acquaviva.example', amount: eur(0) }, { decision: 'DENY', code: 'ATTENUATION_VIOLATION', at: 1 }, holdsV1);

  const only = process.argv[2];
  if (only !== undefined && only !== '0.2' && only !== '0.3') throw new Error(`unknown profile ${only}: 0.2 or 0.3`);
  if (only !== '0.3') write('plenipo-0.2', reference, provider.trusted);
  if (only !== '0.2') write('plenipo-0.3', vectors, provider.trusted, catalogIssuers);
}

function write(profile: string, vectors: Vector[], trusted: TrustedIssuer, catalogIssuers?: CatalogIssuer[]): void {
  const out = {
    profile,
    generated: new Date().toISOString().slice(0, 10),
    notes:
      'Verify each vector with the trusted issuer below, a fresh nonce store, a fresh spending ledger, no idempotency store and no revocation, at verifier.now. ' +
      'Each listed PID provider issues PIDs without a status list entry. Where expect.code is absent only the decision is normative.' +
      (catalogIssuers
        ? ' Where verifier.catalogs is present, load each signed catalog against catalogIssuers at verifier.now and pass them, with verifier.requireCatalog, to the verifier.'
        : ''),
    trustedIssuers: [trusted],
    ...(catalogIssuers ? { catalogIssuers } : {}),
    vectors,
  };
  mkdirSync(new URL('../test-vectors/', import.meta.url), { recursive: true });
  writeFileSync(new URL(`../test-vectors/${profile}.json`, import.meta.url), JSON.stringify(out, null, 2) + '\n');
  console.log(`wrote ${vectors.length} vectors to test-vectors/${profile}.json`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
