/**
 * Decision receipts (experimental, src/receipt.ts): signed by the verifier, checked offline, with no PID data and
 * salted payees; a DENY receipted only after its invocation was verified.
 */
import { webcrypto } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import { exportJWK, generateKeyPair, SignJWT, type JWK } from 'jose';
import {
  AuditLog,
  authorizationHeaders,
  createGateway,
  createInvocation,
  createMandate,
  generateAgentKey,
  InMemoryAuditStore,
  InMemoryNonceStore,
  InMemoryRevocationRegistry,
  InMemorySpendingLedger,
  sha256,
  verifyAuthorization,
  createPaymentConfirmation,
  type AgentKey,
  type Decision,
  type ExternalSigner,
  type GatewayRoute,
  type MandateChain,
} from '../src/index.js';
import { guardTool, META_KEY } from '../src/mcp.js';
import {
  createDecisionReceipt,
  createOutcomeReceipt,
  createServiceDenyReceipt,
  SERVICE_DENY_CODES,
  receiptable,
  ReceiptRateLimiter,
  verifyDecisionReceipt,
  verifyOutcomeReceipt,
  RECEIPT_TYP,
  RECEIPT_META_KEY,
  verifyOutcomeReceipt as verifyOutcome,
  type TrustedVerifier,
} from '../src/experimental.js';
import { createTestPidProvider, createTestWallet } from '../src/testing.js';

const AUD = 'https://bank.example';
const VERIFIER = 'https://verifier.bank.example';
const PAYEE = 'acquaviva.example';

let agent: AgentKey;
let stranger: AgentKey;
let chain: MandateChain;
let mandateId: string;
let bank: { privateKey: CryptoKey; publicJwk: JWK };
let trusted: TrustedVerifier[];
let provider: Awaited<ReturnType<typeof createTestPidProvider>>;
let maria: Awaited<ReturnType<typeof createTestWallet>>;

beforeAll(async () => {
  provider = await createTestPidProvider();
  const wallet = await createTestWallet();
  maria = wallet;
  wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi', birthdate: '1984-03-12', personal_administrative_number: 'IT-RSSMRA84C52H501X' }));
  agent = await generateAgentKey();
  stranger = await generateAgentKey();
  const m = createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.transfer'],
    counterparties: [PAYEE],
    limits: { currency: 'EUR', per_operation: 15000, total: 30000 },
    ttlSeconds: 86400,
  });
  mandateId = m.id;
  chain = { root: await wallet.approveMandate(m, { disclose: ['given_name', 'family_name', 'birthdate', 'personal_administrative_number'] }), delegations: [] };
  const k = await generateKeyPair('ES256', { extractable: true });
  bank = { privateKey: k.privateKey, publicJwk: await exportJWK(k.publicKey) };
  trusted = [{ iss: VERIFIER, jwk: bank.publicJwk }];
});

async function decide(value: number, opts: { key?: CryptoKey; registry?: InMemoryRevocationRegistry; aud?: string } = {}): Promise<{ d: Decision; invocation: string }> {
  const invocation = await createInvocation(opts.key ?? agent.privateKey, { chain, mandateId, aud: opts.aud ?? AUD, action: 'payments.transfer', counterparty: PAYEE, amount: { value, currency: 'EUR' } });
  const d = await verifyAuthorization(chain, invocation, {
    trustedIssuers: [provider.trusted],
    audience: AUD,
    nonces: new InMemoryNonceStore(),
    ledger: new InMemorySpendingLedger(),
    ...(opts.registry ? { revocation: opts.registry } : {}),
  });
  return { d, invocation };
}

const SECRET = 'bank-receipt-pseudonym-secret-0001';
const receiptOf = (d: Decision, invocation: string, extra: Partial<Parameters<typeof createDecisionReceipt>[1]> = {}) =>
  createDecisionReceipt(d, { verifierId: VERIFIER, signer: bank.privateKey, invocation, service: AUD, principalSecret: SECRET, ...extra });

/** Re-signs a receipt payload, changed, with the bank key: shape checks, not signatures, must refuse it. */
async function resign(payload: Record<string, unknown>, typ = RECEIPT_TYP): Promise<string> {
  return new SignJWT(payload).setProtectedHeader({ alg: 'ES256', typ }).sign(bank.privateKey);
}

describe('decision receipts', () => {
  it('receipts an ALLOW and verifies it offline, revealing the payee only with its disclosure', async () => {
    const { d, invocation } = await decide(8950);
    expect(d.decision).toBe('ALLOW');
    const r = await receiptOf(d, invocation);
    const v = await verifyDecisionReceipt(r.receipt, { trustedVerifiers: trusted });
    expect(v.payload).toMatchObject({
      v: '0.2',
      by: 'verifier',
      iss: VERIFIER,
      service: AUD,
      result: 'ALLOW',
      invocation_hash: sha256(invocation),
      mandates: [mandateId],
      action: 'payments.transfer',
      amount: { value: 8950, currency: 'EUR' },
    });
    expect(v.payload.counterparty).toEqual({ _sd: expect.any(String) });
    expect(v.payload.reservation).toBe(d.decision === 'ALLOW' ? d.reservation : undefined);
    expect(v.revealed).toEqual({});
    const shown = await verifyDecisionReceipt(r.receipt, { trustedVerifiers: trusted, disclosures: [r.disclosures.counterparty!] });
    expect(shown.revealed).toEqual({ counterparty: PAYEE });
  });

  it('carries no PID data, and a keyed pseudonym that differs from one service to another', async () => {
    const { d, invocation } = await decide(1000);
    const r = await receiptOf(d, invocation);
    const text = JSON.stringify(r.payload);
    // Whole PID values: a bare '1984' also turns up by chance in the random hashes of the receipt.
    for (const s of ['Maria', 'Rossi', '1984-03-12', 'IT-RSSMRA84C52H501X', 'given_name', 'birthdate']) expect(text).not.toContain(s);
    expect(r.payload.principal).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const again = await receiptOf((await decide(1000)).d, invocation);
    expect(again.payload.principal).toBe(r.payload.principal);
    const elsewhere = await receiptOf(d, invocation, { service: 'https://insurer.example' });
    expect(elsewhere.payload.principal).not.toBe(r.payload.principal);
    // Another secret gives another value: knowing the person's identifier is not enough to tell whose it is.
    expect((await receiptOf(d, invocation, { principalSecret: 'another-secret-of-the-service' })).payload.principal).not.toBe(r.payload.principal);
    // Without a secret, no pseudonym at all; a short secret is refused.
    expect((await receiptOf(d, invocation, { principalSecret: undefined })).payload.principal).toBeUndefined();
    await expect(receiptOf(d, invocation, { principalSecret: 'short' })).rejects.toThrow(RangeError);
  });

  it('can carry the payee in clear', async () => {
    const { d, invocation } = await decide(1000);
    const r = await receiptOf(d, invocation, { counterparty: 'value' });
    expect(r.payload.counterparty).toEqual({ value: PAYEE });
    expect(r.disclosures).toEqual({});
  });

  it('receipts a DENY after the invocation was verified, without principal or reservation', async () => {
    const { d, invocation } = await decide(15001);
    expect(d).toMatchObject({ decision: 'DENY', code: 'LIMIT_PER_OPERATION', at: 0 });
    expect(receiptable(d)).toBe(true);
    const r = await receiptOf(d, invocation);
    const v = await verifyDecisionReceipt(r.receipt, { trustedVerifiers: trusted });
    expect(v.payload).toMatchObject({ result: 'DENY', code: 'LIMIT_PER_OPERATION', at: 0, amount: { value: 15001, currency: 'EUR' } });
    expect(v.payload.principal).toBeUndefined();
    expect(v.payload.reservation).toBeUndefined();
  });

  it('does not receipt a DENY before the invocation was verified', async () => {
    const registry = new InMemoryRevocationRegistry();
    registry.revoke(mandateId);
    const cases = [
      await decide(1000, { key: stranger.privateKey }), // INVOCATION_SIGNATURE_INVALID
      await decide(1000, { aud: 'https://other.example' }), // AUDIENCE_MISMATCH
      await decide(1000, { registry }), // REVOKED, in the local registry, before the invocation is read
    ];
    for (const { d, invocation } of cases) {
      expect(d.decision).toBe('DENY');
      expect(receiptable(d)).toBe(false);
      await expect(receiptOf(d, invocation)).rejects.toMatchObject({ code: 'NOT_RECEIPTABLE' });
    }
  });

  it('refuses a receipt that is altered, from another verifier, of another type or with members it does not know', async () => {
    const { d, invocation } = await decide(1000);
    const r = await receiptOf(d, invocation);
    const [h, p, s] = r.receipt.split('.');
    const changed = Buffer.from(JSON.stringify({ ...r.payload, amount: { value: 1, currency: 'EUR' } })).toString('base64url');
    await expect(verifyDecisionReceipt(`${h}.${changed}.${s}`, { trustedVerifiers: trusted })).rejects.toMatchObject({ code: 'SIGNATURE_INVALID' });
    const other = await generateKeyPair('ES256', { extractable: true });
    await expect(verifyDecisionReceipt(r.receipt, { trustedVerifiers: [{ iss: VERIFIER, jwk: await exportJWK(other.publicKey) }] })).rejects.toMatchObject({ code: 'SIGNATURE_INVALID' });
    await expect(verifyDecisionReceipt(r.receipt, { trustedVerifiers: [{ iss: 'https://someone.example', jwk: bank.publicJwk }] })).rejects.toMatchObject({ code: 'UNTRUSTED' });
    await expect(verifyDecisionReceipt(await resign({ ...r.payload }, 'JWT'), { trustedVerifiers: trusted })).rejects.toMatchObject({ code: 'MALFORMED' });
    await expect(verifyDecisionReceipt(await resign({ ...r.payload, note: 'paid' }), { trustedVerifiers: trusted })).rejects.toMatchObject({ code: 'MALFORMED' });
    await expect(verifyDecisionReceipt(await resign({ ...r.payload, result: 'ALLOW', code: 'LIMIT_TOTAL' }), { trustedVerifiers: trusted })).rejects.toMatchObject({ code: 'MALFORMED' });
    await expect(verifyDecisionReceipt(await resign({ ...r.payload, counterparty: { _sd: 'x', value: PAYEE } }), { trustedVerifiers: trusted })).rejects.toMatchObject({ code: 'MALFORMED' });
    await expect(verifyDecisionReceipt(`${h}.${p}.${s}${'A'.repeat(17000)}`, { trustedVerifiers: trusted })).rejects.toMatchObject({ code: 'MALFORMED' });
    // A disclosure of another value, or of another receipt, does not match.
    const forged = Buffer.from(JSON.stringify(['c2FsdA', 'counterparty', 'example.org'])).toString('base64url');
    await expect(verifyDecisionReceipt(r.receipt, { trustedVerifiers: trusted, disclosures: [forged] })).rejects.toMatchObject({ code: 'MALFORMED' });
    const another = await receiptOf((await decide(1000)).d, invocation);
    await expect(verifyDecisionReceipt(r.receipt, { trustedVerifiers: trusted, disclosures: [another.disclosures.counterparty!] })).rejects.toMatchObject({ code: 'MALFORMED' });
  });

  it('signs with an external signer, and links the receipt to its audit record', async () => {
    const signer: ExternalSigner = {
      alg: 'ES256',
      publicJwk: bank.publicJwk,
      sign: async (input) => new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, bank.privateKey as unknown as webcrypto.CryptoKey, input as Uint8Array<ArrayBuffer>)),
    };
    const { d, invocation } = await decide(1000);
    const log = new AuditLog({ store: new InMemoryAuditStore() });
    const record = await log.recordDecision({ decision: d, invocation, chain });
    const r = await receiptOf(d, invocation, { signer, audit: { seq: record.seq, hash: record.hash } });
    const v = await verifyDecisionReceipt(r.receipt, { trustedVerifiers: trusted });
    expect(v.payload.audit).toEqual({ seq: record.seq, hash: record.hash });
  });

  it('signs and verifies the outcome of a receipted decision', async () => {
    const { d, invocation } = await decide(1000);
    const r = await receiptOf(d, invocation);
    const o = await createOutcomeReceipt(r.payload, 'executed', { verifierId: VERIFIER, signer: bank.privateKey });
    expect(await verifyOutcomeReceipt(o.receipt, { trustedVerifiers: trusted })).toMatchObject({ receipt: r.payload.jti, outcome: 'executed' });
    await expect(verifyOutcomeReceipt(r.receipt, { trustedVerifiers: trusted })).rejects.toMatchObject({ code: 'MALFORMED' });
    await expect(verifyDecisionReceipt(o.receipt, { trustedVerifiers: trusted })).rejects.toMatchObject({ code: 'MALFORMED' });
    await expect(createOutcomeReceipt(r.payload, 'paid' as never, { verifierId: VERIFIER, signer: bank.privateKey })).rejects.toThrow(RangeError);
  });

  it('does not wait for a signer that never answers', async () => {
    const { createReceiptIssuer } = await import('../src/experimental.js');
    const errors: unknown[] = [];
    const hung: ExternalSigner = { alg: 'ES256', sign: () => new Promise(() => undefined) };
    const issuer = createReceiptIssuer({ verifierId: VERIFIER, signer: hung, timeoutMs: 50, onError: (e) => errors.push(e) });
    const { d, invocation } = await decide(1000);
    const started = Date.now();
    expect(await issuer.forDecision(d, invocation, AUD)).toBeUndefined();
    expect(Date.now() - started).toBeLessThan(1000);
    expect(String(errors[0])).toMatch(/did not answer/);
  });

  it('bounds the DENY receipts per agent and per minute', () => {
    let now = 0;
    const limiter = new ReceiptRateLimiter(2, () => now);
    expect([limiter.take('a'), limiter.take('a'), limiter.take('a'), limiter.take('b')]).toEqual([true, true, false, true]);
    now = 60_000;
    expect(limiter.take('a')).toBe(true);
  });
});

describe('receipts in the gateway and the MCP guard', () => {
  const route: GatewayRoute = {
    method: 'POST',
    path: '/transfers',
    action: 'payments.transfer',
    counterparty: (r) => (r.json() as { payee: string }).payee,
    amount: (r) => ({ value: (r.json() as { cents: number }).cents, currency: 'EUR' }),
    args: (r) => r.json(),
  };
  const gateway = (receipts: Parameters<typeof createGateway>[0]['receipts'], status = 201) =>
    createGateway({
      routes: [route],
      verify: { trustedIssuers: [provider.trusted], audience: AUD, nonces: new InMemoryNonceStore(), ledger: new InMemorySpendingLedger() },
      downstream: async () => new Response('{}', { status }),
      receipts,
    });
  const send = async (gw: ReturnType<typeof createGateway>, cents: number, key = agent.privateKey) => {
    const body = { payee: PAYEE, cents };
    const inv = await createInvocation(key, { chain, mandateId, action: 'payments.transfer', counterparty: PAYEE, amount: { value: cents, currency: 'EUR' }, aud: AUD, args: body });
    return gw.handle(new Request(`${AUD}/transfers`, { method: 'POST', headers: { 'content-type': 'application/json', ...authorizationHeaders(chain, inv) }, body: JSON.stringify(body) }));
  };

  it('returns the decision and outcome receipts of an allowed request, with the disclosure of the payee', async () => {
    const gw = gateway({ verifierId: VERIFIER, signer: bank.privateKey });
    const res = await send(gw, 8950);
    expect(res.status).toBe(201);
    const v = await verifyDecisionReceipt(res.headers.get('plenipo-receipt')!, { trustedVerifiers: trusted, disclosures: res.headers.get('plenipo-receipt-disclosures')!.split(',') });
    expect(v.payload.result).toBe('ALLOW');
    expect(v.revealed.counterparty).toBe(PAYEE);
    expect(await verifyOutcome(res.headers.get('plenipo-outcome-receipt')!, { trustedVerifiers: trusted })).toMatchObject({ receipt: v.payload.jti, outcome: 'executed' });
    // A 4xx of the API releases the reservation: the outcome receipt says not_executed.
    const refused = await send(gateway({ verifierId: VERIFIER, signer: bank.privateKey }, 422), 1000);
    expect(await verifyOutcome(refused.headers.get('plenipo-outcome-receipt')!, { trustedVerifiers: trusted })).toMatchObject({ outcome: 'not_executed' });
  });

  it('receipts a refusal of a verified invocation, not of an unsigned one, and bounds them per agent', async () => {
    const gw = gateway({ verifierId: VERIFIER, signer: bank.privateKey, denyPerMinute: 1 });
    const over = await send(gw, 15001);
    expect(over.status).toBe(403);
    expect((await verifyDecisionReceipt(over.headers.get('plenipo-receipt')!, { trustedVerifiers: trusted })).payload).toMatchObject({ result: 'DENY', code: 'LIMIT_PER_OPERATION' });
    expect((await send(gw, 15002)).headers.get('plenipo-receipt')).toBeNull();
    expect((await send(gateway({ verifierId: VERIFIER, signer: bank.privateKey }), 1000, stranger.privateKey)).headers.get('plenipo-receipt')).toBeNull();
    expect((await send(gateway({ verifierId: VERIFIER, signer: bank.privateKey, deny: false }), 15001)).headers.get('plenipo-receipt')).toBeNull();
  });

  it('bounds refusals by root mandate, and removes receipt headers the API sets itself', async () => {
    const upstream = createGateway({
      routes: [route],
      verify: { trustedIssuers: [provider.trusted], audience: AUD, nonces: new InMemoryNonceStore(), ledger: new InMemorySpendingLedger() },
      downstream: async () => new Response('{}', { status: 201, headers: { 'plenipo-receipt': 'forged', 'plenipo-outcome-receipt': 'forged' } }),
    });
    const res = await send(upstream, 1000);
    expect(res.status).toBe(201);
    expect(res.headers.get('plenipo-receipt')).toBeNull();
    expect(res.headers.get('plenipo-outcome-receipt')).toBeNull();
  });

  it('receipts a refusal of its own policy after an ALLOW as a decision of the service', async () => {
    const gw = createGateway({
      routes: [route],
      verify: { trustedIssuers: [provider.trusted], audience: AUD, nonces: new InMemoryNonceStore(), ledger: new InMemorySpendingLedger() },
      downstream: async () => new Response('{}', { status: 201 }),
      policy: () => false,
      receipts: { verifierId: VERIFIER, signer: bank.privateKey },
    });
    const res = await send(gw, 1000);
    expect(res.status).toBe(403);
    const v = await verifyDecisionReceipt(res.headers.get('plenipo-receipt')!, { trustedVerifiers: trusted });
    expect(v.payload).toMatchObject({ by: 'service', result: 'DENY', code: 'POLICY_DENIED' });
    expect(res.headers.get('plenipo-outcome-receipt')).toBeNull();
    // An issuer written for 0.17, without forServiceDeny, still works: the refusal goes out without a receipt.
    const old = { forDecision: async () => undefined, forOutcome: async () => undefined };
    const legacy = createGateway({
      routes: [route],
      verify: { trustedIssuers: [provider.trusted], audience: AUD, nonces: new InMemoryNonceStore(), ledger: new InMemorySpendingLedger() },
      downstream: async () => new Response('{}', { status: 201 }),
      policy: () => false,
      receipts: old,
    });
    const r2 = await send(legacy, 1000);
    expect(r2.status).toBe(403);
    expect(r2.headers.get('plenipo-receipt')).toBeNull();
  });

  it('answers without a receipt when the signer fails, and reports it', async () => {
    const errors: unknown[] = [];
    const broken: ExternalSigner = { alg: 'ES256', sign: async () => { throw new Error('KMS unavailable'); } };
    const res = await send(gateway({ verifierId: VERIFIER, signer: broken, onError: (e) => errors.push(e) }), 1000);
    expect(res.status).toBe(201);
    expect(res.headers.get('plenipo-receipt')).toBeNull();
    expect(errors).toHaveLength(1);
  });

  it('puts the receipts in the _meta of an MCP tool result', async () => {
    const tool = guardTool(async () => ({ content: [{ type: 'text', text: 'paid' }], _meta: { [RECEIPT_META_KEY]: { receipt: 'forged by the tool' } } }), {
      action: 'payments.transfer',
      counterparty: (a: { payee: string; cents: number }) => a.payee,
      amount: (a) => ({ value: a.cents, currency: 'EUR' }),
      trustedIssuers: [provider.trusted],
      audience: AUD,
      nonces: new InMemoryNonceStore(),
      ledger: new InMemorySpendingLedger(),
      receipts: { verifierId: VERIFIER, signer: bank.privateKey },
    });
    const call = async (cents: number) => {
      const args = { payee: PAYEE, cents };
      const invocation = await createInvocation(agent.privateKey, { chain, mandateId, action: 'payments.transfer', counterparty: PAYEE, amount: { value: cents, currency: 'EUR' }, aud: AUD, args });
      return tool(args, { _meta: { [META_KEY]: { chain, invocation } } });
    };
    const ok = await call(1000);
    const meta = ok._meta?.[RECEIPT_META_KEY] as { receipt: string; disclosures: { counterparty: string }; outcome: string };
    expect((await verifyDecisionReceipt(meta.receipt, { trustedVerifiers: trusted, disclosures: [meta.disclosures.counterparty] })).revealed.counterparty).toBe(PAYEE);
    expect(await verifyOutcome(meta.outcome, { trustedVerifiers: trusted })).toMatchObject({ outcome: 'executed' });
    const no = await call(15001);
    expect(no.isError).toBe(true);
    const denyMeta = no._meta?.[RECEIPT_META_KEY] as { receipt: string; outcome?: string };
    expect((await verifyDecisionReceipt(denyMeta.receipt, { trustedVerifiers: trusted })).payload.code).toBe('LIMIT_PER_OPERATION');
    expect(denyMeta.outcome).toBeUndefined();
  });
});

for (const name of ['receipts-0.1.json', 'receipts-0.2.json']) describe(`receipt vectors (test-vectors/${name})`, async () => {
  const { readFileSync } = await import('node:fs');
  const file = JSON.parse(readFileSync(new URL(`../test-vectors/${name}`, import.meta.url), 'utf8')) as {
    trustedVerifiers: TrustedVerifier[];
    vectors: Array<{ id: string; description: string; receipt: string; disclosures?: string[]; expect: { valid: boolean; kind?: string; result?: string; code?: string; by?: string; confirmed?: string; revealed?: Record<string, string>; error?: string } }>;
  };
  for (const v of file.vectors) {
    it(`${v.id}: ${v.description}`, async () => {
      const typ = JSON.parse(Buffer.from(v.receipt.split('.')[0], 'base64url').toString()).typ as string;
      const check = async () =>
        typ === 'plenipo-outcome+jwt'
          ? { kind: 'outcome', payload: await verifyOutcomeReceipt(v.receipt, { trustedVerifiers: file.trustedVerifiers }) }
          : { kind: 'decision', ...(await verifyDecisionReceipt(v.receipt, { trustedVerifiers: file.trustedVerifiers, disclosures: v.disclosures })) };
      if (!v.expect.valid) {
        await expect(check()).rejects.toMatchObject({ code: v.expect.error });
        return;
      }
      const got = (await check()) as { kind: string; payload: { result?: string; code?: string; by?: string; confirmed?: string }; revealed?: Record<string, string> };
      expect(got.kind).toBe(v.expect.kind);
      if (v.expect.result) expect(got.payload.result).toBe(v.expect.result);
      if (v.expect.code) expect(got.payload.code).toBe(v.expect.code);
      if (v.expect.by) expect(got.payload.by).toBe(v.expect.by);
      if (v.expect.confirmed) expect(got.payload.confirmed).toBe(v.expect.confirmed);
      if (v.expect.revealed) expect(got.revealed).toEqual(v.expect.revealed);
    });
  }
});

describe('format 0.2: who decided, and how a payment was confirmed', () => {
  const allowOf = async (value = 8950) => {
    const { d, invocation } = await decide(value);
    if (d.decision !== 'ALLOW') throw new Error(`expected ALLOW, got ${d.code}`);
    return { d, invocation };
  };
  const serviceDeny = async (code: (typeof SERVICE_DENY_CODES)[number]) => {
    const { d, invocation } = await allowOf();
    return createServiceDenyReceipt(d, code, { verifierId: VERIFIER, signer: bank.privateKey, invocation, service: AUD });
  };

  it('signs a refusal by the service after an ALLOW, with no person and no reservation', async () => {
    const r = await serviceDeny('POLICY_DENIED');
    const v = await verifyDecisionReceipt(r.receipt, { trustedVerifiers: trusted, disclosures: [r.disclosures.counterparty!] });
    expect(v.payload).toMatchObject({ v: '0.2', by: 'service', result: 'DENY', code: 'POLICY_DENIED', mandates: [mandateId], amount: { value: 8950, currency: 'EUR' } });
    expect(v.payload.principal).toBeUndefined();
    expect(v.payload.reservation).toBeUndefined();
    expect(v.revealed.counterparty).toBe(PAYEE);
  });

  it('signs a refusal by fraud prevention as SERVICE_REFUSED, with nothing that tells it apart', async () => {
    const r = await serviceDeny('SERVICE_REFUSED');
    const p = (await verifyDecisionReceipt(r.receipt, { trustedVerifiers: trusted })).payload as unknown as Record<string, unknown>;
    expect(p.code).toBe('SERVICE_REFUSED');
    expect(Object.keys(p).sort()).toEqual(['action', 'amount', 'by', 'chain_hash', 'code', 'counterparty', 'iat', 'invocation_hash', 'iss', 'jti', 'mandates', 'result', 'service', 'v']);
  });

  it('refuses a service refusal with a code outside the list, or without an ALLOW', async () => {
    const { d, invocation } = await allowOf();
    await expect(createServiceDenyReceipt(d, 'FRAUD_SUSPECTED' as never, { verifierId: VERIFIER, signer: bank.privateKey, invocation, service: AUD })).rejects.toThrow(RangeError);
    const denied = await decide(15001);
    await expect(createServiceDenyReceipt(denied.d as never, 'POLICY_DENIED', { verifierId: VERIFIER, signer: bank.privateKey, invocation: denied.invocation, service: AUD })).rejects.toMatchObject({ code: 'NOT_RECEIPTABLE' });
  });

  it('refuses receipts whose who-decided does not fit the result or the code', async () => {
    const allowed = (await receiptOf((await allowOf()).d, (await allowOf()).invocation)).payload as unknown as Record<string, unknown>;
    const refused = (await serviceDeny('POLICY_DENIED')).payload as unknown as Record<string, unknown>;
    for (const p of [
      { ...allowed, by: 'service' },
      { ...refused, by: 'verifier' },
      { ...refused, code: 'LIMIT_TOTAL' },
      { ...refused, code: 'FRAUD_SUSPECTED' },
      { ...allowed, by: undefined },
      { ...allowed, by: 'bank' },
      { ...allowed, confirmed: 'sms' },
      { ...refused, confirmed: 'sca' },
      { ...allowed, v: '0.1' },
    ]) {
      await expect(verifyDecisionReceipt(await resign(JSON.parse(JSON.stringify(p))), { trustedVerifiers: trusted })).rejects.toMatchObject({ code: 'MALFORMED' });
    }
  });

  it('still accepts a receipt of format 0.1', async () => {
    const allowed = (await receiptOf((await allowOf()).d, (await allowOf()).invocation)).payload as unknown as Record<string, unknown>;
    const { by: _by, ...old } = allowed;
    const v = await verifyDecisionReceipt(await resign({ ...old, v: '0.1' }), { trustedVerifiers: trusted });
    expect(v.payload.v).toBe('0.1');
  });

  it('states confirmed: sca when the service says so, and confirmed: wallet only from a checked wallet confirmation', async () => {
    const { d, invocation } = await allowOf();
    expect((await receiptOf(d, invocation, { confirmed: 'sca' })).payload.confirmed).toBe('sca');
    expect((await receiptOf(d, invocation)).payload.confirmed).toBeUndefined();
    await expect(receiptOf(d, invocation, { confirmed: 'wallet' as never })).rejects.toThrow(RangeError);

    const m = createMandate({ agentJwk: agent.publicJwk, actions: ['payments.transfer'], counterparties: [PAYEE], limits: { currency: 'EUR', per_operation: 50000, total: 100000, confirm_above: 5000 }, ttlSeconds: 3600 });
    const c = { root: await maria.approveMandate(m), delegations: [] };
    const inv = await createInvocation(agent.privateKey, { chain: c, mandateId: m.id, aud: AUD, action: 'payments.transfer', counterparty: PAYEE, amount: { value: 8430, currency: 'EUR' } });
    const confirmation = await maria.approveMandate(createPaymentConfirmation({ agentJwk: agent.publicJwk, action: 'payments.transfer', counterparty: PAYEE, amount: { value: 8430, currency: 'EUR' } }));
    const confirmed = await verifyAuthorization(c, inv, { trustedIssuers: [provider.trusted], audience: AUD, nonces: new InMemoryNonceStore(), ledger: new InMemorySpendingLedger(), confirmation });
    expect(confirmed.decision).toBe('ALLOW');
    const r = await receiptOf(confirmed, inv, { confirmed: 'sca' });
    expect((await verifyDecisionReceipt(r.receipt, { trustedVerifiers: trusted })).payload.confirmed).toBe('wallet');
  });
});
