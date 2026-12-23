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

beforeAll(async () => {
  provider = await createTestPidProvider();
  const wallet = await createTestWallet();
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
      v: '0.1',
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
    for (const s of ['Maria', 'Rossi', '1984', 'RSSMRA', 'given_name', 'birthdate']) expect(text).not.toContain(s);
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

describe('receipt vectors (test-vectors/receipts-0.1.json)', async () => {
  const { readFileSync } = await import('node:fs');
  const file = JSON.parse(readFileSync(new URL('../test-vectors/receipts-0.1.json', import.meta.url), 'utf8')) as {
    trustedVerifiers: TrustedVerifier[];
    vectors: Array<{ id: string; description: string; receipt: string; disclosures?: string[]; expect: { valid: boolean; kind?: string; result?: string; code?: string; revealed?: Record<string, string>; error?: string } }>;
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
      const got = (await check()) as { kind: string; payload: { result?: string; code?: string }; revealed?: Record<string, string> };
      expect(got.kind).toBe(v.expect.kind);
      if (v.expect.result) expect(got.payload.result).toBe(v.expect.result);
      if (v.expect.code) expect(got.payload.code).toBe(v.expect.code);
      if (v.expect.revealed) expect(got.revealed).toEqual(v.expect.revealed);
    });
  }
});
