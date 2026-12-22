import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { authorizationHeaders, createInvocation, createMandate, generateAgentKey, type AgentKey, type Mandate, type MandateChain } from 'plenipo';
import { createTestPidProvider, createTestWallet } from 'plenipo/testing';
import { ConfigError, parseConfig, type ServiceConfig } from '../src/config.js';
import { resolvePointer } from '../src/routes.js';
import { startService, verifyOptions, type RunningService } from '../src/service.js';

const AUDIENCE = 'https://api.bank.example';

/** The protected API: records what reaches it and answers like a payments API. */
interface Seen {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}
let upstream: http.Server;
let upstreamUrl: string;
const seen: Seen[] = [];
let failNext = false;

let agent: AgentKey;
let mandate: Mandate;
let chain: MandateChain;
let trusted: { iss: string; jwk: Record<string, unknown>; withoutStatusList?: boolean };
let service: RunningService;

function baseConfig(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    listen: { host: '127.0.0.1', port: 0 },
    admin: { host: '127.0.0.1', port: 0 },
    upstream: upstreamUrl,
    audience: AUDIENCE,
    trust: { issuers: [trusted] },
    stores: { kind: 'memory', singleInstance: true },
    certificateRevocation: 'off',
    routes: [
      {
        method: 'POST',
        path: '/accounts/:account/payments',
        action: 'payments.transfer',
        counterparty: { json: '/payee/host' },
        amount: { value: { json: '/amount/minor' }, currency: { json: '/amount/currency' } },
      },
      { method: 'GET', path: '/accounts/:account/balance', action: 'accounts.read', counterparty: null, amount: null },
    ],
    ...over,
  };
}

async function pay(host: string, minor: number, opts: { idem?: string; amountInBody?: number } = {}) {
  const path = '/accounts/acc-1/payments';
  const body = { payee: { host }, amount: { minor: opts.amountInBody ?? minor, currency: 'EUR' }, reference: `bill-${host}-${minor}` };
  const invocation = await createInvocation(agent.privateKey, {
    chain,
    mandateId: mandate.id,
    action: 'payments.transfer',
    counterparty: host,
    amount: { value: minor, currency: 'EUR' },
    aud: AUDIENCE,
    args: { method: 'POST', path, query: {}, media_type: 'application/json', body },
    idempotencyKey: opts.idem ?? crypto.randomUUID(),
  });
  return fetch(service.url + path, {
    method: 'POST',
    headers: { ...authorizationHeaders(chain, invocation), 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
}

beforeAll(async () => {
  upstream = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      seen.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers, body });
      if (failNext) {
        failNext = false;
        res.writeHead(502, { 'content-type': 'application/json' });
        return res.end('{"error":"rail unavailable"}');
      }
      res.writeHead(200, { 'content-type': 'application/json', 'x-upstream': 'payments-api' });
      res.end(JSON.stringify({ ok: true, path: req.url }));
    });
  });
  await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
  upstreamUrl = `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`;

  const provider = await createTestPidProvider('https://pid.example.eu');
  trusted = provider.trusted as typeof trusted;
  const wallet = await createTestWallet();
  wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi' }));
  agent = await generateAgentKey();
  mandate = createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.transfer', 'accounts.read'],
    counterparties: ['acquaviva.example', 'lumen-energia.example'],
    limits: { currency: 'EUR', per_operation: 15000, total: 30000 },
    ttlSeconds: 86400,
    purpose: 'Pay the household bills',
  });
  chain = { root: await wallet.approveMandate(mandate), delegations: [] };

  service = await startService(parseConfig(baseConfig()), { log: () => {} });
});

afterAll(async () => {
  await service?.close();
  await new Promise<void>((r) => upstream.close(() => r()));
});

describe('configuration', () => {
  const parse = (over: Record<string, unknown>) => parseConfig(baseConfig(over), {}, () => '');

  it('accepts the example and fills safe defaults', () => {
    const c: ServiceConfig = parse({});
    expect(c.strict).toBe(true);
    expect(c.pidStatus).toBe('check');
    expect(c.unmatched).toBe('deny');
    expect(c.duplicateWindowSeconds).toBe(86400);
    expect(c.production).toBe(false);
  });

  it('refuses a route that does not say where the amount or the payee is', () => {
    const routes = [{ method: 'POST', path: '/pay', action: 'payments.transfer', counterparty: { json: '/to' } }];
    expect(() => parse({ routes })).toThrow(/amount must be given/);
    const routes2 = [{ method: 'POST', path: '/pay', action: 'payments.transfer', amount: null }];
    expect(() => parse({ routes: routes2 })).toThrow(/counterparty must be given/);
  });

  it('refuses unknown members, wildcard actions, bad pointers and no trust', () => {
    expect(() => parse({ trusted: [] })).toThrow(ConfigError);
    const r = (x: Record<string, unknown>) => [{ method: 'GET', path: '/x', action: 'a.b', counterparty: null, amount: null, ...x }];
    expect(() => parse({ routes: r({ action: 'payments.*' }) })).toThrow(/concrete action/);
    expect(() => parse({ routes: r({ counterparty: { json: 'payee' } }) })).toThrow(/JSON pointer/);
    expect(() => parse({ trust: { issuers: [] } })).toThrow(/no PID provider would be trusted/);
    expect(() => parse({ trust: { issuers: [{ ...trusted, jwk: { ...trusted.jwk, d: 'x' } }] } })).toThrow(/private key/);
  });

  it('reads store URLs from the environment, never requiring them in the file', () => {
    const c = parseConfig(baseConfig({ stores: { kind: 'postgres' } }), { PLENIPO_STORE_URL: 'postgres://db/plenipo' }, () => '');
    expect(c.stores.url).toBe('postgres://db/plenipo');
    expect(c.production).toBe(true);
    expect(() => parseConfig(baseConfig({ stores: { kind: 'redis', url: 'env:MISSING' } }), {}, () => '')).toThrow(/MISSING/);
  });

  it('reads status list mirrors, with their order and copy age, and refuses unsafe ones at start-up', () => {
    const list = 'https://platform.example/status/1';
    const c = parse({ statusMirrors: { lists: { [list]: ['https://cdn.example/status/1'] }, maxCopyAgeSeconds: 'ttl' } });
    expect(c.statusMirrors).toEqual({ lists: { [list]: ['https://cdn.example/status/1'] }, original: 'first', maxCopyAgeSeconds: 'ttl' });
    expect(typeof verifyOptions(c, {} as any).statusFetcher).toBe('function');
    expect(parse({}).statusMirrors).toBeUndefined();
    expect(verifyOptions(parse({}), {} as any).statusFetcher).toBeUndefined();
    expect(() => parse({ statusMirrors: { lists: { [list]: ['http://cdn.example/status/1'] } } })).toThrow(/must use https/);
    expect(() => parse({ statusMirrors: { lists: { [list]: [] } } })).toThrow(/non-empty array/);
    expect(() => parse({ statusMirrors: { lists: {} } })).toThrow(/at least one/);
    expect(() => parse({ statusMirrors: { lists: { [list]: ['https://a.example/s', 'https://b.example/s', 'https://c.example/s', 'https://d.example/s'] } } })).toThrow(/more than 4 sources/);
    expect(() => parse({ statusMirrors: { lists: { [list]: ['https://cdn.example/status/1'] }, maxCopyAgeSeconds: -5 } })).toThrow(/maxCopyAgeSeconds/);
    expect(() => parse({ statusMirrors: { lists: { [list]: ['https://cdn.example/status/1'] }, original: 'sometimes' } })).toThrow(/first, last or never/);
    expect(() => parse({ statusMirrors: { lists: { [list]: ['https://cdn.example/status/1'] }, fallback: true } })).toThrow(/unknown member/);
  });

  it('resolves JSON pointers as RFC 6901 says', () => {
    const doc = { 'a/b': { 'm~n': [10, 20] } };
    expect(resolvePointer(doc, '/a~1b/m~0n/1')).toBe(20);
    expect(resolvePointer(doc, '/a~1b/m~0n/01')).toBeUndefined();
    expect(resolvePointer(doc, '/missing')).toBeUndefined();
  });
});

describe('the service in front of an API', () => {
  it('forwards an allowed payment, without the Plenipo headers, and returns the API response', async () => {
    const before = seen.length;
    const res = await pay('acquaviva.example', 8950);
    expect(res.status).toBe(200);
    expect(res.headers.get('x-upstream')).toBe('payments-api');
    expect(await res.json()).toEqual({ ok: true, path: '/accounts/acc-1/payments' });
    const got = seen.slice(before);
    expect(got).toHaveLength(1);
    expect(got[0].headers['plenipo-chain']).toBeUndefined();
    expect(got[0].headers['plenipo-invocation']).toBeUndefined();
    expect(JSON.parse(got[0].body).payee.host).toBe('acquaviva.example');
  });

  it('refuses a payee outside the mandate and an amount above the limit, without calling the API', async () => {
    const before = seen.length;
    const other = await pay('example.org', 1000);
    expect(other.status).toBe(403);
    expect(other.headers.get('content-type')).toMatch(/application\/problem\+json/);
    expect((await other.json()).code).toBe('counterparty_not_permitted');
    const big = await pay('lumen-energia.example', 20000);
    expect((await big.json()).code).toBe('limit_per_operation');
    expect(seen.length).toBe(before);
  });

  it('refuses a body that pays another amount than the one the agent signed', async () => {
    const res = await pay('lumen-energia.example', 1000, { amountInBody: 14000 });
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect((await res.json()).code).toBe('invocation_mismatch');
  });

  it('refuses a request without Plenipo headers and a route it does not know', async () => {
    const res = await fetch(`${service.url}/accounts/acc-1/payments`, { method: 'POST', body: '{}', headers: { 'content-type': 'application/json' } });
    expect(res.status).toBe(401);
    const unknown = await fetch(`${service.url}/admin/users`);
    expect(unknown.status).toBeGreaterThanOrEqual(400);
  });

  it('keeps the reservation pending when the API fails, and counts it', async () => {
    failNext = true;
    const res = await pay('lumen-energia.example', 5000);
    expect(res.status).toBe(502);
    expect(service.metrics.settlements.get({ outcome: 'pending' })).toBeGreaterThanOrEqual(1);
  });

  it('serves health, readiness and metrics on the admin port only', async () => {
    expect((await fetch(`${service.adminUrl}/healthz`)).status).toBe(200);
    expect((await fetch(`${service.adminUrl}/readyz`)).status).toBe(200);
    const m = await (await fetch(`${service.adminUrl}/metrics`)).text();
    expect(m).toMatch(/plenipo_decisions_total\{code="",decision="ALLOW",route="POST \/accounts\/:account\/payments"\} \d+/);
    expect(m).toMatch(/plenipo_decisions_total\{code="COUNTERPARTY_NOT_PERMITTED",decision="DENY"/);
    expect(m).toMatch(/plenipo_settlements_total\{outcome="commit"\} \d+/);
    const onApi = await fetch(`${service.url}/metrics`);
    expect(onApi.status).not.toBe(200);
  });
});

describe('production check', () => {
  it('refuses to start with in-memory stores shared by several instances', async () => {
    const cfg = parseConfig(baseConfig({ stores: { kind: 'memory' }, production: true }), {}, () => '');
    await expect(startService(cfg, { log: () => {} })).rejects.toThrow(/not fit for production.*nonces/);
  });
});

describe('decision receipts (experimental)', () => {
  it('reads the key from the environment, refuses a public or wrong key, and needs a key', async () => {
    const { webcrypto } = await import('node:crypto');
    const k = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const jwk = await webcrypto.subtle.exportKey('jwk', k.privateKey);
    const env = { PLENIPO_RECEIPT_KEY: JSON.stringify(jwk) };
    const c = parseConfig(baseConfig({ receipts: { verifierId: 'https://verifier.bank.example', key: 'env:PLENIPO_RECEIPT_KEY' } }), env, () => '');
    expect(c.receipts).toMatchObject({ verifierId: 'https://verifier.bank.example', deny: true, denyPerMinute: 30, counterparty: 'salted-hash' });
    const { d: _d, ...pub } = jwk;
    expect(() => parseConfig(baseConfig({ receipts: { verifierId: 'v', key: JSON.stringify(pub) } }), {}, () => '')).toThrow(/private JWK/);
    expect(() => parseConfig(baseConfig({ receipts: { verifierId: 'v', key: 'x', keyFile: '/k' } }), {}, () => '')).toThrow(/not both/);
    expect(() => parseConfig(baseConfig({ receipts: { verifierId: 'v', counterparty: 'plain' } }), {}, () => '')).toThrow(/salted-hash or value/);
    await expect(startService(parseConfig(baseConfig({ receipts: { verifierId: 'v' } }), {}, () => ''), { log: () => {} })).rejects.toThrow(/needs a key/);
  });

  it('returns a receipt that verifies with the key the admin listener publishes', async () => {
    const { webcrypto } = await import('node:crypto');
    const { verifyDecisionReceipt, verifyOutcomeReceipt } = await import('plenipo/experimental');
    const k = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const env = { PLENIPO_RECEIPT_KEY: JSON.stringify(await webcrypto.subtle.exportKey('jwk', k.privateKey)) };
    const withReceipts = await startService(parseConfig(baseConfig({ receipts: { verifierId: 'https://verifier.bank.example', key: 'env:PLENIPO_RECEIPT_KEY' } }), env, () => ''), { log: () => {} });
    const previous = service;
    service = withReceipts;
    try {
      const res = await pay('acquaviva.example', 1200);
      expect(res.status).toBe(200);
      const { trustedVerifiers } = (await (await fetch(`${withReceipts.adminUrl}/receipt-keys`)).json()) as { trustedVerifiers: [] };
      const v = await verifyDecisionReceipt(res.headers.get('plenipo-receipt')!, { trustedVerifiers, disclosures: res.headers.get('plenipo-receipt-disclosures')!.split(',') });
      expect(v.payload).toMatchObject({ result: 'ALLOW', service: AUDIENCE, amount: { value: 1200, currency: 'EUR' } });
      expect(v.revealed.counterparty).toBe('acquaviva.example');
      expect(await verifyOutcomeReceipt(res.headers.get('plenipo-outcome-receipt')!, { trustedVerifiers })).toMatchObject({ outcome: 'executed', receipt: v.payload.jti });
      const over = await pay('acquaviva.example', 15001);
      expect(over.status).toBe(403);
      expect((await verifyDecisionReceipt(over.headers.get('plenipo-receipt')!, { trustedVerifiers })).payload.code).toBe('LIMIT_PER_OPERATION');
    } finally {
      service = previous;
      await withReceipts.close();
    }
  });
});
