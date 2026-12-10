/**
 * A request's own lifetime survives the session store. `lifetimeSeconds` shorter than `maxAgeSeconds`
 * used to be enforced only while the session stayed in memory: `serializeSession` dropped `expiresAt`, so
 * after a round trip through Postgres or Redis only `maxAgeSeconds` (default 600) applied.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';
import { Redis } from 'ioredis';
import {
  createMandate,
  createMandateRequest,
  generateAgentKey,
  handleMandateResponse,
  InMemoryNonceStore,
  type AgentKey,
  type MandateRequest,
} from '../src/index.js';
import {
  deserializeSession,
  fromIoredis,
  migratePostgres,
  PostgresMandateSessionStore,
  RedisMandateSessionStore,
  serializeSession,
  type MandateSessionStore,
} from '../src/stores/index.js';
import { createTestPidProvider, createTestWallet, type TestPidProvider, type TestWallet } from '../src/testing.js';
import { startPostgres, startRedis } from './stores-engines.js';

const pgEngine = await startPostgres();
const redisEngine = await startRedis();
const CLIENT_ID = 'x509_san_dns:agents.example';
const LIFETIME = 60;

let agent: AgentKey;
let provider: TestPidProvider;
let wallet: TestWallet;
let pool: pg.Pool | undefined;
let redis: Redis | undefined;
const stores: Array<[string, () => MandateSessionStore]> = [];

beforeAll(async () => {
  agent = await generateAgentKey();
  provider = await createTestPidProvider('https://pid.test');
  wallet = await createTestWallet();
  wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi', birthdate: '1984-03-12' }));
  if (pgEngine.ok) {
    pool = new pg.Pool({ connectionString: pgEngine.url });
    await migratePostgres(pool, { tablePrefix: 'expiry_' });
    stores.push(['Postgres', () => new PostgresMandateSessionStore(pool!, { tablePrefix: 'expiry_' })]);
  }
  if (redisEngine.ok) {
    redis = new Redis(redisEngine.url);
    stores.push(['Redis', () => new RedisMandateSessionStore(fromIoredis(redis!), { prefix: 'expiry' })]);
  }
});

afterAll(async () => {
  await pool?.end();
  redis?.disconnect();
  if (pgEngine.ok) await pgEngine.stop();
  if (redisEngine.ok) await redisEngine.stop();
});

function request(path: string): Promise<MandateRequest> {
  const mandate = createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.sepa'],
    counterparties: ['shop.example'],
    limits: { currency: 'EUR', per_operation: 15000, total: 30000 },
  });
  return createMandateRequest({ mandate, clientId: CLIENT_ID, responseUri: `https://agents.example/vp/${path}`, lifetimeSeconds: LIFETIME });
}

const options = (now: number) => ({ trustedIssuers: [provider.trusted], now, sessions: new InMemoryNonceStore() });

describe('expiresAt through serialisation', () => {
  it('is written, read back and enforced', async () => {
    const req = await request('a');
    expect(req.session.expiresAt).toBe(req.session.createdAt + LIFETIME);
    const text = await serializeSession(req.session);
    expect(JSON.parse(text).v).toBe(2);
    const loaded = await deserializeSession(text);
    expect(loaded.expiresAt).toBe(req.session.expiresAt);

    const body = await wallet.respond(req.params);
    // Past the request's lifetime, still within maxAgeSeconds: refused.
    await expect(handleMandateResponse(body, loaded, options(req.session.createdAt + LIFETIME + 1))).rejects.toThrow(/expired/);
  });

  it('accepts a response within the lifetime after a round trip', async () => {
    const req = await request('b');
    const loaded = await deserializeSession(await serializeSession(req.session));
    const body = await wallet.respond(req.params);
    await expect(handleMandateResponse(body, loaded, options(req.session.createdAt + 1))).resolves.toBeDefined();
  });

  it('refuses malformed expiry values, and expiresAt in version 1', async () => {
    const req = await request('c');
    const text = await serializeSession(req.session);
    const tamper = (f: (x: any) => void) => {
      const x = JSON.parse(text);
      f(x);
      return deserializeSession(JSON.stringify(x));
    };
    await expect(tamper((x) => (x.expiresAt = 'later'))).rejects.toThrow(/expiry/);
    await expect(tamper((x) => (x.expiresAt = 1.5))).rejects.toThrow(/expiry/);
    await expect(tamper((x) => (x.expiresAt = x.createdAt))).rejects.toThrow(/expiry/);
    await expect(tamper((x) => (x.v = 1))).rejects.toThrow(/version/);
    await expect(serializeSession({ ...req.session, expiresAt: req.session.createdAt - 1 })).rejects.toThrow(/expiresAt/);
  });

  it('still loads sessions stored without expiresAt', async () => {
    const req = await request('d');
    const x = JSON.parse(await serializeSession(req.session));
    delete x.expiresAt;
    const loaded = await deserializeSession(JSON.stringify(x));
    expect(loaded.expiresAt).toBeUndefined();
    x.v = 1;
    expect((await deserializeSession(JSON.stringify(x))).expiresAt).toBeUndefined();
  });
});

describe.skipIf(!pgEngine.ok && !redisEngine.ok)('expiresAt through the shared stores', () => {
  it('a late response is refused after the session went through Postgres or Redis', async () => {
    for (const [engine, store] of stores) {
      const req = await request(`store-${engine}`);
      const id = `req-${Math.random().toString(36).slice(2)}`;
      await store().put(id, req.session);
      const loaded = (await store().get(id))!;
      expect(loaded.expiresAt, engine).toBe(req.session.expiresAt);
      const body = await wallet.respond(req.params);
      await expect(handleMandateResponse(body, loaded, options(req.session.createdAt + LIFETIME + 1)), engine).rejects.toThrow(/expired/);
    }
  });
});
