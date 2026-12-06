import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { parseConfig } from '../src/config.js';
import { openStores } from '../src/stores.js';

const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';

describe('example configuration', () => {
  it('parses examples/config.json with the store URL from the environment', () => {
    const raw = JSON.parse(readFileSync(new URL('../examples/config.json', import.meta.url), 'utf8'));
    const cfg = parseConfig(raw, { PLENIPO_STORE_URL: 'postgres://db/plenipo' }, () => PEM);
    expect(cfg.stores).toMatchObject({ kind: 'postgres', url: 'postgres://db/plenipo' });
    expect(cfg.trust.anchorsPem).toHaveLength(1);
    expect(cfg.production).toBe(true);
    expect(cfg.routes[0].account).toEqual({ json: '/payee/iban' });
  });
});

// Run in CI against the Postgres and Redis services; skipped where they are not configured.
const pg = process.env.PLENIPO_TEST_PG_URL;
const redis = process.env.PLENIPO_TEST_REDIS_URL;

describe.skipIf(!pg)('Postgres stores', () => {
  it('migrates, answers readiness and sweeps', async () => {
    const s = await openStores({ kind: 'postgres', url: pg, prefix: 'svc_test_', singleInstance: false });
    try {
      await s.ping();
      expect(s.duplicates).toBeDefined();
      expect(await s.sweep?.()).toBeGreaterThanOrEqual(0);
    } finally {
      await s.close();
    }
  });
});

describe.skipIf(!redis)('Redis stores', () => {
  it('answers readiness and sweeps', async () => {
    const s = await openStores({ kind: 'redis', url: redis, prefix: 'svc-test', singleInstance: false });
    try {
      await s.ping();
      expect(await s.sweep?.()).toBeGreaterThanOrEqual(0);
    } finally {
      await s.close();
    }
  });
});
