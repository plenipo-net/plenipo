/**
 * The shared stores of the service: nonces, spending ledger, idempotency keys and revocations, in memory
 * (one process, tests), Postgres or Redis. Drivers are optional dependencies, loaded only when used.
 */
import {
  fromIoredis,
  InMemoryIdempotencyStore,
  InMemoryNonceStore,
  InMemoryRevocationRegistry,
  InMemorySpendingLedger,
  migratePostgres,
  nonceRetentionSeconds,
  PostgresIdempotencyStore,
  PostgresNonceStore,
  PostgresRevocationRegistry,
  PostgresSpendingLedger,
  RedisIdempotencyStore,
  RedisNonceStore,
  RedisRevocationRegistry,
  RedisSpendingLedger,
  type IdempotencyStore,
  type IoredisLike,
  type NonceStore,
  type RevocationRegistry,
  type SpendingLedger,
} from 'plenipo';
import type { ServiceConfig } from './config.js';

export interface Stores {
  nonces: NonceStore;
  ledger: SpendingLedger;
  idempotency: IdempotencyStore;
  /** Payments already made, for DUPLICATE_SUSPECTED; undefined when the window is 0. */
  duplicates?: IdempotencyStore;
  revocation: RevocationRegistry;
  /** Counts stale pending reservations as spent; undefined for memory stores. */
  sweep?: () => Promise<number>;
  /** Throws when the backing store cannot be reached. */
  ping(): Promise<void>;
  close(): Promise<void>;
}

// Long enough for wallet confirmations (limits.confirm_above) as well as invocations.
const retentionSeconds = nonceRetentionSeconds({ confirmations: true });

async function sweepAll(ledger: { sweepExpired(o: { limit?: number }): Promise<number> }): Promise<number> {
  let total = 0;
  for (;;) {
    const n = await ledger.sweepExpired({ limit: 500 });
    total += n;
    if (n < 500) return total;
  }
}

export async function openStores(cfg: ServiceConfig['stores'], duplicateWindowSeconds = 86400): Promise<Stores> {
  const dup = duplicateWindowSeconds > 0 ? { retentionSeconds: duplicateWindowSeconds } : undefined;
  if (cfg.kind === 'memory') {
    return {
      nonces: new InMemoryNonceStore(),
      ledger: new InMemorySpendingLedger(),
      idempotency: new InMemoryIdempotencyStore(),
      ...(dup ? { duplicates: new InMemoryIdempotencyStore(dup) } : {}),
      revocation: new InMemoryRevocationRegistry(),
      ping: async () => {},
      close: async () => {},
    };
  }
  if (cfg.kind === 'postgres') {
    const pg = await import('pg').catch(() => {
      throw new Error('stores.kind postgres needs the pg package');
    });
    const pool = new pg.default.Pool({ connectionString: cfg.url, max: 10 });
    const naming = cfg.prefix ? { tablePrefix: cfg.prefix } : {};
    await migratePostgres(pool, naming);
    const dupNaming = { tablePrefix: `${cfg.prefix ?? 'plenipo_'}dup_` };
    if (dup) await migratePostgres(pool, dupNaming);
    const ledger = new PostgresSpendingLedger(pool, naming);
    return {
      nonces: new PostgresNonceStore(pool, { ...naming, retentionSeconds }),
      ledger,
      idempotency: new PostgresIdempotencyStore(pool, naming),
      // Its own tables, so the duplicate window is independent of idempotency retention.
      ...(dup ? { duplicates: new PostgresIdempotencyStore(pool, { ...dupNaming, ...dup }) } : {}),
      revocation: new PostgresRevocationRegistry(pool, naming),
      sweep: () => sweepAll(ledger),
      ping: async () => {
        await pool.query('SELECT 1');
      },
      close: () => pool.end(),
    };
  }
  const mod = await import('ioredis').catch(() => {
    throw new Error('stores.kind redis needs the ioredis package');
  });
  const IORedis = (mod as unknown as { default: new (url: string, o: Record<string, unknown>) => IoredisLike & { ping(): Promise<string>; disconnect(): void } }).default;
  const client = new IORedis(cfg.url as string, { maxRetriesPerRequest: 2 });
  const redis = fromIoredis(client);
  const prefix = cfg.prefix ? { prefix: cfg.prefix } : {};
  const ledger = new RedisSpendingLedger(redis, prefix);
  return {
    nonces: new RedisNonceStore(redis, { ...prefix, retentionSeconds }),
    ledger,
    idempotency: new RedisIdempotencyStore(redis, prefix),
    ...(dup ? { duplicates: new RedisIdempotencyStore(redis, { prefix: `${cfg.prefix ?? 'plenipo'}-dup`, ...dup }) } : {}),
    revocation: new RedisRevocationRegistry(redis, prefix),
    sweep: () => sweepAll(ledger),
    ping: async () => {
      if ((await client.ping()) !== 'PONG') throw new Error('redis did not answer PONG');
    },
    close: async () => {
      client.disconnect();
    },
  };
}
