/**
 * Configuration of the verifier service: one JSON file (PLENIPO_CONFIG), with secrets from the environment.
 * Every field is checked at start-up; a service that would run with a configuration it cannot honour
 * refuses to start instead.
 */
import { readFileSync } from 'node:fs';
import type { JWK } from 'jose';
import { MAX_STATUS_SOURCES, mirroredStatusFetcher, type MirroredStatusFetcherOptions } from 'plenipo';

/** Where a value comes from in the request. */
export type ValueSource =
  | { json: string } // JSON pointer into the request body (RFC 6901)
  | { param: string } // path parameter of the route
  | { query: string } // query string parameter
  | { header: string } // request header
  | { const: string | number };

export interface RouteConfig {
  method: string;
  path: string;
  action: string;
  /** Where the counterparty host is; null when the route has none. */
  counterparty: ValueSource | null;
  /** Amount in minor units and its currency; null when the route moves no money. */
  amount: { value: ValueSource; currency: ValueSource } | null;
  /** The payee IBAN, for mandates that list payee accounts. */
  account?: ValueSource;
  /** Overrides the service-wide bound on status list age for this route, in seconds. */
  maxStatusAgeSeconds?: number;
}

export interface IssuerConfig {
  iss: string;
  jwk: JWK;
  withoutStatusList?: boolean;
}

export type StoreKind = 'memory' | 'postgres' | 'redis';

/** Copies of status lists to read when the original server does not answer (see `mirroredStatusFetcher`). */
export interface StatusMirrorsConfig {
  /** Original status list URI to its mirror URLs, in the order to try them. */
  lists: Record<string, string[]>;
  original: NonNullable<MirroredStatusFetcherOptions['original']>;
  maxCopyAgeSeconds: NonNullable<MirroredStatusFetcherOptions['maxCopyAgeSeconds']>;
}

export interface ServiceConfig {
  listen: { host: string; port: number };
  /** Health checks and metrics, on their own port so they are not exposed with the API. */
  admin: { host: string; port: number };
  /** The protected API that allowed requests are forwarded to. */
  upstream: string;
  /** The audience the agent's invocations name: the public origin of this API. */
  audience: string;
  trust: { issuers: IssuerConfig[]; anchorsPem: string[]; pidProvidersWithoutStatus: string[] };
  acceptedRootAudiences: string[];
  pidStatus: 'check' | 'skip';
  strict: boolean;
  requireIdempotency: boolean;
  /** Refuse the same payment twice within this many seconds (DUPLICATE_SUSPECTED); 0 turns it off. */
  duplicateWindowSeconds: number;
  /** Revocation check of PID provider certificates (x5c trust): hard-fail, soft-fail or off. */
  certificateRevocation: 'hard-fail' | 'soft-fail' | 'off';
  /** Refuse to start when assertProductionConfig finds a problem. Default true unless stores are memory. */
  production: boolean;
  stores: { kind: StoreKind; url?: string; prefix?: string; singleInstance: boolean };
  unmatched: 'deny' | 'pass';
  /** Ledger sweep interval in seconds (Postgres and Redis); 0 turns it off. */
  sweepSeconds: number;
  /** Mirrors of status lists; absent when every list is read from its original server only. */
  statusMirrors?: StatusMirrorsConfig;
  routes: RouteConfig[];
  /**
   * Decision receipts (experimental): the service signs each decision with this key and returns it in
   * `Plenipo-Receipt`. `privateJwk` is a P-256 private JWK, from the environment or a file; a KMS or PKCS#11
   * key is passed in code as `ServiceOptions.receiptSigner` instead.
   */
  receipts?: { verifierId: string; privateJwk?: JWK; deny: boolean; denyPerMinute: number; counterparty: 'salted-hash' | 'value'; principalSecret?: string };
}

export class ConfigError extends Error {}

type Obj = Record<string, unknown>;

function isObj(x: unknown): x is Obj {
  return typeof x === 'object' && x !== null && !Array.isArray(x);
}

function only(o: Obj, where: string, allowed: string[]): void {
  const extra = Object.keys(o).filter((k) => !allowed.includes(k));
  if (extra.length) throw new ConfigError(`${where}: unknown member ${extra.join(', ')}`);
}

function str(o: Obj, key: string, where: string, fallback?: string): string {
  const v = o[key] ?? fallback;
  if (typeof v !== 'string' || v.length === 0) throw new ConfigError(`${where}.${key} must be a non-empty string`);
  return v;
}

function port(o: Obj, key: string, where: string, fallback: number): number {
  const v = o[key] ?? fallback;
  if (!Number.isInteger(v) || (v as number) < 0 || (v as number) > 65535) throw new ConfigError(`${where}.${key} must be a port number`);
  return v as number;
}

function bool(o: Obj, key: string, where: string, fallback: boolean): boolean {
  const v = o[key] ?? fallback;
  if (typeof v !== 'boolean') throw new ConfigError(`${where}.${key} must be true or false`);
  return v;
}

function strings(o: Obj, key: string, where: string): string[] {
  const v = o[key] ?? [];
  if (!Array.isArray(v) || !v.every((s) => typeof s === 'string' && s.length > 0)) throw new ConfigError(`${where}.${key} must be an array of strings`);
  return v as string[];
}

function httpUrl(value: string, where: string): string {
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    throw new ConfigError(`${where} is not a URL`);
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new ConfigError(`${where} must be an http(s) URL`);
  return value.replace(/\/+$/, '');
}

/** `env:NAME` reads the variable NAME, so that secrets stay out of the file. */
function secret(value: unknown, where: string, env: NodeJS.ProcessEnv): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || value.length === 0) throw new ConfigError(`${where} must be a string`);
  if (!value.startsWith('env:')) return value;
  const name = value.slice(4);
  const v = env[name];
  if (!v) throw new ConfigError(`${where} names the environment variable ${name}, which is not set`);
  return v;
}

const SOURCES = ['json', 'param', 'query', 'header', 'const'] as const;

function source(x: unknown, where: string): ValueSource {
  if (!isObj(x) || Object.keys(x).length !== 1 || !SOURCES.includes(Object.keys(x)[0] as (typeof SOURCES)[number])) {
    throw new ConfigError(`${where} must be one of { json }, { param }, { query }, { header }, { const }`);
  }
  const [kind, v] = Object.entries(x)[0];
  if (kind === 'const') {
    if (typeof v !== 'string' && !(typeof v === 'number' && Number.isSafeInteger(v))) throw new ConfigError(`${where}.const must be a string or an integer`);
  } else if (typeof v !== 'string' || v.length === 0) {
    throw new ConfigError(`${where}.${kind} must be a non-empty string`);
  } else if (kind === 'json' && v !== '' && !v.startsWith('/')) {
    throw new ConfigError(`${where}.json must be a JSON pointer such as /amount/value`);
  }
  return x as ValueSource;
}

function route(x: unknown, i: number): RouteConfig {
  const where = `routes[${i}]`;
  if (!isObj(x)) throw new ConfigError(`${where} must be an object`);
  only(x, where, ['method', 'path', 'action', 'counterparty', 'amount', 'account', 'maxStatusAgeSeconds']);
  const method = str(x, 'method', where).toUpperCase();
  if (!/^[A-Z]+$/.test(method)) throw new ConfigError(`${where}.method is not an HTTP method`);
  const path = str(x, 'path', where);
  if (!path.startsWith('/')) throw new ConfigError(`${where}.path must start with /`);
  const action = str(x, 'action', where);
  if (!/^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(action)) throw new ConfigError(`${where}.action must be a concrete action such as payments.transfer`);
  // Both must be stated: forgetting the payee or the amount of a money route would let it move money unchecked.
  if (!('counterparty' in x)) throw new ConfigError(`${where}.counterparty must be given (null when the route has none)`);
  if (!('amount' in x)) throw new ConfigError(`${where}.amount must be given (null when the route moves no money)`);
  const counterparty = x.counterparty === null ? null : source(x.counterparty, `${where}.counterparty`);
  let amount: RouteConfig['amount'] = null;
  if (x.amount !== null) {
    if (!isObj(x.amount)) throw new ConfigError(`${where}.amount must be { value, currency } or null`);
    only(x.amount, `${where}.amount`, ['value', 'currency']);
    amount = { value: source(x.amount.value, `${where}.amount.value`), currency: source(x.amount.currency, `${where}.amount.currency`) };
  }
  const r: RouteConfig = { method, path, action, counterparty, amount };
  if (x.account !== undefined) r.account = source(x.account, `${where}.account`);
  if (x.maxStatusAgeSeconds !== undefined) {
    if (!Number.isSafeInteger(x.maxStatusAgeSeconds) || (x.maxStatusAgeSeconds as number) < 0) throw new ConfigError(`${where}.maxStatusAgeSeconds must be a non-negative integer`);
    r.maxStatusAgeSeconds = x.maxStatusAgeSeconds as number;
  }
  return r;
}

function issuer(x: unknown, i: number): IssuerConfig {
  const where = `trust.issuers[${i}]`;
  if (!isObj(x)) throw new ConfigError(`${where} must be an object`);
  only(x, where, ['iss', 'jwk', 'withoutStatusList']);
  // Kept exactly as written: the verifier compares it with the PID's iss, trailing slash included.
  const iss = str(x, 'iss', where);
  httpUrl(iss, `${where}.iss`);
  if (!isObj(x.jwk) || typeof x.jwk.kty !== 'string') throw new ConfigError(`${where}.jwk must be a public JWK`);
  if ('d' in x.jwk) throw new ConfigError(`${where}.jwk must not contain a private key`);
  return { iss, jwk: x.jwk as JWK, ...(x.withoutStatusList === true ? { withoutStatusList: true } : {}) };
}

function statusMirrors(x: unknown): StatusMirrorsConfig {
  const where = 'statusMirrors';
  if (!isObj(x)) throw new ConfigError(`${where} must be an object`);
  only(x, where, ['lists', 'original', 'maxCopyAgeSeconds']);
  if (!isObj(x.lists) || Object.keys(x.lists).length === 0) throw new ConfigError(`${where}.lists must map at least one status list URI to its mirrors`);
  const lists: Record<string, string[]> = {};
  for (const [uri, mirrors] of Object.entries(x.lists)) {
    if (!Array.isArray(mirrors) || mirrors.length === 0 || !mirrors.every((m) => typeof m === 'string' && m.length > 0)) {
      throw new ConfigError(`${where}.lists["${uri}"] must be a non-empty array of URLs`);
    }
    lists[uri] = [...mirrors];
  }
  const original = (x.original ?? 'first') as StatusMirrorsConfig['original'];
  const maxCopyAgeSeconds = (x.maxCopyAgeSeconds ?? 'request') as StatusMirrorsConfig['maxCopyAgeSeconds'];
  // The library checks https, the original's position and the copy age when the fetcher is built: fail at start-up.
  try {
    mirroredStatusFetcher({ mirrors: lists, original, maxCopyAgeSeconds });
  } catch (e) {
    throw new ConfigError(`${where}: ${(e as Error).message}`);
  }
  for (const [uri, mirrors] of Object.entries(lists)) {
    const sources = new Set(original === 'never' ? mirrors : [uri, ...mirrors]).size;
    if (sources > MAX_STATUS_SOURCES) throw new ConfigError(`${where}.lists["${uri}"] gives more than ${MAX_STATUS_SOURCES} sources`);
  }
  return { lists, original, maxCopyAgeSeconds };
}

function pemBlocks(text: string, where: string): string[] {
  const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  if (blocks.length === 0) throw new ConfigError(`${where} holds no PEM certificate`);
  return blocks;
}

export function parseConfig(raw: unknown, env: NodeJS.ProcessEnv = process.env, readFile: (path: string) => string = (p) => readFileSync(p, 'utf8')): ServiceConfig {
  if (!isObj(raw)) throw new ConfigError('the configuration must be a JSON object');
  only(raw, 'config', [
    'listen', 'admin', 'upstream', 'audience', 'trust', 'acceptedRootAudiences', 'pidStatus', 'strict',
    'requireIdempotency', 'duplicateWindowSeconds', 'certificateRevocation', 'production', 'stores', 'unmatched',
    'sweepSeconds', 'statusMirrors', 'routes', 'receipts',
  ]);
  const listen = isObj(raw.listen) ? raw.listen : {};
  const admin = isObj(raw.admin) ? raw.admin : {};
  const trust = isObj(raw.trust) ? raw.trust : {};
  only(trust, 'trust', ['issuers', 'anchorsFile', 'pidProvidersWithoutStatus']);
  const stores = isObj(raw.stores) ? raw.stores : {};
  only(stores, 'stores', ['kind', 'url', 'prefix', 'singleInstance']);

  const issuers = Array.isArray(trust.issuers) ? trust.issuers.map(issuer) : [];
  if (trust.issuers !== undefined && !Array.isArray(trust.issuers)) throw new ConfigError('trust.issuers must be an array');
  const anchorsPem = typeof trust.anchorsFile === 'string' ? pemBlocks(readFile(trust.anchorsFile), 'trust.anchorsFile') : [];
  if (issuers.length === 0 && anchorsPem.length === 0) throw new ConfigError('trust needs issuers or anchorsFile: no PID provider would be trusted');

  const kind = (stores.kind ?? 'memory') as StoreKind;
  if (!['memory', 'postgres', 'redis'].includes(kind)) throw new ConfigError('stores.kind must be memory, postgres or redis');
  const url = secret(stores.url ?? (kind === 'memory' ? undefined : 'env:PLENIPO_STORE_URL'), 'stores.url', env);
  if (kind !== 'memory' && !url) throw new ConfigError(`stores.url is required for ${kind}`);
  const prefix = stores.prefix === undefined ? undefined : str(stores, 'prefix', 'stores');

  if (!Array.isArray(raw.routes) || raw.routes.length === 0) throw new ConfigError('routes must list at least one route');
  const routes = raw.routes.map(route);

  const pidStatus = (raw.pidStatus ?? 'check') as string;
  if (pidStatus !== 'check' && pidStatus !== 'skip') throw new ConfigError('pidStatus must be check or skip');
  const unmatched = (raw.unmatched ?? 'deny') as string;
  if (unmatched !== 'deny' && unmatched !== 'pass') throw new ConfigError('unmatched must be deny or pass');
  const duplicateWindowSeconds = raw.duplicateWindowSeconds ?? 86400;
  if (!Number.isSafeInteger(duplicateWindowSeconds) || (duplicateWindowSeconds as number) < 0) throw new ConfigError('duplicateWindowSeconds must be a non-negative integer');
  const certificateRevocation = (raw.certificateRevocation ?? 'hard-fail') as string;
  if (!['hard-fail', 'soft-fail', 'off'].includes(certificateRevocation)) throw new ConfigError('certificateRevocation must be hard-fail, soft-fail or off');
  const sweepSeconds = raw.sweepSeconds ?? 60;
  if (!Number.isSafeInteger(sweepSeconds) || (sweepSeconds as number) < 0) throw new ConfigError('sweepSeconds must be a non-negative integer');

  return {
    listen: { host: typeof listen.host === 'string' ? listen.host : '0.0.0.0', port: port(listen, 'port', 'listen', 8080) },
    admin: { host: typeof admin.host === 'string' ? admin.host : '0.0.0.0', port: port(admin, 'port', 'admin', 9090) },
    upstream: httpUrl(str(raw, 'upstream', 'config'), 'upstream'),
    audience: str(raw, 'audience', 'config'),
    trust: { issuers, anchorsPem, pidProvidersWithoutStatus: strings(trust, 'pidProvidersWithoutStatus', 'trust') },
    acceptedRootAudiences: strings(raw, 'acceptedRootAudiences', 'config'),
    pidStatus,
    strict: bool(raw, 'strict', 'config', true),
    requireIdempotency: bool(raw, 'requireIdempotency', 'config', false),
    duplicateWindowSeconds: duplicateWindowSeconds as number,
    certificateRevocation: certificateRevocation as ServiceConfig['certificateRevocation'],
    production: bool(raw, 'production', 'config', kind !== 'memory'),
    stores: { kind, ...(url ? { url } : {}), ...(prefix ? { prefix } : {}), singleInstance: bool(stores, 'singleInstance', 'stores', false) },
    unmatched,
    sweepSeconds: sweepSeconds as number,
    ...(raw.statusMirrors !== undefined ? { statusMirrors: statusMirrors(raw.statusMirrors) } : {}),
    routes,
    ...(raw.receipts !== undefined ? { receipts: receipts(raw.receipts, env, readFile) } : {}),
  };
}

function receipts(x: unknown, env: NodeJS.ProcessEnv, readFile: (path: string) => string): NonNullable<ServiceConfig['receipts']> {
  const where = 'receipts';
  if (!isObj(x)) throw new ConfigError(`${where} must be an object`);
  only(x, where, ['verifierId', 'key', 'keyFile', 'deny', 'denyPerMinute', 'counterparty', 'principalSecret']);
  if (x.key !== undefined && x.keyFile !== undefined) throw new ConfigError(`${where}: give key or keyFile, not both`);
  let privateJwk: JWK | undefined;
  const text = x.keyFile !== undefined ? readFile(str(x, 'keyFile', where)) : secret(x.key, `${where}.key`, env);
  if (text !== undefined) {
    try {
      privateJwk = JSON.parse(text) as JWK;
    } catch {
      throw new ConfigError(`${where}: the key must be a private JWK in JSON`);
    }
    if (!isObj(privateJwk) || privateJwk.kty !== 'EC' || privateJwk.crv !== 'P-256' || typeof privateJwk.d !== 'string') {
      throw new ConfigError(`${where}: the key must be a P-256 private JWK (kty EC, crv P-256, with d)`);
    }
  }
  const counterparty = (x.counterparty ?? 'salted-hash') as string;
  if (counterparty !== 'salted-hash' && counterparty !== 'value') throw new ConfigError(`${where}.counterparty must be salted-hash or value`);
  const denyPerMinute = x.denyPerMinute ?? 30;
  if (!Number.isSafeInteger(denyPerMinute) || (denyPerMinute as number) < 0) throw new ConfigError(`${where}.denyPerMinute must be a non-negative integer`);
  const principalSecret = secret(x.principalSecret, `${where}.principalSecret`, env);
  if (principalSecret !== undefined && Buffer.byteLength(principalSecret, 'utf8') < 16) throw new ConfigError(`${where}.principalSecret must be at least 16 bytes`);
  return {
    verifierId: str(x, 'verifierId', where),
    ...(privateJwk ? { privateJwk } : {}),
    ...(principalSecret ? { principalSecret } : {}),
    deny: bool(x, 'deny', where, true),
    denyPerMinute: denyPerMinute as number,
    counterparty,
  };
}

export function loadConfig(path: string, env: NodeJS.ProcessEnv = process.env): ServiceConfig {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (e) {
    throw new ConfigError(`cannot read ${path}: ${(e as Error).message}`);
  }
  return parseConfig(raw, env);
}
