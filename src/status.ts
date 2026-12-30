/**
 * IETF Token Status List support, for the PID and for mandates.
 * A status list token is a JWT (typ statuslist+jwt) that carries a compressed bit array;
 * a credential or mandate points to one entry with `status.status_list = { uri, idx }`.
 */
import { signCompactJwt, type SigningKey } from './signer.js';
import { decodeJwt, decodeProtectedHeader, importJWK, jwtVerify } from 'jose';
import { StatusList, verifyStatusListJwtClaims, zStatusListJwtHeader } from '@owf/token-status-list';
import { randomInt } from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { resolveSigningKeyAsync, type TrustConfig } from './trust.js';
import { base64url, canonicalize, sha256 } from './encoding.js';

export interface StatusReference {
  status_list: { uri: string; idx: number };
}

/**
 * Fetches a status list token. The default fetcher uses HTTPS only, refuses redirects, stops after
 * 5 seconds and reads at most 1 MB. A custom fetcher must keep the same guarantees.
 *
 * `maxAgeSeconds` is set when the caller needs a list no older than that (see `VerifyOptions.maxStatusAgeSeconds`):
 * the default fetcher sends it as `Cache-Control: max-age`, so HTTP caches on the way revalidate older copies.
 */
export type StatusFetcher = (uri: string, opts?: { maxAgeSeconds?: number }) => Promise<string>;

const MAX_TOKEN_BYTES = 1_000_000;

export const defaultStatusFetcher: StatusFetcher = async (uri, opts) => {
  if (new URL(uri).protocol !== 'https:') throw new Error('status lists are fetched over https only');
  const maxAge = opts?.maxAgeSeconds;
  const res = await fetch(uri, {
    headers: {
      accept: 'application/statuslist+jwt',
      // A request directive (RFC 9111): caches between here and the origin must not answer with an older copy.
      ...(typeof maxAge === 'number' && Number.isFinite(maxAge) && maxAge >= 0 ? { 'cache-control': `max-age=${Math.floor(maxAge)}` } : {}),
    },
    redirect: 'error',
    signal: AbortSignal.timeout(5_000),
  });
  if (!res.ok) throw new Error(`status list returned HTTP ${res.status}`);
  const declared = Number(res.headers.get('content-length') ?? '0');
  if (declared > MAX_TOKEN_BYTES) throw new Error('status list is too large');
  const reader = res.body?.getReader();
  if (!reader) throw new Error('status list has no body');
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_TOKEN_BYTES) {
      await reader.cancel();
      throw new Error('status list is too large');
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8').trim();
};

/** Most sources a mirrored fetcher tries for one list: each may take up to 5 s with the default fetcher. */
export const MAX_STATUS_SOURCES = 4;

export interface MirroredStatusFetcherOptions {
  /**
   * Mirror URLs for an original status list URI, in the order to try them. They come from the relying party's
   * configuration only, never from a credential, a mandate or a list. A URI without mirrors is read from its
   * original location alone.
   */
  mirrors: Readonly<Record<string, readonly string[]>> | ((uri: string) => readonly string[]);
  /** Where the original URI goes among the sources: `first` (default), `last` or `never`. */
  original?: 'first' | 'last' | 'never';
  /** Fetcher used for every source. Default `defaultStatusFetcher`; a custom one must keep its guarantees. */
  fetcher?: StatusFetcher;
  /**
   * How old a copy served by a mirror may be, measured from the `iat` it carries; the original URI is never held
   * to it. A copy older than this is skipped and the next source is tried, ending with the original when it is
   * among the sources; if no source has a list recent enough, the fetch fails and the call is denied.
   *
   * - `'request'` (default): the maximum age the caller asks for (`maxStatusAgeSeconds`), or else the list's
   *   own `ttl`; no limit when neither is set.
   * - `'ttl'`: the list's own `ttl`, or else the maximum age the caller asks for. For issuers that sign a new
   *   list rarely, whose copies would always look older than a payment bound of a few seconds.
   * - a number of seconds.
   */
  maxCopyAgeSeconds?: 'request' | 'ttl' | number;
  /** Clock in seconds, for tests. Default the system clock. */
  now?: () => number;
}

function assertHttpsUrl(url: string, what: string): void {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new Error(`${what} is not a URL`);
  }
  if (u.protocol !== 'https:') throw new Error(`${what} must use https`);
}

/**
 * The token, if it can be the list published at `uri`: a JWT of type statuslist+jwt whose `sub` is `uri`.
 * Nothing here is trusted; `checkStatus` still verifies signature, `sub`, `iat` and `exp`. It only lets the
 * fetcher move on from a source that answers with something else, such as an error page or another list.
 */
function plausibleListFor(token: string, uri: string): boolean {
  try {
    const header = decodeProtectedHeader(token) as Record<string, unknown>;
    if (header.typ !== 'statuslist+jwt' && header.typ !== 'application/statuslist+jwt') return false;
    return decodeJwt(token).sub === uri;
  } catch {
    return false;
  }
}

/**
 * Why a copy from a mirror is too old to use, or undefined when it is recent enough. Like `plausibleListFor` it
 * reads the token without trusting it: a copy that passes is then verified by `checkStatus`, signature included,
 * so a mirror that forges `iat` only gets its copy refused.
 */
function staleCopy(token: string, limit: 'request' | 'ttl' | number, requested: number | undefined, now: number): string | undefined {
  let payload: Record<string, unknown>;
  try {
    payload = decodeJwt(token) as Record<string, unknown>;
  } catch {
    return 'not a list';
  }
  const ttl = typeof payload.ttl === 'number' && Number.isFinite(payload.ttl) && payload.ttl >= 0 ? payload.ttl : undefined;
  const bound = typeof limit === 'number' ? limit : limit === 'ttl' ? (ttl ?? requested) : (requested ?? ttl);
  if (bound === undefined) return undefined;
  const iat = payload.iat;
  if (typeof iat !== 'number' || !Number.isFinite(iat)) return 'copy without iat';
  const age = now - iat;
  return age > bound ? `copy issued ${Math.round(age)} s ago, older than ${bound} s` : undefined;
}

/**
 * A fetcher that reads the same status list from several sources, in order, and returns the first answer that
 * can be the list published at the original URI. A status list token is signed and names its URI in `sub`, so a
 * copy served by a mirror is verified exactly like the original: a mirror can make a list unavailable or stale,
 * never valid when it is not. If every source fails the fetch fails, and the call is denied as before.
 *
 * A mirror bounds how long a revocation can go unnoticed only as well as it refreshes its copy: `maxAgeSeconds`
 * is forwarded to every source as `Cache-Control: max-age`, the list's own `exp` still applies, and a copy older
 * than `maxCopyAgeSeconds` (by its `iat`) is skipped in favour of the next source.
 */
export function mirroredStatusFetcher(opts: MirroredStatusFetcherOptions): StatusFetcher {
  const original = opts.original ?? 'first';
  if (original !== 'first' && original !== 'last' && original !== 'never') throw new Error('original must be first, last or never');
  const fetcher = opts.fetcher ?? defaultStatusFetcher;
  const copyLimit = opts.maxCopyAgeSeconds ?? 'request';
  if (copyLimit !== 'request' && copyLimit !== 'ttl' && !(typeof copyLimit === 'number' && Number.isFinite(copyLimit) && copyLimit >= 0)) {
    throw new Error("maxCopyAgeSeconds must be 'request', 'ttl' or a non-negative number of seconds");
  }
  const clock = opts.now ?? (() => Date.now() / 1000);
  const check = (uri: string, mirrors: readonly string[]): string[] => {
    if (!Array.isArray(mirrors)) throw new Error(`mirrors for ${uri} must be an array`);
    for (const m of mirrors) {
      if (typeof m !== 'string') throw new Error(`mirrors for ${uri} must be strings`);
      assertHttpsUrl(m, `mirror ${m}`);
    }
    return [...mirrors];
  };
  // A table is checked once, when the fetcher is built, so a bad entry fails at startup and not during a payment.
  const table =
    typeof opts.mirrors === 'function'
      ? undefined
      : new Map(Object.entries(opts.mirrors).map(([uri, mirrors]) => (assertHttpsUrl(uri, `status list ${uri}`), [uri, check(uri, mirrors)])));
  const lookup = typeof opts.mirrors === 'function' ? opts.mirrors : undefined;

  return async (uri, fetchOpts) => {
    assertHttpsUrl(uri, 'status list');
    const mirrors = table ? (table.get(uri) ?? []) : check(uri, lookup!(uri) ?? []);
    const ordered = original === 'first' ? [uri, ...mirrors] : original === 'last' ? [...mirrors, uri] : mirrors;
    const sources = [...new Set(ordered)];
    if (sources.length === 0) throw new Error(`no source for status list ${uri}`);
    if (sources.length > MAX_STATUS_SOURCES) throw new Error(`status list ${uri} has more than ${MAX_STATUS_SOURCES} sources`);
    const failures: string[] = [];
    for (const source of sources) {
      try {
        const token = await (fetchOpts ? fetcher(source, fetchOpts) : fetcher(source));
        if (typeof token !== 'string' || !plausibleListFor(token, uri)) {
          failures.push(`${httpsOrigin(source) ?? source}: not the list published at ${uri}`);
          continue;
        }
        // The original is the authority on its own list; only copies are held to an age.
        const stale = source === uri ? undefined : staleCopy(token, copyLimit, fetchOpts?.maxAgeSeconds, Math.floor(clock()));
        if (stale === undefined) return token;
        failures.push(`${httpsOrigin(source) ?? source}: ${stale}`);
      } catch (e) {
        failures.push(`${httpsOrigin(source) ?? source}: ${(e as Error)?.message ?? String(e)}`);
      }
    }
    throw new Error(`status list unavailable from ${sources.length} source(s): ${failures.join('; ')}`);
  };
}

/**
 * Default `ttl` of the status lists this library publishes, in seconds. Verifiers and HTTP caches may keep a
 * list that long, so it is how long a revocation can go unnoticed; it matches the default `StatusListCache`.
 */
export const DEFAULT_STATUS_TTL_SECONDS = 60;

export const STATUS_VALID = 0;
export const STATUS_INVALID = 1;
export const STATUS_SUSPENDED = 2;

export interface StatusCheckOptions {
  /** Who may sign the status list token. */
  trust: TrustConfig;
  /**
   * The identity the signer must have, taken from the verifier's context, never from the token: the PID
   * `iss` for PID status, the status list origin for mandates. With `trustedIssuers` it selects the key;
   * with x5c the leaf certificate must name it.
   */
  signer: string;
  /**
   * Further identities accepted for the signer, tried after `signer`: a status list service that serves
   * lists signed by their issuers (see `TrustConfig.statusSigners`). Never taken from the token.
   */
  alsoSigners?: string[];
  /** Origins the list may be fetched from. A URI outside them is refused before any network access. */
  allowedOrigins: string[];
  fetcher?: StatusFetcher;
  /** Current time in seconds. */
  now: number;
  /** Optional cache shared across verifications. */
  cache?: StatusListCache;
  /**
   * When set, a cached list obtained more than this many seconds ago is not used, and the fetcher is asked
   * for a copy no older than that. `0` always fetches.
   */
  maxAgeSeconds?: number;
  /**
   * When set, a list fetched now whose `iat` is more than this many seconds before `now` is refused as
   * unavailable: an HTTP cache or a CDN that ignored `Cache-Control` served an old copy, and its age would
   * otherwise start again at the fetch. Meant for lists the service signs itself and re-signs often, with a bound
   * no shorter than how long it reuses a signed token; not for lists an issuer signs rarely. With `maxAgeSeconds` and no `maxSignedAgeSeconds`, the fetch age alone
   * counts, as before.
   */
  maxSignedAgeSeconds?: number;
  /**
   * Largest status list accepted once inflated, in bytes. Default `DEFAULT_MAX_STATUS_LIST_BYTES` (1 MiB:
   * 4 194 304 entries at 2 bits, 8 388 608 at 1 bit). A token is at most 1 MB, but DEFLATE compresses a
   * list of zeros about a thousand times, so the inflated size needs its own bound.
   */
  maxListBytes?: number;
}

/** Default bound on an inflated status list: 1 MiB. */
export const DEFAULT_MAX_STATUS_LIST_BYTES = 1024 * 1024;

/** A status list as the verifier keeps it: the inflated bytes, never an array of entries. */
export interface DecodedStatusList {
  bits: 1 | 2 | 4 | 8;
  bytes: Uint8Array;
}

/**
 * Decodes `status_list` of a verified token: strict base64url, ZLIB inflate bounded by `maxBytes`, and a
 * `bits` value the draft allows. Inflation stops as soon as the bound is reached.
 */
export function decodeStatusList(statusList: unknown, maxBytes = DEFAULT_MAX_STATUS_LIST_BYTES): DecodedStatusList {
  if (typeof statusList !== 'object' || statusList === null) throw new Error('status list token has no status_list');
  const sl = statusList as Record<string, unknown>;
  const bits = sl.bits;
  if (bits !== 1 && bits !== 2 && bits !== 4 && bits !== 8) throw new Error('status_list.bits must be 1, 2, 4 or 8');
  const lst = sl.lst;
  if (typeof lst !== 'string' || lst.length === 0 || lst.length > MAX_TOKEN_BYTES || !/^[A-Za-z0-9_-]+$/.test(lst)) {
    throw new Error('status_list.lst must be base64url');
  }
  let bytes: Buffer;
  try {
    bytes = inflateSync(Buffer.from(lst, 'base64url'), { maxOutputLength: maxBytes });
  } catch {
    throw new Error(`status list cannot be inflated within ${maxBytes} bytes`);
  }
  if (bytes.length === 0) throw new Error('status list is empty');
  return { bits, bytes: new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.length) };
}

/**
 * Reads entry `idx`. Per the IETF Token Status List draft, entry i occupies `bits` bits starting at bit
 * (i * bits) mod 8 of byte floor(i * bits / 8), counting from the least significant bit.
 */
export function readStatus(list: DecodedStatusList, idx: number): number {
  const total = (list.bytes.length * 8) / list.bits;
  if (!Number.isSafeInteger(idx) || idx < 0 || idx >= total) throw new Error(`status index ${idx} is outside the list`);
  const bit = idx * list.bits;
  return (list.bytes[Math.floor(bit / 8)] >> (bit % 8)) & ((1 << list.bits) - 1);
}

/**
 * Caches verified status lists for a short time, to avoid a fetch on every invocation.
 * Entries are keyed by URI and by the signer identity and trust they were verified under, so a list
 * accepted under one trust configuration is never served to a check that requires another.
 */
export class StatusListCache {
  private readonly entries = new Map<string, { list: DecodedStatusList; until: number; fetchedAt?: number }>();
  constructor(private readonly maxAgeSeconds = 60) {}
  /**
   * The cached list, unless it expired or, with `maxAgeSeconds`, was obtained more than that many seconds
   * before `now`. This is what bounds how long a revocation can go unnoticed.
   */
  get(key: string, now: number, maxAgeSeconds?: number): DecodedStatusList | undefined {
    const e = this.entries.get(key);
    if (!e || e.until <= now) return undefined;
    // `0` means "obtained for this check": never served from the cache, whatever the clock resolution.
    if (maxAgeSeconds !== undefined && (maxAgeSeconds === 0 || e.fetchedAt === undefined || now - e.fetchedAt > maxAgeSeconds)) return undefined;
    return e.list;
  }
  set(key: string, list: DecodedStatusList, until: number, fetchedAt?: number): void {
    this.entries.set(key, { list, until, ...(fetchedAt !== undefined ? { fetchedAt } : {}) });
  }
  get maxAge(): number {
    return this.maxAgeSeconds;
  }
}

/** Content fingerprint of a trust configuration, so equal configurations share cache entries. */
function trustId(t: TrustConfig): string {
  return sha256(
    canonicalize({
      i: (t.trustedIssuers ?? []).map((x) => ({ iss: x.iss, jwk: x.jwk })),
      a: t.trustAnchors ?? [],
      p: t.requiredPolicyOids ?? [],
      e: t.requiredEkus ?? [],
      // A list accepted without a revocation check must not be served to a check that requires one.
      ...(t.certificateRevocation && t.certificateRevocation.policy !== 'off' ? { r: t.certificateRevocation.policy } : {}),
    }),
  );
}

/** The origin of an https URL, or undefined. */
export function httpsOrigin(uri: string): string | undefined {
  try {
    const u = new URL(uri);
    return u.protocol === 'https:' ? u.origin : undefined;
  } catch {
    return undefined;
  }
}

export function isStatusReference(x: unknown): x is StatusReference {
  if (typeof x !== 'object' || x === null) return false;
  const sl = (x as Record<string, unknown>).status_list as Record<string, unknown> | undefined;
  if (typeof sl !== 'object' || sl === null) return false;
  if (typeof sl.uri !== 'string' || sl.uri.length > 2048 || !Number.isSafeInteger(sl.idx) || (sl.idx as number) < 0) return false;
  return httpsOrigin(sl.uri) !== undefined;
}

/**
 * Fetches, verifies and reads one status. Throws when the URI is not allowed or the token cannot be
 * trusted or read; callers must treat a throw as "not valid".
 */
/**
 * The status list could not be obtained (network error, HTTP error, size limit). Distinct from a list that
 * was obtained and failed verification, or sits on an origin that is not allowed: verifiers deny that with
 * STATUS_UNTRUSTED, an outage with STATUS_UNAVAILABLE, and only a verified entry that is not 0 as revoked.
 */
export class StatusUnavailableError extends Error {}

/** The signing key under `signer`, or else under the first of `alsoSigners` the certificate names. */
async function resolveStatusSigner(header: Record<string, unknown>, opts: StatusCheckOptions) {
  const names = [opts.signer, ...(opts.alsoSigners ?? []).filter((n) => n !== opts.signer)];
  let firstError: unknown;
  for (const name of names) {
    try {
      return await resolveSigningKeyAsync(header, name, opts.trust, opts.now);
    } catch (e) {
      firstError ??= e;
    }
  }
  throw firstError;
}

export async function checkStatus(ref: StatusReference, opts: StatusCheckOptions): Promise<number> {
  const { uri, idx } = ref.status_list;
  const origin = httpsOrigin(uri);
  if (!origin || !opts.allowedOrigins.includes(origin)) {
    // Name what was refused: without it a deployment cannot tell which origin to allow.
    let shown = '(not a URI)';
    try {
      const u = new URL(uri);
      shown = `${u.protocol}//${u.host}`;
    } catch {
      // keep the placeholder
    }
    throw new Error(`status list origin ${shown} is not allowed`);
  }
  const maxBytes = opts.maxListBytes ?? DEFAULT_MAX_STATUS_LIST_BYTES;
  // The bound is part of the key: a list accepted under a larger bound is not served to a stricter check.
  const key = JSON.stringify([trustId(opts.trust), opts.signer, opts.alsoSigners ?? [], uri, maxBytes]);
  const maxAge = opts.maxAgeSeconds;
  if (maxAge !== undefined && (typeof maxAge !== 'number' || !Number.isFinite(maxAge) || maxAge < 0)) {
    throw new Error('maxAgeSeconds must be a non-negative number');
  }
  const maxSigned = opts.maxSignedAgeSeconds;
  if (maxSigned !== undefined && (typeof maxSigned !== 'number' || !Number.isFinite(maxSigned) || maxSigned < 0)) {
    throw new Error('maxSignedAgeSeconds must be a non-negative number');
  }
  let list = opts.cache?.get(key, opts.now, maxAge);
  if (!list) {
    let token: string;
    try {
      const fetcher = opts.fetcher ?? defaultStatusFetcher;
      token = await (maxAge !== undefined ? fetcher(uri, { maxAgeSeconds: maxAge }) : fetcher(uri));
    } catch (e) {
      throw new StatusUnavailableError((e as Error)?.message ?? String(e));
    }
    const header = decodeProtectedHeader(token) as Record<string, unknown>;
    // typ must be statuslist+jwt (or application/statuslist+jwt): a JWT signed for another purpose is not a list.
    zStatusListJwtHeader.parse(header);
    if (header.alg !== 'ES256') throw new Error('status list token must use ES256');
    const signingKey = await resolveStatusSigner(header, opts);
    const { payload } = await jwtVerify(token, await importJWK(signingKey.jwk, 'ES256'), {
      algorithms: ['ES256'],
      currentDate: new Date(opts.now * 1000),
    });
    // sub must equal the uri; sub, iat and exp are required; exp, nbf and iat are checked with 30 s of skew.
    verifyStatusListJwtClaims(payload as any, { uri, now: new Date(opts.now * 1000), requiredClaims: ['sub', 'iat', 'exp'] });
    if (maxSigned !== undefined && opts.now - Number(payload.iat) > maxSigned) {
      // Not cached: the next call fetches again and may get a fresh list.
      throw new StatusUnavailableError(`status list signed ${opts.now - Number(payload.iat)} s ago, more than the ${maxSigned} s accepted`);
    }
    list = decodeStatusList((payload as Record<string, unknown>).status_list, maxBytes);
    if (opts.cache) {
      const ttl = typeof payload.ttl === 'number' && payload.ttl >= 0 ? payload.ttl : opts.cache.maxAge;
      const until = Math.min(opts.now + opts.cache.maxAge, opts.now + ttl, Number(payload.exp));
      opts.cache.set(key, list, until, opts.now);
    }
  }
  return readStatus(list, idx);
}

/**
 * Publishes a status list for mandates. The agent platform that creates mandates allocates an index for
 * each one, flips it to revoke, and serves `token()` at `uri`.
 * Indexes are allocated at random, so the position of an entry says nothing about when it was created.
 */
export class StatusListPublisher {
  private readonly list: StatusList;
  private readonly used = new Set<number>();
  constructor(
    private readonly opts: {
      uri: string;
      signingKey: SigningKey;
      /** Number of entries. Default 16384: a larger list hides individual entries in the crowd. */
      size?: number;
      /** Issuer claim, matched against `trustedIssuers` when verifiers do not use x5c. */
      iss?: string;
      /** Certificate chain, leaf first, base64 DER. */
      x5c?: string[];
      /** Token lifetime in seconds. Default 1 hour. */
      lifetimeSeconds?: number;
      /** Hint for verifier and HTTP caches, in seconds: how long a revocation may go unnoticed. Default 60. */
      ttlSeconds?: number;
    },
  ) {
    // Two bits per entry: valid, invalid and suspended all need to be representable.
    this.list = new StatusList(new Array(opts.size ?? 16384).fill(0), 2);
  }

  get uri(): string {
    return this.opts.uri;
  }

  /** Reserves a free index and returns the status reference to put in a mandate. */
  allocate(): StatusReference {
    const size = this.list.totalStatuses;
    if (this.used.size >= size) throw new Error('status list is full');
    let idx: number;
    do idx = randomInt(size);
    while (this.used.has(idx));
    this.used.add(idx);
    return { status_list: { uri: this.opts.uri, idx } };
  }

  revoke(ref: StatusReference): void {
    this.list.setStatus(ref.status_list.idx, STATUS_INVALID);
  }

  suspend(ref: StatusReference): void {
    this.list.setStatus(ref.status_list.idx, STATUS_SUSPENDED);
  }

  reinstate(ref: StatusReference): void {
    this.list.setStatus(ref.status_list.idx, STATUS_VALID);
  }

  /** Current status of an entry. Throws for an index outside the list. */
  getStatus(idx: number): number {
    return this.list.getStatus(idx);
  }

  /** Whether `allocate` handed out this index. */
  isAllocated(idx: number): boolean {
    return this.used.has(idx);
  }

  /** Signs the current list as a status list token. */
  async token(now = Math.floor(Date.now() / 1000)): Promise<string> {
    const header = { alg: 'ES256', typ: 'statuslist+jwt', ...(this.opts.x5c ? { x5c: this.opts.x5c } : {}) };
    const payload = {
      sub: this.opts.uri,
      iat: now,
      exp: now + (this.opts.lifetimeSeconds ?? 3600),
      ttl: this.opts.ttlSeconds ?? DEFAULT_STATUS_TTL_SECONDS,
      ...(this.opts.iss ? { iss: this.opts.iss } : {}),
      status_list: { bits: this.list.getBitsPerStatus(), lst: base64url(this.list.compressStatusListToBytes()) },
    };
    return signCompactJwt(payload as Record<string, unknown>, header as { alg: string }, this.opts.signingKey);
  }
}
