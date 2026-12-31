/**
 * Catalogs of delegable permissions and customer profiles (profile 0.3 draft, spec section 2.5).
 *
 * A relying party, typically a bank, publishes in a signed and versioned document the operations an agent may
 * receive and, for each customer profile, which of them and within which caps. A root mandate names the exact
 * catalog version and the profile it was built under (`catalog: { uri, hash, profile }`), and the verifier
 * checks the mandate against that profile. Catalogs are loaded and verified ahead of time: the verifier never
 * fetches one while it decides a call.
 */
import { compactVerify, decodeProtectedHeader, importJWK, type JWK } from 'jose';
import { signCompactJwt, type SigningKey } from './signer.js';
import { sha256 } from './encoding.js';
import { anyActionCovers, hostCovers, largestPayment, PERIOD_LIMITS } from './scope.js';
export { catalogReferenceProblems } from './scope.js';
import type { CatalogReference, Limits, Mandate } from './types.js';

/** `typ` of a signed catalog. */
export const CATALOG_TYP = 'plenipo-catalog+jwt';
/** Largest signed catalog accepted, checked before any parsing. */
export const MAX_CATALOG_LENGTH = 256 * 1024;
/** Most entries and most profiles in one catalog. */
export const MAX_CATALOG_ENTRIES = 500;
export const MAX_CATALOG_PROFILES = 200;

const ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const ACTION_RE = /^(\*|[a-z0-9_-]+(\.[a-z0-9_-]+)*(\.\*)?)$/;
const HOST_RE = /^(\*\.)?([a-z0-9-]+\.)*[a-z0-9-]+$/;
const LANG_RE = /^[a-z]{2,3}(-[A-Z]{2})?$/;
const CURRENCY_RE = /^[A-Z]{3}$/;
const MAX_LABEL_LENGTH = 200;
const MAX_URI_LENGTH = 2048;

/** Words shown for an entry or a profile, by language tag (`it`, `en`, `de-CH`). At least one. */
export type CatalogLabel = Record<string, string>;

/** One operation the relying party lets an agent receive. */
export interface CatalogEntry {
  /** Stable identifier within the catalog. */
  id: string;
  /** The Plenipo action this entry grants, as a mandate lists it. A pattern (`x.*`) covers the actions below it. */
  action: string;
  label: CatalogLabel;
  /** The operation moves money. Informational: the verifier relies on what the relying party declares per call. */
  moves_money: boolean;
  /** API endpoints the entry gives access to, as the relying party names them (`POST /v1/payments`). Informational. */
  endpoints?: string[];
  /**
   * The entry as an OAuth Rich Authorization Request `authorization_details` object (RFC 9396), with at least a
   * `type`. A bridge to the relying party's authorization server starts from it.
   */
  rar?: Record<string, unknown> & { type: string };
  /**
   * `"always"`: every call of an action this entry covers needs a wallet confirmation of that call, whatever its
   * amount, for actions that cannot be undone (adding a payee, changing an IBAN, closing an account). Belongs to
   * the entry, not to a profile: irreversibility is a property of the action. A verifier that holds a catalog
   * with such an entry asks for it under every root, including roots that name no catalog. Verifiers before 0.19
   * refuse a catalog that uses this member.
   */
  confirm?: 'always';
}

/** Caps of a profile, in minor units of `currency`. Each one present binds every mandate under the profile. */
export interface ProfileLimits {
  currency: string;
  per_operation?: number;
  total?: number;
  per_day?: number;
  per_week?: number;
  per_month?: number;
  max_operations?: number;
  /** Mandates under the profile must ask for a wallet confirmation at or below this amount. */
  confirm_above?: number;
}

/** A customer profile: the entries its customers may delegate, and the caps they may delegate them within. */
export interface CatalogProfile {
  id: string;
  label: CatalogLabel;
  /** Ids of the entries of this catalog that the profile allows. Non-empty. */
  entries: string[];
  /** When present, a mandate under the profile must restrict payees to hosts these patterns cover. */
  counterparties?: string[];
  limits?: ProfileLimits;
  /** Longest mandate under the profile, in seconds. */
  max_lifetime_seconds?: number;
  /** Deepest delegation a mandate under the profile may allow, from 0 to 5. */
  max_delegation_depth?: number;
}

/** The signed payload of a catalog. */
export interface CatalogPayload {
  /** The relying party that publishes the catalog. */
  iss: string;
  /** The catalog URI: the same for every version, named by mandates in `catalog.uri`. */
  sub: string;
  /** Increases with every published version. */
  version: number;
  iat: number;
  /** After this time the version is no longer accepted. */
  exp?: number;
  entries: CatalogEntry[];
  profiles: CatalogProfile[];
}

/** A catalog whose signature and shape were checked by `loadCatalog`. */
export interface LoadedCatalog {
  uri: string;
  iss: string;
  version: number;
  /** hash(signed catalog): what a mandate names in `catalog.hash`. */
  hash: string;
  payload: CatalogPayload;
  /** The signed catalog, as published. */
  token: string;
}

/** Who may sign the catalog published at `uri`. */
export interface CatalogIssuer {
  uri: string;
  iss: string;
  jwk: JWK;
}

export class CatalogError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CatalogError';
  }
}

function closed(o: unknown, allowed: readonly string[], path: string, e: string[]): o is Record<string, unknown> {
  if (typeof o !== 'object' || o === null || Array.isArray(o)) {
    e.push(`${path} must be an object`);
    return false;
  }
  for (const k of Object.keys(o)) if (!allowed.includes(k)) e.push(`unknown member ${path}.${k}`);
  return true;
}

function shownText(v: unknown): boolean {
  return typeof v === 'string' && v.length > 0 && v.length <= MAX_LABEL_LENGTH && !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(v) && !/^\s|\s$|\s\s/u.test(v);
}

function checkLabel(l: unknown, path: string, e: string[]) {
  if (typeof l !== 'object' || l === null || Array.isArray(l) || Object.keys(l).length === 0) {
    e.push(`${path} must map at least one language tag to a text`);
    return;
  }
  for (const [lang, text] of Object.entries(l)) {
    if (!LANG_RE.test(lang)) e.push(`${path} has an invalid language tag ${lang}`);
    if (!shownText(text)) e.push(`${path}.${lang} must be 1 to ${MAX_LABEL_LENGTH} characters, without control or format characters or stray spaces`);
  }
}

function isAmount(v: unknown): boolean {
  return Number.isSafeInteger(v) && (v as number) >= 0;
}

function httpsUri(v: unknown): boolean {
  if (typeof v !== 'string' || v.length > MAX_URI_LENGTH) return false;
  try {
    const u = new URL(v);
    return u.protocol === 'https:' && u.href === v && !u.username && !u.password && !u.hash;
  } catch {
    return false;
  }
}

/** Problems with the shape of a catalog payload; empty means it is well formed. */
export function catalogProblems(p: unknown): string[] {
  const e: string[] = [];
  if (!closed(p, ['iss', 'sub', 'version', 'iat', 'exp', 'entries', 'profiles'], 'catalog', e)) return e;
  if (typeof p.iss !== 'string' || p.iss.length === 0) e.push('catalog.iss must be a string');
  if (!httpsUri(p.sub)) e.push('catalog.sub must be an https URI without fragment or credentials');
  if (!Number.isSafeInteger(p.version) || (p.version as number) < 1) e.push('catalog.version must be a positive integer');
  if (!Number.isSafeInteger(p.iat)) e.push('catalog.iat must be an integer');
  if (p.exp !== undefined && (!Number.isSafeInteger(p.exp) || (p.exp as number) <= (p.iat as number))) e.push('catalog.exp must be an integer after iat');

  const ids = new Set<string>();
  if (!Array.isArray(p.entries) || p.entries.length === 0 || p.entries.length > MAX_CATALOG_ENTRIES) {
    e.push(`catalog.entries must hold 1 to ${MAX_CATALOG_ENTRIES} entries`);
  } else {
    p.entries.forEach((x, i) => {
      const path = `catalog.entries[${i}]`;
      if (!closed(x, ['id', 'action', 'label', 'moves_money', 'endpoints', 'rar', 'confirm'], path, e)) return;
      if (typeof x.id !== 'string' || !ID_RE.test(x.id)) e.push(`${path}.id must be 1 to 64 lowercase letters, digits, _ or -`);
      else if (ids.has(x.id)) e.push(`${path}.id ${x.id} is used twice`);
      else ids.add(x.id);
      if (typeof x.action !== 'string' || !ACTION_RE.test(x.action)) e.push(`${path}.action is not an action name`);
      checkLabel(x.label, `${path}.label`, e);
      if (typeof x.moves_money !== 'boolean') e.push(`${path}.moves_money must be a boolean`);
      if (x.endpoints !== undefined && (!Array.isArray(x.endpoints) || x.endpoints.some((s) => !shownText(s)))) {
        e.push(`${path}.endpoints must be an array of short texts`);
      }
      if (x.confirm !== undefined && x.confirm !== 'always') e.push(`${path}.confirm must be "always" when present`);
      if (x.rar !== undefined) {
        const r = x.rar as Record<string, unknown> | null;
        if (typeof r !== 'object' || r === null || Array.isArray(r) || typeof r.type !== 'string' || r.type.length === 0) {
          e.push(`${path}.rar must be an object with a type`);
        }
      }
    });
  }

  const profileIds = new Set<string>();
  if (!Array.isArray(p.profiles) || p.profiles.length === 0 || p.profiles.length > MAX_CATALOG_PROFILES) {
    e.push(`catalog.profiles must hold 1 to ${MAX_CATALOG_PROFILES} profiles`);
  } else {
    p.profiles.forEach((x, i) => {
      const path = `catalog.profiles[${i}]`;
      if (!closed(x, ['id', 'label', 'entries', 'counterparties', 'limits', 'max_lifetime_seconds', 'max_delegation_depth'], path, e)) return;
      if (typeof x.id !== 'string' || !ID_RE.test(x.id)) e.push(`${path}.id must be 1 to 64 lowercase letters, digits, _ or -`);
      else if (profileIds.has(x.id)) e.push(`${path}.id ${x.id} is used twice`);
      else profileIds.add(x.id);
      checkLabel(x.label, `${path}.label`, e);
      if (!Array.isArray(x.entries) || x.entries.length === 0) e.push(`${path}.entries must name at least one entry`);
      else for (const id of x.entries) if (typeof id !== 'string' || !ids.has(id)) e.push(`${path}.entries names ${String(id)}, which is not an entry of the catalog`);
      if (x.counterparties !== undefined) {
        if (!Array.isArray(x.counterparties) || x.counterparties.length === 0) e.push(`${path}.counterparties must be a non-empty array when present`);
        else for (const c of x.counterparties) if (typeof c !== 'string' || !HOST_RE.test(c)) e.push(`${path}.counterparties holds an invalid host pattern`);
      }
      if (x.limits !== undefined) {
        const lpath = `${path}.limits`;
        const keys = ['currency', 'per_operation', 'total', ...PERIOD_LIMITS, 'max_operations', 'confirm_above'] as const;
        if (closed(x.limits, keys, lpath, e)) {
          const l = x.limits;
          if (typeof l.currency !== 'string' || !CURRENCY_RE.test(l.currency)) e.push(`${lpath}.currency must be an ISO 4217 code`);
          for (const k of keys.slice(1)) {
            if (l[k] === undefined) continue;
            if (k === 'max_operations' ? !(Number.isSafeInteger(l[k]) && (l[k] as number) >= 1) : !isAmount(l[k])) e.push(`${lpath}.${k} is not a valid limit`);
          }
          if (keys.slice(1).every((k) => l[k] === undefined)) e.push(`${lpath} needs at least one cap`);
        }
      }
      if (x.max_lifetime_seconds !== undefined && !(Number.isSafeInteger(x.max_lifetime_seconds) && (x.max_lifetime_seconds as number) > 0)) {
        e.push(`${path}.max_lifetime_seconds must be a positive integer`);
      }
      if (x.max_delegation_depth !== undefined && !(Number.isInteger(x.max_delegation_depth) && (x.max_delegation_depth as number) >= 0 && (x.max_delegation_depth as number) <= 5)) {
        e.push(`${path}.max_delegation_depth must be an integer from 0 to 5`);
      }
    });
  }
  return e;
}

/** Signs a catalog with the relying party's key (ES256). Throws on a payload that is not well formed. */
export async function signCatalog(payload: CatalogPayload, key: SigningKey, opts: { kid?: string } = {}): Promise<string> {
  const problems = catalogProblems(payload);
  if (problems.length) throw new CatalogError(`invalid catalog: ${problems.join('; ')}`);
  return signCompactJwt(payload as unknown as Record<string, unknown>, { alg: 'ES256', typ: CATALOG_TYP, ...(opts.kid ? { kid: opts.kid } : {}) }, key);
}

/**
 * Verifies a signed catalog against the issuers trusted for its URI, and returns it ready for
 * `VerifyOptions.catalogs`. Throws `CatalogError` when the signature, the issuer, the shape or the validity
 * does not hold. A relying party loads each version it accepts, typically the current one and the ones still
 * named by mandates it has not retired.
 */
export async function loadCatalog(token: string, opts: { issuers: CatalogIssuer[]; now?: number }): Promise<LoadedCatalog> {
  if (typeof token !== 'string' || token.length === 0 || token.length > MAX_CATALOG_LENGTH) {
    throw new CatalogError(`a signed catalog is a compact JWS of at most ${MAX_CATALOG_LENGTH} characters`);
  }
  let header;
  try {
    header = decodeProtectedHeader(token);
  } catch {
    throw new CatalogError('the catalog is not a compact JWS');
  }
  if (header.typ !== CATALOG_TYP || header.alg !== 'ES256') throw new CatalogError(`the catalog must be signed with ES256 and typ ${CATALOG_TYP}`);
  // Parse the payload only to find who may have signed it; nothing in it is used before the signature holds.
  let claimed: Record<string, unknown>;
  try {
    claimed = JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8'));
  } catch {
    throw new CatalogError('the catalog payload is not JSON');
  }
  const candidates = opts.issuers.filter((i) => i.uri === claimed?.sub && i.iss === claimed?.iss);
  if (candidates.length === 0) throw new CatalogError('no trusted issuer for this catalog URI and issuer');
  let payload: unknown;
  for (const c of candidates) {
    try {
      const { payload: bytes } = await compactVerify(token, await importJWK(c.jwk, 'ES256'), { algorithms: ['ES256'] });
      payload = JSON.parse(new TextDecoder().decode(bytes));
      break;
    } catch {
      // try the next key trusted for this catalog
    }
  }
  if (payload === undefined) throw new CatalogError('the catalog signature does not verify with a trusted key');
  const problems = catalogProblems(payload);
  if (problems.length) throw new CatalogError(`invalid catalog: ${problems.join('; ')}`);
  const p = payload as CatalogPayload;
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  if (p.exp !== undefined && now >= p.exp) throw new CatalogError(`catalog version ${p.version} has expired`);
  return { uri: p.sub, iss: p.iss, version: p.version, hash: sha256(token), payload: p, token };
}

/** The `catalog` member for a mandate built under `profile` of a loaded catalog. Throws if the profile is not in it. */
export function catalogReference(catalog: LoadedCatalog, profile: string): CatalogReference {
  if (!catalog.payload.profiles.some((p) => p.id === profile)) throw new CatalogError(`catalog ${catalog.uri} has no profile ${profile}`);
  return { uri: catalog.uri, hash: catalog.hash, profile };
}

/** The profile of `catalog` with this id, or undefined. */
export function findProfile(catalog: LoadedCatalog, profile: string): CatalogProfile | undefined {
  return catalog.payload.profiles.find((p) => p.id === profile);
}

/**
 * Where `mandate` goes beyond `profile` of `catalog`: actions outside the profile's entries, payees outside its
 * patterns, a cap it sets that the mandate lacks or exceeds, a longer lifetime or a deeper delegation. Empty
 * means the mandate is within the profile. A platform calls it before asking the person to approve.
 */
export function profileViolations(mandate: Mandate, catalog: LoadedCatalog, profileId: string): string[] {
  const profile = findProfile(catalog, profileId);
  if (!profile) return [`catalog ${catalog.uri} has no profile ${profileId}`];
  const v: string[] = [];
  const byId = new Map(catalog.payload.entries.map((e) => [e.id, e]));
  const actions = profile.entries.map((id) => byId.get(id)!.action);
  for (const a of mandate.actions) if (!anyActionCovers(actions, a)) v.push(`action ${a} is not in profile ${profile.id}`);
  if (profile.counterparties) {
    if (!mandate.counterparties) v.push(`profile ${profile.id} restricts payees, the mandate does not`);
    else for (const c of mandate.counterparties) if (!profile.counterparties.some((p) => hostCovers(p, c))) v.push(`payee ${c} is outside profile ${profile.id}`);
  }
  const pl = profile.limits;
  if (pl) {
    const ml: Limits | undefined = mandate.limits;
    if (!ml) v.push(`profile ${profile.id} has caps, the mandate has no limits`);
    else if (ml.currency !== pl.currency) v.push(`the mandate is in ${ml.currency}, profile ${profile.id} in ${pl.currency}`);
    else {
      // A total or a limit per period caps each payment too, as for the powers of a role.
      if (pl.per_operation !== undefined) {
        const largest = largestPayment(ml);
        if (largest > pl.per_operation) v.push(`a payment of up to ${largest === Infinity ? 'any amount' : largest} exceeds the profile's ${pl.per_operation}`);
      }
      for (const k of ['total', ...PERIOD_LIMITS, 'max_operations', 'confirm_above'] as const) {
        const cap = pl[k];
        if (cap === undefined) continue;
        const mine = ml[k];
        if (mine === undefined) v.push(`profile ${profile.id} sets limits.${k}, the mandate does not`);
        else if (mine > cap) v.push(`limits.${k} ${mine} exceeds the profile's ${cap}`);
      }
    }
  }
  if (profile.max_lifetime_seconds !== undefined && mandate.exp - mandate.nbf > profile.max_lifetime_seconds) {
    v.push(`the mandate lasts longer than the profile's ${profile.max_lifetime_seconds} seconds`);
  }
  const depth = mandate.delegation?.max_depth ?? 0;
  if (profile.max_delegation_depth !== undefined && depth > profile.max_delegation_depth) {
    v.push(`delegation depth ${depth} exceeds the profile's ${profile.max_delegation_depth}`);
  }
  return v;
}

/**
 * The OAuth `authorization_details` (RFC 9396) for the actions of a mandate under its catalog profile: for each
 * entry of the profile that a mandate action covers, the entry's `rar` object, when it has one. The bridge to an
 * authorization server adds the amounts and payees of the call it is about to make.
 */
export function authorizationDetails(mandate: Mandate, catalog: LoadedCatalog): Record<string, unknown>[] {
  const ref = mandate.catalog;
  if (!ref || ref.uri !== catalog.uri || ref.hash !== catalog.hash) return [];
  const profile = findProfile(catalog, ref.profile);
  if (!profile) return [];
  const out: Record<string, unknown>[] = [];
  for (const id of profile.entries) {
    const entry = catalog.payload.entries.find((e) => e.id === id);
    if (!entry?.rar) continue;
    if (mandate.actions.some((a) => anyActionCovers([a], entry.action) || anyActionCovers([entry.action], a))) out.push({ ...entry.rar });
  }
  return out;
}
