import type { Limits, Mandate } from './types.js';
import { MANDATE_VERSION } from './types.js';
import { mandateHash } from './encoding.js';
import { isStatusReference } from './status.js';
import { IDEMPOTENCY_KEY_RE } from './idempotency.js';

const ACTION_RE = /^(\*|[a-z0-9_-]+(\.[a-z0-9_-]+)*(\.\*)?)$/;
const CONCRETE_ACTION_RE = /^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/;
const HOST_RE = /^(\*\.)?([a-z0-9-]+\.)*[a-z0-9-]+$/;
/** A concrete, lowercase host name: letters, digits and hyphens in dot-separated labels, no wildcard. */
const CONCRETE_HOST_RE = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const CURRENCY_RE = /^[A-Z]{3}$/;
const IBAN_RE = /^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/;
/** Most payee accounts a mandate may list. */
export const MAX_ACCOUNTS = 20;
/** Longest holder name of a payee account, in UTF-16 code units. */
export const MAX_ACCOUNT_NAME_LENGTH = 140;

/**
 * An IBAN in its electronic form: uppercase, without spaces. Returns undefined for a string that is not a
 * well-formed IBAN with a valid ISO 13616 check (mod 97).
 */
export function normalizeIban(value: unknown): string | undefined {
  if (typeof value !== 'string' || value.length > 64) return undefined;
  const iban = value.replace(/ /g, '').toUpperCase();
  if (!IBAN_RE.test(iban)) return undefined;
  const moved = iban.slice(4) + iban.slice(0, 4);
  let rest = 0;
  for (const ch of moved) {
    const digits = ch >= 'A' ? String(ch.charCodeAt(0) - 55) : ch;
    for (const d of digits) rest = (rest * 10 + Number(d)) % 97;
  }
  return rest === 1 ? iban : undefined;
}
/** Upper bound on delegation depth, to keep chains short and verification cheap. */
export const MAX_DEPTH = 5;
/** Largest `limits.max_operations` accepted. */
export const MAX_OPERATIONS = 1_000_000;
/** The members of `limits` that cap spending in a calendar period, in UTC. */
export const PERIOD_LIMITS = ['per_day', 'per_week', 'per_month'] as const;
export type PeriodLimit = (typeof PERIOD_LIMITS)[number];

/**
 * The calendar period that contains `now` (seconds since the epoch), named by its first day in UTC:
 * `day:2026-12-20`, `week:2026-12-14` (weeks start on Monday), `month:2026-12`.
 */
export function periodOf(limit: PeriodLimit, now: number): string {
  const d = new Date(now * 1000);
  if (limit === 'per_month') return `month:${d.toISOString().slice(0, 7)}`;
  if (limit === 'per_week') d.setUTCDate(d.getUTCDate() - ((d.getUTCDay() + 6) % 7));
  return `${limit === 'per_week' ? 'week' : 'day'}:${d.toISOString().slice(0, 10)}`;
}

/**
 * The ledger key under which spending of one mandate in one calendar period is kept. A payment accepted just
 * before `nbf`, within the clock skew, counts in the period in which the mandate starts: otherwise a mandate
 * for one day would open the day before as well.
 */
export function periodLedgerKey(m: Mandate, limit: PeriodLimit, now: number): string {
  return `${mandateHash(m)}#${periodOf(limit, Math.max(now, m.nbf))}`;
}

/** The largest single payment the amounts of `l` allow, Infinity when none caps it: a total or a limit per period caps each payment too. */
export function largestPayment(l: Limits): number {
  return Math.min(l.per_operation ?? Infinity, l.total ?? Infinity, ...PERIOD_LIMITS.map((k) => l[k] ?? Infinity));
}

/** Maximum length of a mandate purpose, in UTF-16 code units. */
export const MAX_PURPOSE_LENGTH = 500;

/** True when `pattern` covers the concrete or wildcard action `action`. */
export function actionCovers(pattern: string, action: string): boolean {
  if (pattern === '*') return true;
  if (pattern === action) return true;
  if (pattern.endsWith('.*')) {
    const base = pattern.slice(0, -2);
    if (action === base) return true;
    return action.startsWith(base + '.');
  }
  return false;
}

/** True when `pattern` covers the host or host pattern `host`. */
export function hostCovers(pattern: string, host: string): boolean {
  const p = pattern.toLowerCase();
  const h = host.toLowerCase();
  if (p === h) return true;
  if (p.startsWith('*.')) {
    const base = p.slice(2);
    const target = h.startsWith('*.') ? h.slice(2) : h;
    return target === base || target.endsWith('.' + base);
  }
  return false;
}

export function anyActionCovers(patterns: string[], action: string): boolean {
  return patterns.some((p) => actionCovers(p, action));
}

export function counterpartyAllowed(patterns: string[] | undefined, host: string): boolean {
  if (!patterns) return true;
  return patterns.some((p) => hostCovers(p, host));
}

export interface PolicyOptions {
  /** Maximum mandate lifetime in seconds. Default 90 days. */
  maxLifetimeSeconds?: number;
}

export const DEFAULT_MAX_LIFETIME = 90 * 24 * 3600;

/** An untrusted value for an error message. `String` throws on an object whose `toString` is not a function. */
function shown(v: unknown): string {
  return typeof v === 'object' && v !== null ? (Array.isArray(v) ? 'an array' : 'an object') : String(v);
}

/** Returns a list of problems; empty means the mandate is well formed and within policy. */
export function validateMandate(m: unknown, policy: PolicyOptions = {}): string[] {
  const errors: string[] = [];
  if (typeof m !== 'object' || m === null) return ['mandate is not an object'];
  const x = m as Partial<Mandate> & Record<string, unknown>;
  if (x.v !== MANDATE_VERSION) errors.push(`unsupported version ${shown(x.v)}`);
  errors.push(...unknownMembers(x));
  if (typeof x.id !== 'string' || x.id.length < 8) errors.push('id missing or too short');
  if (!x.agent || typeof x.agent !== 'object' || typeof x.agent.jwk !== 'object' || x.agent.jwk === null) {
    errors.push('agent.jwk missing');
  } else if ('d' in x.agent.jwk) {
    errors.push('agent.jwk contains a private key');
  }
  if (!Array.isArray(x.actions) || x.actions.length === 0) {
    errors.push('actions missing');
  } else {
    for (const a of x.actions) if (typeof a !== 'string' || !ACTION_RE.test(a)) errors.push(`invalid action ${shown(a)}`);
  }
  if (x.counterparties !== undefined) {
    if (!Array.isArray(x.counterparties) || x.counterparties.length === 0) errors.push('counterparties must be a non-empty array when present');
    else for (const c of x.counterparties) if (typeof c !== 'string' || !HOST_RE.test(c.toLowerCase())) errors.push(`invalid counterparty ${shown(c)}`);
  }
  if (x.accounts !== undefined) errors.push(...validateAccounts(x.accounts));
  if (x.limits !== undefined) errors.push(...validateLimits(x.limits));
  if (!Number.isInteger(x.nbf)) errors.push('nbf missing');
  if (!Number.isInteger(x.exp)) errors.push('exp missing');
  if (Number.isInteger(x.nbf) && Number.isInteger(x.exp)) {
    if ((x.exp as number) <= (x.nbf as number)) errors.push('exp must be after nbf');
    const max = policy.maxLifetimeSeconds ?? DEFAULT_MAX_LIFETIME;
    if ((x.exp as number) - (x.nbf as number) > max) errors.push(`lifetime exceeds ${max} seconds`);
  }
  if (x.delegation !== undefined) {
    if (
      typeof x.delegation !== 'object' ||
      x.delegation === null ||
      !Number.isInteger(x.delegation.max_depth) ||
      x.delegation.max_depth < 0 ||
      x.delegation.max_depth > MAX_DEPTH
    ) {
      errors.push(`delegation.max_depth must be an integer between 0 and ${MAX_DEPTH}`);
    }
  }
  if (x.purpose !== undefined) {
    // The purpose is shown to the person (also inside a TS12 e-mandate): no control or format characters
    // (line breaks, bidi overrides, zero-width characters) that could make it read differently.
    if (typeof x.purpose !== 'string') errors.push('purpose must be a string');
    else if (x.purpose.length > MAX_PURPOSE_LENGTH) errors.push(`purpose must be at most ${MAX_PURPOSE_LENGTH} characters`);
    else if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(x.purpose)) errors.push('purpose must not contain control, format or line separator characters');
    else if (/^\s|\s$|\s\s/u.test(x.purpose)) errors.push('purpose must not start or end with spaces or contain consecutive spaces');
  }
  if (x.status !== undefined && !isStatusReference(x.status)) errors.push('status must be { status_list: { uri, idx } }');
  if (x.catalog !== undefined) errors.push(...catalogReferenceProblems(x.catalog));
  return errors;
}

const CATALOG_HASH_RE = /^[A-Za-z0-9_-]{43}$/;
const CATALOG_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

/** Problems with the `catalog` member of a mandate (spec section 2.5); empty means it is well formed. */
export function catalogReferenceProblems(r: unknown): string[] {
  if (typeof r !== 'object' || r === null || Array.isArray(r)) return ['catalog must be { uri, hash, profile }'];
  const x = r as Record<string, unknown>;
  const e = Object.keys(x).filter((k) => !['uri', 'hash', 'profile'].includes(k)).map((k) => `unknown member catalog.${k}`);
  let https = false;
  if (typeof x.uri === 'string' && x.uri.length <= 2048) {
    try {
      const u = new URL(x.uri);
      https = u.protocol === 'https:' && u.href === x.uri && !u.username && !u.password && !u.hash;
    } catch {
      https = false;
    }
  }
  if (!https) e.push('catalog.uri must be an https URI without fragment or credentials');
  if (typeof x.hash !== 'string' || !CATALOG_HASH_RE.test(x.hash)) e.push('catalog.hash must be the base64url SHA-256 of the signed catalog');
  if (typeof x.profile !== 'string' || !CATALOG_ID_RE.test(x.profile)) e.push('catalog.profile must be a profile id');
  return e;
}

/**
 * Validates an untrusted invocation payload. Every field the verifier compares must have
 * exactly the expected type and shape, otherwise comparisons could silently pass.
 */
export function validateInvocationPayload(p: unknown): string[] {
  const e: string[] = [];
  if (typeof p !== 'object' || p === null) return ['invocation payload is not an object'];
  const x = p as Record<string, unknown>;
  if (typeof x.mandate !== 'string' || x.mandate.length === 0) e.push('mandate must be a string');
  if (typeof x.action !== 'string' || !CONCRETE_ACTION_RE.test(x.action)) e.push('action must be a concrete action name without wildcards');
  if (x.counterparty !== undefined) {
    if (typeof x.counterparty !== 'string' || x.counterparty.length > 253 || !CONCRETE_HOST_RE.test(x.counterparty)) {
      e.push('counterparty must be a concrete lowercase host name');
    }
  }
  if (x.amount !== undefined) {
    const a = x.amount as Record<string, unknown> | null;
    if (typeof a !== 'object' || a === null) e.push('amount must be an object');
    else {
      e.push(...amountProblems(a));
    }
  }
  if (typeof x.aud !== 'string' || x.aud.length === 0) e.push('aud must be a string');
  if (typeof x.nonce !== 'string' || x.nonce.length === 0 || x.nonce.length > 256) e.push('nonce must be a string of 1 to 256 characters');
  if (typeof x.iat !== 'number' || !Number.isInteger(x.iat)) e.push('iat must be an integer');
  if (x.args_hash !== undefined && typeof x.args_hash !== 'string') e.push('args_hash must be a string');
  if (x.idem !== undefined) {
    if (typeof x.idem !== 'string' || !IDEMPOTENCY_KEY_RE.test(x.idem)) e.push('idem must be 16 to 128 base64url characters');
    // A key that does not cover the arguments could pair a retry with a different operation.
    if (x.args_hash === undefined) e.push('idem requires args_hash');
  }
  // As for mandates and delegations: a member this verifier does not know could be a constraint it would ignore.
  const extra = Object.keys(x).filter((k) => !INVOCATION_MEMBERS.has(k));
  if (extra.length) e.push(`unknown member ${extra.join(', ')}`);
  return e;
}

/**
 * Problems with an amount object: exactly `value`, a non-negative safe integer in minor units, and `currency`, an
 * ISO 4217 code. Another member is refused like an unknown member of the invocation: a reader that took it into
 * account (a scale, a unit) would see another amount than the one the limits are checked against.
 */
export function amountProblems(a: Record<string, unknown>): string[] {
  const e: string[] = [];
  if (typeof a.value !== 'number' || !Number.isSafeInteger(a.value) || a.value < 0) e.push('amount.value must be a non-negative integer in minor units');
  if (typeof a.currency !== 'string' || !CURRENCY_RE.test(a.currency)) e.push('amount.currency must be an ISO 4217 code');
  const extra = Object.keys(a).filter((k) => k !== 'value' && k !== 'currency');
  if (extra.length) e.push(`amount has an unknown member ${extra.join(', ')}`);
  return e;
}

/** Members an invocation may carry. */
const INVOCATION_MEMBERS: ReadonlySet<string> = new Set(['mandate', 'action', 'counterparty', 'amount', 'aud', 'nonce', 'iat', 'args_hash', 'chain_hash', 'idem']);

function validateAccounts(accounts: unknown): string[] {
  if (!Array.isArray(accounts) || accounts.length === 0 || accounts.length > MAX_ACCOUNTS) {
    return [`accounts must be a non-empty array of at most ${MAX_ACCOUNTS} entries when present`];
  }
  const e: string[] = [];
  const seen = new Set<string>();
  accounts.forEach((a, i) => {
    if (typeof a !== 'object' || a === null) return void e.push(`accounts[${i}] is not an object`);
    const { iban, name } = a as Record<string, unknown>;
    // Exactly the electronic form: the wallet shows these bytes and the verifier compares them.
    if (typeof iban !== 'string' || normalizeIban(iban) !== iban) e.push(`accounts[${i}].iban must be a valid IBAN, uppercase and without spaces`);
    else if (seen.has(iban)) e.push(`accounts[${i}].iban is listed twice`);
    else seen.add(iban);
    if (typeof name !== 'string' || name.length === 0 || name.length > MAX_ACCOUNT_NAME_LENGTH) {
      e.push(`accounts[${i}].name must be 1 to ${MAX_ACCOUNT_NAME_LENGTH} characters`);
    } else if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(name) || /^\s|\s$|\s\s/u.test(name)) {
      e.push(`accounts[${i}].name must not contain control or format characters or stray spaces`);
    }
  });
  return e;
}

function validateLimits(l: Limits): string[] {
  const e: string[] = [];
  if (typeof l !== 'object' || l === null) return ['limits is not an object'];
  if (typeof l.currency !== 'string' || !CURRENCY_RE.test(l.currency)) e.push('limits.currency must be an ISO 4217 code');
  for (const k of ['per_operation', 'total', ...PERIOD_LIMITS, 'confirm_above'] as const) {
    const v = l[k];
    if (v !== undefined && (!Number.isSafeInteger(v) || v < 0)) e.push(`limits.${k} must be a non-negative integer in minor units`);
  }
  const ops = l.max_operations;
  if (ops !== undefined && (!Number.isSafeInteger(ops) || ops < 1 || ops > MAX_OPERATIONS)) {
    e.push(`limits.max_operations must be an integer from 1 to ${MAX_OPERATIONS}`);
  }
  if (l.per_operation === undefined && l.total === undefined && PERIOD_LIMITS.every((k) => l[k] === undefined) && ops === undefined && l.confirm_above === undefined) {
    e.push('limits needs per_operation, total, per_day, per_week, per_month, max_operations or confirm_above');
  }
  return e;
}

export function maxDepth(m: Mandate): number {
  return m.delegation?.max_depth ?? 0;
}

/**
 * Checks that `child` is a strict-or-equal narrowing of `parent`.
 * Returns a list of violations; empty means the delegation is attenuating.
 */
export function attenuationViolations(parent: Mandate, child: Mandate): string[] {
  const v: string[] = [];
  for (const a of child.actions) {
    if (!anyActionCovers(parent.actions, a)) v.push(`action ${a} is not covered by the parent`);
  }
  if (parent.counterparties) {
    if (!child.counterparties) v.push('parent restricts counterparties but child does not');
    else for (const c of child.counterparties) {
      if (!parent.counterparties.some((p) => hostCovers(p, c))) v.push(`counterparty ${c} is not covered by the parent`);
    }
  }
  if (parent.accounts) {
    if (!child.accounts) v.push('parent restricts accounts but child does not');
    else for (const a of child.accounts) {
      const p = parent.accounts.find((x) => x.iban === a.iban);
      if (!p) v.push(`account ${a.iban} is not covered by the parent`);
      else if (p.name !== a.name) v.push(`account ${a.iban} names another holder than the parent`);
    }
  }
  if (parent.limits) {
    const pl = parent.limits;
    const cl = child.limits;
    if (!cl) v.push('parent has limits but child does not');
    else {
      if (cl.currency !== pl.currency) v.push(`currency ${cl.currency} differs from parent ${pl.currency}`);
      for (const k of ['per_operation', 'total', ...PERIOD_LIMITS, 'max_operations', 'confirm_above'] as const) {
        const pv = pl[k];
        if (pv === undefined) continue;
        const cv = cl[k];
        if (cv === undefined) v.push(`parent sets limits.${k} but child does not`);
        else if (cv > pv) v.push(`limits.${k} ${cv} exceeds parent ${pv}`);
      }
    }
  }
  if (child.nbf < parent.nbf) v.push('child starts before parent');
  if (child.exp > parent.exp) v.push('child expires after parent');
  if (maxDepth(parent) >= 1 && maxDepth(child) > maxDepth(parent) - 1) {
    v.push(`child max_depth ${maxDepth(child)} exceeds ${maxDepth(parent) - 1}`);
  }
  return v;
}

/** True when the parent mandate allows at least one more delegation hop. */
export function allowsDelegation(parent: Mandate): boolean {
  return maxDepth(parent) >= 1;
}

/**
 * Members a version 0.1 mandate may have, per object. Anything else is refused rather than ignored: an
 * unknown member may be a constraint someone meant (a wallet showing a daily cap, a misspelt
 * `counterparty`), and a verifier that skipped it would enforce a wider mandate than the one approved.
 */
const MANDATE_MEMBERS: Record<string, readonly string[]> = {
  mandate: ['v', 'id', 'agent', 'actions', 'counterparties', 'accounts', 'limits', 'nbf', 'exp', 'delegation', 'purpose', 'status', 'principal', 'catalog'],
  account: ['iban', 'name'],
  agent: ['jwk'],
  limits: ['currency', 'per_operation', 'total', ...PERIOD_LIMITS, 'max_operations', 'confirm_above'],
  delegation: ['max_depth'],
  status: ['status_list'],
  status_list: ['uri', 'idx'],
};

function extraKeys(o: unknown, allowed: readonly string[]): string[] {
  if (typeof o !== 'object' || o === null || Array.isArray(o)) return [];
  return Object.keys(o).filter((k) => !allowed.includes(k));
}

function unknownMembers(x: Record<string, unknown>): string[] {
  const found: string[] = [];
  const check = (o: unknown, kind: string, path: string) => {
    for (const k of extraKeys(o, MANDATE_MEMBERS[kind])) found.push(`unknown member ${path}${k}`);
  };
  check(x, 'mandate', '');
  check(x.agent, 'agent', 'agent.');
  check(x.limits, 'limits', 'limits.');
  check(x.delegation, 'delegation', 'delegation.');
  check(x.status, 'status', 'status.');
  if (Array.isArray(x.accounts)) x.accounts.forEach((a, i) => check(a, 'account', `accounts[${i}].`));
  if (typeof x.status === 'object' && x.status !== null) {
    check((x.status as Record<string, unknown>).status_list, 'status_list', 'status.status_list.');
  }
  return found;
}
