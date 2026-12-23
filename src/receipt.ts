/**
 * Decision receipts (experimental): what the verifier decided, signed by the verifier, so that the person, the
 * relying party or a third party in a dispute can check it later without access to the service.
 *
 * A receipt states a decision of the verifier. It does not prove that money moved: an outcome receipt, signed
 * when the reservation is settled, says how the action ended as far as the service knows.
 *
 * - No PID data. With a `principalSecret`, the person appears as a keyed pseudonym for this service (`principal`):
 *   without the secret nobody can tell whose it is, even knowing the person's identifier. Without one, no `principal`.
 * - The payee and the payee account are salted digests by default, as SD-JWT disclosures: the service returns the
 *   disclosures next to the receipt, to be shown only when a dispute needs them. A digest without its disclosure
 *   cannot be reversed by trying the IBANs of a branch.
 * - A DENY is receipted only when the invocation was verified (signed by the leaf agent, for this chain and this
 *   service, fresh): a caller without such an invocation cannot make the service sign anything. Someone who
 *   captured a fresh invocation can replay it for a DENY receipt within its freshness window; the per-agent bound
 *   of the issuer caps that. `receiptable` tells.
 *
 * - Format 0.2 says who decided (`by`): the verifier, or the service after the verifier allowed (its policy,
 *   fraud prevention, an admitted platform, a step-up), with a code from a closed list and no free text. A refusal
 *   by fraud prevention is `SERVICE_REFUSED`, which does not tell it apart from other refusals of the service.
 *   An ALLOW says how a payment above a threshold was confirmed (`confirmed`): in the wallet, or by the service's
 *   own strong customer authentication. Checkers accept 0.1 and 0.2.
 *
 * Format: a compact JWS, `typ: plenipo-receipt+jwt` (decisions) or `plenipo-outcome+jwt` (outcomes), ES256.
 */
import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import { decodeProtectedHeader, importJWK, jwtVerify, type JWK } from 'jose';
import { base64url, canonicalize, fromBase64url, sha256 } from './encoding.js';
import { principalIdentity } from './principal.js';
import { signCompactJwt, type SigningKey } from './signer.js';
import type { Amount, Decision, DenyCode } from './types.js';

export const RECEIPT_TYP = 'plenipo-receipt+jwt';
export const OUTCOME_RECEIPT_TYP = 'plenipo-outcome+jwt';
export const RECEIPT_VERSION = '0.2';
/** Versions a checker accepts. A 0.1 receipt has no `by` (the verifier decided) and no `confirmed`. */
export const RECEIPT_VERSIONS = ['0.1', '0.2'] as const;

/**
 * Codes of a refusal by the service after the verifier allowed (`by: 'service'`). A closed list: a signed proof
 * that may be shown to the person and to third parties carries no free text. `SERVICE_REFUSED` is what fraud and
 * anti-money-laundering refusals use, so that a receipt never tells the person a suspicion was raised.
 */
export const SERVICE_DENY_CODES = ['POLICY_DENIED', 'PLATFORM_NOT_ADMITTED', 'STEP_UP_DENIED', 'STEP_UP_EXPIRED', 'INVOCATION_MISMATCH', 'SERVICE_REFUSED'] as const;
export type ServiceDenyCode = (typeof SERVICE_DENY_CODES)[number];
/** Bound on a receipt token, in bytes: a receipt is small, and a verifier never parses a large one. */
export const MAX_RECEIPT_LENGTH = 16 * 1024;

type AllowDecision = Extract<Decision, { decision: 'ALLOW' }>;
type DenyDecision = Extract<Decision, { decision: 'DENY' }>;

/** A value the receipt carries as a salted digest: `base64url(JSON [salt, name, value])`, as an SD-JWT disclosure. */
export type Disclosure = string;

export interface ReceiptPayload {
  v: (typeof RECEIPT_VERSIONS)[number];
  /** The verifier that signed: its identifier, matched against `trustedVerifiers`. */
  iss: string;
  iat: number;
  /** Receipt id. An outcome receipt refers to it. */
  jti: string;
  /** The relying party the invocation was for (`VerifyOptions.audience`). */
  service: string;
  result: 'ALLOW' | 'DENY';
  /** Who decided (0.2): the verifier, or the service after the verifier allowed. */
  by?: 'verifier' | 'service';
  /** With DENY: the deny code (a `ServiceDenyCode` when `by` is `service`), and where in the chain the check failed. */
  code?: DenyCode | ServiceDenyCode;
  at?: number;
  /** SHA-256 of the invocation as presented, as the audit log records it (`invocation_hash`). */
  invocation_hash: string;
  /** Hash of the mandate chain the invocation was signed for. */
  chain_hash: string;
  /** Ids of the mandates of the chain, root first, as far as the verifier read them. */
  mandates: string[];
  action: string;
  amount?: Amount;
  /** The payee, as a salted digest (`{ _sd }`) or in clear (`{ value }`). */
  counterparty?: { _sd: string } | { value: string };
  /** The payee account the service declared it pays, when a mandate lists accounts; same forms. */
  account?: { _sd: string } | { value: string };
  /** With ALLOW: a pseudonym of the person for this service, never the name. */
  principal?: string;
  /** With ALLOW: the ledger reservations of the decision, which an outcome receipt settles. */
  reservation?: string;
  operation_reservation?: string;
  /** With ALLOW under a catalog: the version and profile checked. */
  catalog?: { uri: string; version: number; profile: string };
  /** The audit record of the decision, when the service keeps an `AuditLog`. */
  audit?: { seq: number; hash: string };
  /**
   * With ALLOW (0.2): how the payment was confirmed above a threshold. `wallet`: the person confirmed it in the
   * wallet (spec section 6.2), which the verifier checked. `sca`: the service says it ran its own strong customer
   * authentication, which the receipt states but does not prove.
   */
  confirmed?: 'wallet' | 'sca';
}

export interface OutcomePayload {
  v: (typeof RECEIPT_VERSIONS)[number];
  iss: string;
  iat: number;
  jti: string;
  /** The decision receipt this outcome settles. */
  receipt: string;
  /** How the action ended as far as the service knows. */
  outcome: 'executed' | 'not_executed' | 'unknown';
}

export interface CreateReceiptOptions {
  /** The verifier's identifier, put in `iss`. */
  verifierId: string;
  signer: SigningKey;
  /** The invocation string the decision was made on. */
  invocation: string;
  /** `VerifyOptions.audience` of the decision. */
  service: string;
  /** How payees and accounts appear. Default `salted-hash`. */
  counterparty?: 'salted-hash' | 'value';
  /** The audit record of the decision. */
  audit?: { seq: number; hash: string };
  /** Seconds since epoch; default now. */
  now?: number;
  /** Key id for the header. */
  kid?: string;
  /**
   * The service's secret for the person's pseudonym (at least 16 bytes), kept like a signing key: the same person
   * gets the same `principal` from this service, and nobody without the secret can link it to an identifier.
   * Without one the receipt carries no `principal`.
   */
  principalSecret?: string | Uint8Array;
  /**
   * With an ALLOW: `sca` when the service confirmed the payment with its own strong customer authentication. A
   * wallet confirmation that the verifier checked is stated by itself (`confirmed: 'wallet'`).
   */
  confirmed?: 'sca';
}

export interface DecisionReceipt {
  receipt: string;
  /** Disclosures of the salted values, by member name: give them to the person and keep them for disputes. */
  disclosures: Partial<Record<'counterparty' | 'account', Disclosure>>;
  payload: ReceiptPayload;
}

export class ReceiptError extends Error {
  constructor(
    readonly code: 'MALFORMED' | 'SIGNATURE_INVALID' | 'UNTRUSTED' | 'NOT_RECEIPTABLE',
    message: string,
  ) {
    super(message);
  }
}

/**
 * True when a decision may be receipted: every ALLOW, and a DENY whose invocation was verified (it carries
 * `invocation`). INTERNAL errors are not decisions about authority and are never receipted.
 */
export function receiptable(d: Decision): boolean {
  if (d.decision === 'ALLOW') return true;
  return d.code !== 'INTERNAL' && d.invocation !== undefined;
}

function disclose(name: string, value: string): { disclosure: Disclosure; digest: string } {
  const disclosure = base64url(JSON.stringify([base64url(randomBytes(16)), name, value]));
  return { disclosure, digest: sha256(disclosure) };
}

/**
 * A pseudonym of the person for one service: HMAC-SHA-256 under the service's secret, so that knowing a person's
 * identifier (a tax code can be derived from name and birth date) does not tell whose a receipt is, and two services
 * with different secrets give unlinkable values.
 */
export function receiptPrincipal(service: string, d: AllowDecision, secret: string | Uint8Array): string {
  const key = typeof secret === 'string' ? Buffer.from(secret, 'utf8') : Buffer.from(secret);
  if (key.length < 16) throw new RangeError('principalSecret must be at least 16 bytes');
  const id = principalIdentity(d);
  return createHmac('sha256', key).update(canonicalize(['plenipo-receipt-principal', service, id.id_basis, id.id]), 'utf8').digest('base64url');
}

/** Signs a receipt for a decision. Throws `ReceiptError('NOT_RECEIPTABLE')` for a DENY before the invocation was verified. */
export async function createDecisionReceipt(d: Decision, opts: CreateReceiptOptions): Promise<DecisionReceipt> {
  if (!receiptable(d)) throw new ReceiptError('NOT_RECEIPTABLE', 'a DENY is receipted only after its invocation was verified');
  if (opts.confirmed !== undefined && opts.confirmed !== 'sca') throw new RangeError("confirmed must be 'sca': a wallet confirmation is stated from the decision");
  const inv = d.decision === 'ALLOW' ? d.invocation : (d as DenyDecision).invocation!;
  const mode = opts.counterparty ?? 'salted-hash';
  const disclosures: DecisionReceipt['disclosures'] = {};
  const member = (name: 'counterparty' | 'account', value: string | undefined) => {
    if (value === undefined) return undefined;
    if (mode === 'value') return { value };
    const s = disclose(name, value);
    disclosures[name] = s.disclosure;
    return { _sd: s.digest };
  };
  const counterparty = member('counterparty', inv.counterparty);
  const account = d.decision === 'ALLOW' ? member('account', d.payee_account?.iban) : undefined;
  const payload: ReceiptPayload = {
    v: RECEIPT_VERSION,
    iss: opts.verifierId,
    iat: opts.now ?? Math.floor(Date.now() / 1000),
    jti: randomUUID(),
    service: opts.service,
    result: d.decision,
    by: 'verifier',
    ...(d.decision === 'DENY' ? { code: d.code, ...(d.at !== undefined ? { at: d.at } : {}) } : {}),
    invocation_hash: sha256(opts.invocation),
    chain_hash: inv.chain_hash,
    mandates: d.decision === 'ALLOW' ? d.mandates.map((m) => m.id) : d.path.map((p) => p.mandate_id),
    action: inv.action,
    ...(inv.amount ? { amount: { value: inv.amount.value, currency: inv.amount.currency } } : {}),
    ...(counterparty ? { counterparty } : {}),
    ...(account ? { account } : {}),
    ...(d.decision === 'ALLOW'
      ? {
          ...(opts.principalSecret !== undefined ? { principal: receiptPrincipal(opts.service, d, opts.principalSecret) } : {}),
          ...(d.reservation ? { reservation: d.reservation } : {}),
          ...(d.operation_reservation ? { operation_reservation: d.operation_reservation } : {}),
          ...(d.catalog ? { catalog: d.catalog } : {}),
          ...(d.confirmation ? { confirmed: 'wallet' as const } : opts.confirmed === 'sca' ? { confirmed: 'sca' as const } : {}),
        }
      : {}),
    ...(opts.audit ? { audit: { seq: opts.audit.seq, hash: opts.audit.hash } } : {}),
  };
  const receipt = await signCompactJwt(payload as unknown as Record<string, unknown>, { alg: 'ES256', typ: RECEIPT_TYP, ...(opts.kid ? { kid: opts.kid } : {}) }, opts.signer);
  return { receipt, disclosures, payload };
}

/**
 * Signs the refusal of a call by the service after the verifier allowed it (`by: 'service'`): its policy, fraud
 * prevention, a platform it does not admit, a step-up the person refused or let expire. The allowed decision gives
 * the invocation, the chain and the mandates; the receipt carries no person and no reservation, as every DENY.
 * The caller releases the reservation of the ALLOW: the action certainly did not run.
 */
export async function createServiceDenyReceipt(allowed: AllowDecision, code: ServiceDenyCode, opts: Omit<CreateReceiptOptions, 'principalSecret' | 'confirmed'>): Promise<DecisionReceipt> {
  if (allowed?.decision !== 'ALLOW') throw new ReceiptError('NOT_RECEIPTABLE', 'a refusal by the service follows an ALLOW of the verifier');
  if (!(SERVICE_DENY_CODES as readonly string[]).includes(code)) throw new RangeError(`not a service deny code: ${String(code)}`);
  const inv = allowed.invocation;
  const mode = opts.counterparty ?? 'salted-hash';
  const disclosures: DecisionReceipt['disclosures'] = {};
  const member = (name: 'counterparty' | 'account', value: string | undefined) => {
    if (value === undefined) return undefined;
    if (mode === 'value') return { value };
    const sd = disclose(name, value);
    disclosures[name] = sd.disclosure;
    return { _sd: sd.digest };
  };
  const counterparty = member('counterparty', inv.counterparty);
  const account = member('account', allowed.payee_account?.iban);
  const payload: ReceiptPayload = {
    v: RECEIPT_VERSION,
    iss: opts.verifierId,
    iat: opts.now ?? Math.floor(Date.now() / 1000),
    jti: randomUUID(),
    service: opts.service,
    result: 'DENY',
    by: 'service',
    code,
    invocation_hash: sha256(opts.invocation),
    chain_hash: inv.chain_hash,
    mandates: allowed.mandates.map((m) => m.id),
    action: inv.action,
    ...(inv.amount ? { amount: { value: inv.amount.value, currency: inv.amount.currency } } : {}),
    ...(counterparty ? { counterparty } : {}),
    ...(account ? { account } : {}),
    ...(opts.audit ? { audit: { seq: opts.audit.seq, hash: opts.audit.hash } } : {}),
  };
  const receipt = await signCompactJwt(payload as unknown as Record<string, unknown>, { alg: 'ES256', typ: RECEIPT_TYP, ...(opts.kid ? { kid: opts.kid } : {}) }, opts.signer);
  return { receipt, disclosures, payload };
}

/** Signs the outcome of a receipted decision, when the service settles it. */
export async function createOutcomeReceipt(
  receipt: Pick<ReceiptPayload, 'jti'>,
  outcome: OutcomePayload['outcome'],
  opts: { verifierId: string; signer: SigningKey; now?: number; kid?: string },
): Promise<{ receipt: string; payload: OutcomePayload }> {
  if (!['executed', 'not_executed', 'unknown'].includes(outcome)) throw new RangeError('outcome must be executed, not_executed or unknown');
  const payload: OutcomePayload = {
    v: RECEIPT_VERSION,
    iss: opts.verifierId,
    iat: opts.now ?? Math.floor(Date.now() / 1000),
    jti: randomUUID(),
    receipt: receipt.jti,
    outcome,
  };
  const token = await signCompactJwt(payload as unknown as Record<string, unknown>, { alg: 'ES256', typ: OUTCOME_RECEIPT_TYP, ...(opts.kid ? { kid: opts.kid } : {}) }, opts.signer);
  return { receipt: token, payload };
}

export interface TrustedVerifier {
  iss: string;
  jwk: JWK;
}

export interface VerifyReceiptOptions {
  trustedVerifiers: TrustedVerifier[];
  /** Disclosures of the salted values to reveal; each must match a digest of the receipt. */
  disclosures?: Disclosure[];
}

const RECEIPT_MEMBERS = [
  'v', 'iss', 'iat', 'jti', 'service', 'result', 'code', 'at', 'invocation_hash', 'chain_hash', 'mandates', 'action',
  'amount', 'counterparty', 'account', 'principal', 'reservation', 'operation_reservation', 'catalog', 'audit',
];
/** Members added by 0.2. */
const RECEIPT_MEMBERS_0_2 = ['by', 'confirmed'];
const OUTCOME_MEMBERS = ['v', 'iss', 'iat', 'jti', 'receipt', 'outcome'];

async function verifyToken(token: string, typ: string, opts: VerifyReceiptOptions): Promise<Record<string, unknown>> {
  if (typeof token !== 'string' || token.length > MAX_RECEIPT_LENGTH) throw new ReceiptError('MALFORMED', 'not a receipt token, or too long');
  let header: Record<string, unknown>;
  let claims: Record<string, unknown>;
  try {
    header = decodeProtectedHeader(token) as Record<string, unknown>;
    claims = JSON.parse(fromBase64url(token.split('.')[1] ?? '')) as Record<string, unknown>;
  } catch {
    throw new ReceiptError('MALFORMED', 'the receipt cannot be decoded');
  }
  if (header.typ !== typ || header.alg !== 'ES256') throw new ReceiptError('MALFORMED', `expected typ ${typ} and alg ES256`);
  if (typeof claims !== 'object' || claims === null || Array.isArray(claims)) throw new ReceiptError('MALFORMED', 'the receipt payload is not an object');
  const trusted = (opts.trustedVerifiers ?? []).filter((t) => t.iss === claims.iss);
  if (!trusted.length) throw new ReceiptError('UNTRUSTED', `the receipt is signed by ${String(claims.iss)}, which is not a trusted verifier`);
  for (const t of trusted) {
    try {
      // Only the public members: a JWK exported with `key_ops: ['sign']` would not import for verification.
      const { kty, crv, x, y } = t.jwk;
      const { payload } = await jwtVerify(token, await importJWK({ kty, crv, x, y }, 'ES256'), { typ, algorithms: ['ES256'] });
      return payload as Record<string, unknown>;
    } catch {
      /* try the next key of the same verifier */
    }
  }
  throw new ReceiptError('SIGNATURE_INVALID', 'the receipt signature does not verify with the keys of its verifier');
}

function sdOrValue(x: unknown): boolean {
  if (typeof x !== 'object' || x === null || Array.isArray(x)) return false;
  const keys = Object.keys(x);
  return keys.length === 1 && ((keys[0] === '_sd' || keys[0] === 'value') && typeof (x as Record<string, unknown>)[keys[0]] === 'string');
}

function receiptShape(p: Record<string, unknown>): string[] {
  const e: string[] = [];
  const v2 = p.v === '0.2';
  const extra = Object.keys(p).filter((k) => !RECEIPT_MEMBERS.includes(k) && !(v2 && RECEIPT_MEMBERS_0_2.includes(k)));
  if (extra.length) e.push(`unknown member ${extra.join(', ')}`);
  if (!(RECEIPT_VERSIONS as readonly unknown[]).includes(p.v)) e.push('unsupported version');
  if (v2) {
    if (p.by !== 'verifier' && p.by !== 'service') e.push('by must be verifier or service');
    if (p.by === 'service' && (p.result !== 'DENY' || !(SERVICE_DENY_CODES as readonly unknown[]).includes(p.code))) e.push('a decision by the service is a DENY with a service deny code');
    if (p.by === 'verifier' && (SERVICE_DENY_CODES as readonly unknown[]).includes(p.code) && p.code !== 'INVOCATION_MISMATCH') e.push('a service deny code needs by: service');
    if (p.confirmed !== undefined && (p.result !== 'ALLOW' || (p.confirmed !== 'wallet' && p.confirmed !== 'sca'))) e.push('confirmed is wallet or sca, on an ALLOW');
  }
  for (const k of ['iss', 'jti', 'service', 'invocation_hash', 'chain_hash', 'action']) if (typeof p[k] !== 'string') e.push(`${k} must be a string`);
  if (!Number.isInteger(p.iat)) e.push('iat must be an integer');
  if (p.result !== 'ALLOW' && p.result !== 'DENY') e.push('result must be ALLOW or DENY');
  if (p.result === 'DENY' && typeof p.code !== 'string') e.push('a DENY needs a code');
  if (p.result === 'ALLOW' && (p.code !== undefined || p.at !== undefined)) e.push('an ALLOW has no code');
  if (p.at !== undefined && !Number.isInteger(p.at)) e.push('at must be an integer');
  if (!Array.isArray(p.mandates) || !p.mandates.every((m) => typeof m === 'string')) e.push('mandates must be a list of ids');
  const a = p.amount as Record<string, unknown> | undefined;
  if (a !== undefined && (typeof a !== 'object' || a === null || !Number.isInteger(a.value) || typeof a.currency !== 'string' || Object.keys(a).length !== 2)) e.push('amount is malformed');
  for (const k of ['counterparty', 'account']) if (p[k] !== undefined && !sdOrValue(p[k])) e.push(`${k} must be { _sd } or { value }`);
  for (const k of ['principal', 'reservation', 'operation_reservation']) if (p[k] !== undefined && typeof p[k] !== 'string') e.push(`${k} must be a string`);
  if (p.result === 'DENY' && (p.principal !== undefined || p.reservation !== undefined || p.operation_reservation !== undefined)) e.push('a DENY has no principal or reservation');
  const au = p.audit as Record<string, unknown> | undefined;
  if (au !== undefined && (typeof au !== 'object' || au === null || !Number.isInteger(au.seq) || typeof au.hash !== 'string' || Object.keys(au).length !== 2)) e.push('audit is malformed');
  return e;
}

export interface VerifiedReceipt {
  payload: ReceiptPayload;
  /** Values revealed by the disclosures given, by member name. */
  revealed: Partial<Record<'counterparty' | 'account', string>>;
}

/** Verifies a decision receipt offline and reveals the salted values whose disclosures are given. */
export async function verifyDecisionReceipt(token: string, opts: VerifyReceiptOptions): Promise<VerifiedReceipt> {
  const p = await verifyToken(token, RECEIPT_TYP, opts);
  const problems = receiptShape(p);
  if (problems.length) throw new ReceiptError('MALFORMED', `receipt: ${problems.join('; ')}`);
  const revealed: VerifiedReceipt['revealed'] = {};
  for (const disclosure of opts.disclosures ?? []) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(fromBase64url(disclosure));
    } catch {
      throw new ReceiptError('MALFORMED', 'a disclosure cannot be decoded');
    }
    if (!Array.isArray(parsed) || parsed.length !== 3 || !parsed.every((x) => typeof x === 'string')) throw new ReceiptError('MALFORMED', 'a disclosure must be [salt, name, value]');
    const [, name, value] = parsed as [string, string, string];
    if (name !== 'counterparty' && name !== 'account') throw new ReceiptError('MALFORMED', `a disclosure names ${name}`);
    const slot = p[name] as { _sd?: string } | undefined;
    if (!slot?._sd || slot._sd !== sha256(disclosure)) throw new ReceiptError('MALFORMED', `the disclosure of ${name} does not match the receipt`);
    revealed[name] = value;
  }
  return { payload: p as unknown as ReceiptPayload, revealed };
}

/** Verifies an outcome receipt offline. Check `payload.receipt` against the `jti` of the decision receipt. */
export async function verifyOutcomeReceipt(token: string, opts: VerifyReceiptOptions): Promise<OutcomePayload> {
  const p = await verifyToken(token, OUTCOME_RECEIPT_TYP, opts);
  const extra = Object.keys(p).filter((k) => !OUTCOME_MEMBERS.includes(k));
  if (extra.length || !(RECEIPT_VERSIONS as readonly unknown[]).includes(p.v) || typeof p.iss !== 'string' || typeof p.jti !== 'string' || typeof p.receipt !== 'string' || !Number.isInteger(p.iat) || !['executed', 'not_executed', 'unknown'].includes(p.outcome as string)) {
    throw new ReceiptError('MALFORMED', 'outcome receipt is malformed');
  }
  return p as unknown as OutcomePayload;
}

/**
 * Bounds the DENY receipts a service signs per key (the issuer uses the root mandate), per minute: with a KMS
 * every signature costs, and an agent that keeps sending refused calls should not make the service sign without end. ALLOW receipts are not
 * counted. In memory, per process.
 */
export class ReceiptRateLimiter {
  private readonly windows = new Map<string, { start: number; n: number }>();
  constructor(
    private readonly perMinute = 30,
    private readonly clock: () => number = Date.now,
  ) {
    if (!Number.isInteger(perMinute) || perMinute < 0) throw new RangeError('perMinute must be a non-negative integer');
  }
  /** True when another DENY receipt may be signed for this key now, and counts it. */
  take(agent: string): boolean {
    const now = this.clock();
    let w = this.windows.get(agent);
    if (!w || now - w.start >= 60_000) {
      w = { start: now, n: 0 };
      this.windows.set(agent, w);
      if (this.windows.size > 10_000) for (const [k, v] of this.windows) if (now - v.start >= 60_000) this.windows.delete(k);
    }
    if (w.n >= this.perMinute) return false;
    w.n++;
    return true;
  }
}

export interface ReceiptIssuerOptions {
  /** The verifier's identifier, put in `iss`; the key that `trustedVerifiers` lists for it. */
  verifierId: string;
  signer: SigningKey;
  kid?: string;
  /** Receipt DENY decisions too, once their invocation was verified. Default true. */
  deny?: boolean;
  /** DENY receipts per root mandate and per minute; further refusals get no receipt. Default 30. */
  denyPerMinute?: number;
  /** How payees and accounts appear. Default `salted-hash`. */
  counterparty?: 'salted-hash' | 'value';
  /** Called when a receipt cannot be signed (a KMS that fails or does not answer): the call goes on without one. */
  onError?: (error: unknown) => void;
  /** How long to wait for a signature, in milliseconds, before going on without the receipt. Default 2000. */
  timeoutMs?: number;
  /** See `CreateReceiptOptions.principalSecret`. */
  principalSecret?: string | Uint8Array;
}

/** What gateways and guards use: signs receipts by these options, and never fails the call it receipts. */
export interface ReceiptIssuer {
  forDecision(d: Decision, invocation: string, service: string, audit?: { seq: number; hash: string }): Promise<DecisionReceipt | undefined>;
  forOutcome(receipt: DecisionReceipt | undefined, outcome: OutcomePayload['outcome']): Promise<string | undefined>;
  /**
   * A refusal by the service after an ALLOW (`by: 'service'`), counted with the DENY receipts of its root mandate.
   * Optional, so that an issuer written for 0.17 still works: gateways skip the receipt when it is missing.
   */
  forServiceDeny?(allowed: Decision, code: ServiceDenyCode, invocation: string, service: string, audit?: { seq: number; hash: string }): Promise<DecisionReceipt | undefined>;
}

/** True for an issuer made by `createReceiptIssuer`, as gateways and guards accept either one. */
export function isReceiptIssuer(x: unknown): x is ReceiptIssuer {
  return typeof x === 'object' && x !== null && typeof (x as ReceiptIssuer).forDecision === 'function' && typeof (x as ReceiptIssuer).forOutcome === 'function';
}

class SigningTimeout extends Error {}

/** A signature, or a SigningTimeout after `ms`: a signer that never answers must not hold the call. */
function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const t = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new SigningTimeout(`the receipt signer did not answer within ${ms} ms`)), ms);
    timer.unref?.();
  });
  return Promise.race([p, t]).finally(() => clearTimeout(timer));
}

/**
 * Makes an issuer. One issuer per service, shared by its gateway and tools: the bound on DENY receipts is kept by
 * the issuer, so a server that builds its tools per request must pass the same issuer to each.
 */
export function createReceiptIssuer(opts: ReceiptIssuerOptions): ReceiptIssuer {
  if (typeof opts?.verifierId !== 'string' || !opts.verifierId) throw new Error('receipts need a verifierId');
  if (!opts.signer) throw new Error('receipts need a signer');
  const limiter = new ReceiptRateLimiter(opts.denyPerMinute ?? 30);
  const timeoutMs = opts.timeoutMs ?? 2000;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new RangeError('timeoutMs must be a positive number');
  if (opts.principalSecret !== undefined && Buffer.from(opts.principalSecret as string).length < 16) throw new RangeError('principalSecret must be at least 16 bytes');
  const fail = (e: unknown) => {
    try {
      opts.onError?.(e);
    } catch {
      /* a reporting hook must not break the call */
    }
  };
  return {
    async forDecision(d, invocation, service, audit) {
      if (!receiptable(d)) return undefined;
      if (d.decision === 'DENY') {
        if (opts.deny === false) return undefined;
        // By root mandate: an agent that signs new sub-delegations offline would otherwise open a new bound each time.
        if (!limiter.take(d.path[0]?.mandate_id ?? d.invocation!.chain_hash)) return undefined;
      }
      try {
        return await withTimeout(
          createDecisionReceipt(d, { verifierId: opts.verifierId, signer: opts.signer, invocation, service, counterparty: opts.counterparty, audit, kid: opts.kid, principalSecret: opts.principalSecret }),
          timeoutMs,
        );
      } catch (e) {
        fail(e);
        return undefined;
      }
    },
    async forServiceDeny(allowed, code, invocation, service, audit) {
      if (allowed?.decision !== 'ALLOW' || opts.deny === false) return undefined;
      if (!limiter.take(allowed.path[0]?.mandate_id ?? allowed.invocation.chain_hash)) return undefined;
      try {
        return await withTimeout(
          createServiceDenyReceipt(allowed, code, { verifierId: opts.verifierId, signer: opts.signer, invocation, service, counterparty: opts.counterparty, audit, kid: opts.kid }),
          timeoutMs,
        );
      } catch (e) {
        fail(e);
        return undefined;
      }
    },
    async forOutcome(receipt, outcome) {
      if (!receipt || receipt.payload.result !== 'ALLOW') return undefined;
      try {
        return (await withTimeout(createOutcomeReceipt(receipt.payload, outcome, { verifierId: opts.verifierId, signer: opts.signer, kid: opts.kid }), timeoutMs)).receipt;
      } catch (e) {
        fail(e);
        return undefined;
      }
    },
  };
}
