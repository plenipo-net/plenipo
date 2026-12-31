import { randomUUID } from 'node:crypto';
import { type JWK } from 'jose';
import { signCompactJwt, type SigningKey } from './signer.js';
import { base64url, canonicalize, mandateHash } from './encoding.js';
import { issueDelegateSdJwt } from './delegate-sdjwt.js';
import { validateMandate, attenuationViolations, allowsDelegation, type PolicyOptions } from './scope.js';
import {
  DELEGATION_TYP,
  MANDATE_VERSION,
  TX_DATA_TYPE,
  type CatalogReference,
  type DelegationPayload,
  type Limits,
  type PayeeAccount,
  type Mandate,
  type MandateTransactionData,
} from './types.js';

export interface MandateInput {
  agentJwk: JWK;
  actions: string[];
  counterparties?: string[];
  /** Payee accounts: IBAN (uppercase, no spaces) and holder name of each account the money may reach. */
  accounts?: PayeeAccount[];
  limits?: Limits;
  /** Seconds since epoch; defaults to now. */
  nbf?: number;
  /** Lifetime in seconds, used when `exp` is not given. Default 7 days. */
  ttlSeconds?: number;
  exp?: number;
  maxDepth?: number;
  purpose?: string;
  id?: string;
  /** Status list entry, e.g. from `StatusListPublisher.allocate()`. */
  status?: { status_list: { uri: string; idx: number } };
  /** The catalog version and customer profile the mandate is built under; see `catalogReference`. Root mandates only. */
  catalog?: CatalogReference;
}

export function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

/** Longest validity of a payment confirmation, in seconds. */
export const MAX_CONFIRMATION_SECONDS = 600;

export interface PaymentConfirmationInput {
  /** The key of the agent that will make the payment: the leaf agent of its chain. */
  agentJwk: JWK;
  action: string;
  counterparty: string;
  amount: { value: number; currency: string };
  /** The account the payment credits, when the mandate lists payee accounts. */
  account?: PayeeAccount;
  /** Seconds the person has to let the agent pay after approving. Default 300, at most 600. */
  ttlSeconds?: number;
  /** Shown in the wallet. Default: the payment in words. */
  purpose?: string;
  nbf?: number;
}

/**
 * The mandate a person approves in the wallet to confirm one payment above `limits.confirm_above`: exactly
 * this action, payee, amount and account, once, by this agent, for a few minutes (spec section 6.2).
 */
export function createPaymentConfirmation(input: PaymentConfirmationInput): Mandate {
  const ttl = input.ttlSeconds ?? 300;
  if (!Number.isInteger(ttl) || ttl < 1 || ttl > MAX_CONFIRMATION_SECONDS) {
    throw new Error(`ttlSeconds must be an integer from 1 to ${MAX_CONFIRMATION_SECONDS}`);
  }
  const { value, currency } = input.amount;
  const minor = String(value).padStart(3, '0');
  const words = `Confirm one payment of ${minor.slice(0, -2)}.${minor.slice(-2)} ${currency} to ${input.counterparty}${input.account ? `, account ${input.account.iban}` : ''}`;
  return createMandate({
    agentJwk: input.agentJwk,
    actions: [input.action],
    counterparties: [input.counterparty],
    ...(input.account ? { accounts: [input.account] } : {}),
    limits: { currency, per_operation: value, total: value, max_operations: 1 },
    ...(input.nbf !== undefined ? { nbf: input.nbf } : {}),
    ttlSeconds: ttl,
    purpose: input.purpose ?? words,
  });
}

/** A call to confirm that moves no money: an action a catalog marks `confirm: "always"`. */
export interface CallConfirmationInput {
  agentJwk: JWK;
  action: string;
  /** The payee of the call, when it has one. */
  counterparty?: string;
  /**
   * The account the call concerns, when the service names one in `expected.account` (a payee to add, an IBAN to
   * change to). The verifier matches the IBAN; the holder name is what the wallet shows.
   */
  account?: PayeeAccount;
  /** Seconds the person has to let the agent act after approving. Default 300, at most 600. */
  ttlSeconds?: number;
  /** Shown in the wallet. Default: the call in words. Say what cannot be undone. */
  purpose?: string;
  nbf?: number;
}

/**
 * The mandate a person approves in the wallet to confirm one call that moves no money, of an action that a
 * catalog marks `confirm: "always"`: exactly this action, payee and account, once, by this agent, for a few
 * minutes, with no limits (spec section 6.2). For a call that moves money use `createPaymentConfirmation`.
 */
export function createCallConfirmation(input: CallConfirmationInput): Mandate {
  const ttl = input.ttlSeconds ?? 300;
  if (!Number.isInteger(ttl) || ttl < 1 || ttl > MAX_CONFIRMATION_SECONDS) {
    throw new Error(`ttlSeconds must be an integer from 1 to ${MAX_CONFIRMATION_SECONDS}`);
  }
  const words = `Confirm one ${input.action}${input.counterparty ? ` with ${input.counterparty}` : ''}${input.account ? `, account ${input.account.iban} (${input.account.name})` : ''}`;
  return createMandate({
    agentJwk: input.agentJwk,
    actions: [input.action],
    ...(input.counterparty ? { counterparties: [input.counterparty] } : {}),
    ...(input.account ? { accounts: [input.account] } : {}),
    ...(input.nbf !== undefined ? { nbf: input.nbf } : {}),
    ttlSeconds: ttl,
    purpose: input.purpose ?? words,
  });
}

/** Builds and validates a mandate. Throws on invalid input. */
export function createMandate(input: MandateInput, policy: PolicyOptions = {}): Mandate {
  const nbf = input.nbf ?? nowSeconds();
  const exp = input.exp ?? nbf + (input.ttlSeconds ?? 7 * 24 * 3600);
  const mandate: Mandate = {
    v: MANDATE_VERSION,
    id: input.id ?? randomUUID(),
    agent: { jwk: input.agentJwk },
    actions: input.actions,
    ...(input.counterparties ? { counterparties: input.counterparties } : {}),
    ...(input.accounts ? { accounts: input.accounts.map((a) => ({ iban: a.iban, name: a.name })) } : {}),
    ...(input.limits ? { limits: input.limits } : {}),
    nbf,
    exp,
    ...(input.maxDepth !== undefined ? { delegation: { max_depth: input.maxDepth } } : {}),
    ...(input.purpose ? { purpose: input.purpose } : {}),
    ...(input.status ? { status: input.status } : {}),
    ...(input.catalog ? { catalog: { uri: input.catalog.uri, hash: input.catalog.hash, profile: input.catalog.profile } } : {}),
  };
  const errors = validateMandate(mandate, policy);
  if (errors.length) throw new Error(`invalid mandate: ${errors.join('; ')}`);
  return mandate;
}

/**
 * Wraps a mandate as OpenID4VP transaction data, base64url-encoded.
 * This exact string goes in the wallet request; its hash comes back in the key binding JWT.
 */
export function encodeMandateTransactionData(mandate: Mandate, credentialId = 'pid'): string {
  const td: MandateTransactionData = { type: TX_DATA_TYPE, credential_ids: [credentialId], mandate };
  return base64url(canonicalize(td));
}

/**
 * Signs a narrower mandate for a sub-agent with the parent agent's key.
 * Throws if the child would widen the parent's authority.
 */
export async function delegateMandate(params: {
  parent: Mandate;
  parentAgentKey: SigningKey;
  child: Mandate;
  policy?: PolicyOptions;
}): Promise<string> {
  const { parent, parentAgentKey, child, policy } = params;
  const errors = validateMandate(child, policy);
  if (errors.length) throw new Error(`invalid child mandate: ${errors.join('; ')}`);
  if ('catalog' in child) throw new Error('a delegated mandate may not name a catalog: the profile binds the root');
  if (!allowsDelegation(parent)) throw new Error('parent mandate does not allow sub-delegation');
  const violations = attenuationViolations(parent, child);
  if (violations.length) throw new Error(`child widens parent authority: ${violations.join('; ')}`);
  const payload: DelegationPayload = {
    mandate: child,
    parent_id: parent.id,
    parent_hash: mandateHash(parent),
    iat: nowSeconds(),
  };
  return signCompactJwt(payload as unknown as Record<string, unknown>, { alg: 'ES256', typ: DELEGATION_TYP }, parentAgentKey);
}

/**
 * Same as `delegateMandate`, with the same checks, but issues the delegation as a Delegate SD-JWT
 * (draft-ietf-oauth-delegate-sd-jwt) in the Plenipo profile: a KB-SD-JWT+KB signed by the parent agent
 * whose Delegate Payload carries the child mandate as plainly visible claims and binds the child agent
 * key in `cnf`. See docs/delegation.md.
 */
export async function delegateMandateSdJwt(params: {
  parent: Mandate;
  parentAgentKey: SigningKey;
  child: Mandate;
  policy?: PolicyOptions;
}): Promise<string> {
  const { parent, parentAgentKey, child, policy } = params;
  const errors = validateMandate(child, policy);
  if (errors.length) throw new Error(`invalid child mandate: ${errors.join('; ')}`);
  if ('catalog' in child) throw new Error('a delegated mandate may not name a catalog: the profile binds the root');
  if (!allowsDelegation(parent)) throw new Error('parent mandate does not allow sub-delegation');
  const violations = attenuationViolations(parent, child);
  if (violations.length) throw new Error(`child widens parent authority: ${violations.join('; ')}`);
  return issueDelegateSdJwt(
    { mandate: child, parent_id: parent.id, parent_hash: mandateHash(parent), iat: nowSeconds() },
    parentAgentKey,
  );
}
