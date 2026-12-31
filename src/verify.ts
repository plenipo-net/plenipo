import { calculateJwkThumbprint, decodeJwt, importJWK, jwtVerify } from 'jose';
import { mandateHash } from './encoding.js';
import { DelegationError, isSdJwtDelegation, verifyDelegateSdJwt, type DelegationFormat } from './delegate-sdjwt.js';
import { argsHash, chainHash } from './invocation.js';
import { MAX_CONFIRMATION_SECONDS, nowSeconds } from './mandate.js';
import { InMemoryNonceStore, InMemoryRevocationRegistry, InMemorySpendCheckpoints, InMemorySpendingLedger, type NonceStore, type RevocationRegistry, type SpendCheckpoints, type SpendingLedger } from './registry.js';
import { duplicateScope, idempotencyScope, similarPaymentScope, InMemoryIdempotencyStore, requestFingerprint, type IdempotencyRecord, type IdempotencyStore } from './idempotency.js';
import type { RepresentationVerifyOptions } from './legal.js';
import { findProfile, profileViolations, type LoadedCatalog } from './catalog.js';
import { checkAttestationCertificates, checkAttestationStatus, checkPidStatus, RootError, verifyRoot, type EmandateVerifyOptions } from './root.js';
import { checkStatus, StatusUnavailableError, httpsOrigin, type StatusFetcher, type StatusListCache } from './status.js';
import { checkChainRevocation, TrustError, type TrustConfig } from './trust.js';
import type { CertificateRevocationOptions } from './x509-revocation.js';
import {
  allowsDelegation,
  anyActionCovers,
  attenuationViolations,
  counterpartyAllowed,
  validateInvocationPayload,
  validateMandate,
  normalizeIban,
  periodLedgerKey,
  MAX_DEPTH,
  PERIOD_LIMITS,
  type PolicyOptions,
} from './scope.js';
import {
  DELEGATION_TYP,
  INVOCATION_TYP,
  type Amount,
  type Decision,
  type DelegationPayload,
  type DenyCode,
  type InvocationPayload,
  type Mandate,
  type MandateChain,
  type PayeeAccount,
  type RootAuthorization,
  type PathEntry,
  type TrustedIssuer,
} from './types.js';

export interface VerifyOptions {
  /** PID providers trusted by explicit key. Use this or `trustAnchors`, or both. */
  trustedIssuers?: TrustedIssuer[];
  /** PEM certificates of the CAs on the PID provider trusted lists; PIDs are trusted through their x5c chain. */
  trustAnchors?: string[];
  /** Certificate policy OIDs the PID provider certificate must carry; see `TrustConfig.requiredPolicyOids`. */
  requiredPolicyOids?: string[];
  /** Extended key usage OIDs the PID provider certificate must carry when it has an EKU; see `TrustConfig.requiredEkus`. */
  requiredEkus?: string[];
  /** Checks the PID status list when the PID has one. Default `check`; `skip` only for offline tests. */
  pidStatus?: 'check' | 'skip';
  /** Who may sign the PID status list when it is not the PID provider; see `RootOptions.pidStatusTrust`. */
  pidStatusTrust?: TrustConfig;
  /** Refuse PIDs without a status list entry, unless their provider opts out; see `RootOptions.requirePidStatus`. Default true. */
  requirePidStatus?: boolean;
  /** x5c-trusted PID providers whose PIDs carry no status entry; see `RootOptions.pidProvidersWithoutStatus`. */
  pidProvidersWithoutStatus?: string[];
  /**
   * CRL/OCSP checking of the PID provider certificate path (and of the PID status list signer when it is
   * trusted under the same anchors). Default off. It runs after the invocation and scope checks, like status
   * lists, so an unauthenticated caller causes no network traffic. `hard-fail` is recommended in production.
   */
  certificateRevocation?: CertificateRevocationOptions;
  /**
   * Who may sign the status lists that mandates point to. Required when a mandate carries `status`.
   * The signer must be named for the status list origin (its `iss` in `trustedIssuers`, or a certificate
   * naming the origin), and lists are fetched only from `statusOrigins`, or from the origins of
   * `trustedIssuers` when `statusOrigins` is absent. Any other URI is refused without a request.
   */
  mandateStatusTrust?: TrustConfig;
  /**
   * Agent platforms whose wallet requests this relying party accepts, as key binding `aud` values: the
   * OpenID4VP client_id, and `origin:<origin>` for roots obtained over the Digital Credentials API, which
   * are bound to the caller's origin. When absent, a root obtained by any platform is accepted.
   */
  acceptedRootAudiences?: string[];
  /** Fetches status list tokens. Default: HTTPS GET. */
  statusFetcher?: StatusFetcher;
  statusCache?: StatusListCache;
  /**
   * Maximum age, in seconds, of a cached status list (PID, attestations, mandates) for this verification.
   * A cached list obtained earlier is fetched again, and the fetcher asks HTTP caches for a copy no older
   * than that. Set it on calls that move money, so a revocation takes effect within this bound instead of
   * the cache lifetime; `0` checks the origin on every call. Default: the cache decides.
   */
  maxStatusAgeSeconds?: number;
  /**
   * Reads a mandate's status list again once enough money has been asked for since the last read, whatever its
   * age: `afterSpend` in minor units of the invocation currency. `checkpoints` keeps, per mandate and currency, a
   * running total of every amount verified under the mandate that never goes down (refusals, releases and
   * failures included), and the total at the last fresh read of the list; `InMemorySpendCheckpoints` for one
   * process, or a shared store whose `add` is atomic. A revoked mandate then pays at most about `afterSpend` per
   * currency before the verifier sees the revocation, also when the agent sends payments in parallel or has
   * payments fail on purpose, while small payments on a quiet mandate keep using the cached list. Works with
   * `maxStatusAgeSeconds`: the list is read again when either says so. A forced read asks HTTP caches for a fresh
   * copy but cannot make them honour it: pair this with `mandateStatusMaxSignedAgeSeconds`. The bound holds per
   * checkpoint store, so instances that each keep their own multiply it. Calls without an amount are not
   * affected. Off by default.
   */
  statusRecheck?: { afterSpend: number; checkpoints: SpendCheckpoints };
  /**
   * Refuses, as STATUS_UNAVAILABLE, a mandate status list fetched now whose `iat` is older than this many
   * seconds: a cache on the way served an old copy. For lists the service signs itself, with a bound no shorter
   * than how long it reuses a signed token (`ManagedStatusList` re-signs at least once per `ttl`, 60 s by
   * default). Never for lists signed rarely; PID and attestation lists are not affected. Off by default.
   */
  mandateStatusMaxSignedAgeSeconds?: number;
  /**
   * Keeps idempotency keys (see `src/idempotency.ts`). Needed to accept an invocation that carries `idem`:
   * without a store the key would have no effect and a retry would run again, so such an invocation is
   * refused with CONFIGURATION. On ALLOW the decision carries `idempotency`, the attempt the caller must end.
   */
  idempotency?: IdempotencyStore;
  /**
   * Refuse a call that moves money unless its invocation carries `idem` (IDEMPOTENCY_REQUIRED). An agent that
   * retries without a key pays twice whenever it did not learn the outcome of the first attempt. Needs
   * `idempotency`. A call moves money unless `expected.amount` is `null`; with no `expected`, when the
   * invocation declares an amount. Implied by `strict` for money calls.
   */
  requireIdempotency?: boolean;
  /**
   * Remembers the payments this service ran, by root mandate, action, counterparty, amount and arguments
   * (`duplicateScope`), and refuses an identical payment while a record is held (DUPLICATE_SUSPECTED): the
   * same bill signed twice by an agent, or retried with a new `idem`. Records of executed payments last for
   * the store's `retentionSeconds`, which is the duplicate window; give this option its own store when the
   * window should differ from the idempotency retention. A new mandate approved by the person starts a new
   * scope, which is how a person confirms that an identical payment is wanted.
   * On ALLOW the decision carries `duplicate`, the attempt the caller must end like `idempotency`.
   */
  duplicates?: IdempotencyStore;
  /**
   * Remembers the payments this service ran by root mandate, action, counterparty, account and amount, without
   * the arguments (`similarPaymentScope`), and asks for a wallet confirmation of a payment that matches one held
   * (CONFIRMATION_REQUIRED, then the confirmation of `limits.confirm_above`): the same invoice entered twice in
   * accounting under two numbers reaches the service as two payments with different remittance information,
   * which `duplicates` lets through. Repeats that are wanted (rent, fees, subscriptions) pass with the person's
   * confirmation. The store's `retentionSeconds` is the window; give this option its own store. Off by default,
   * and optional under `strict`, since the right window depends on the service.
   * On ALLOW the decision carries `similar`, the attempt the caller must end like `duplicate`.
   */
  similarPayments?: IdempotencyStore;
  /**
   * Policy for services that move money (default off). On every call it requires a complete `expected`
   * (action, counterparty, amount and args, `null` where the call has none). On calls that move money it
   * requires `ledger`, `idempotency` and `duplicates`, implies `requireIdempotency`, refuses chains where no
   * mandate restricts payees or sets a total and mandates with wildcard payee patterns (MANDATE_TOO_BROAD),
   * refuses punycode payees (COUNTERPARTY_NOT_PERMITTED), and checks status lists no older than
   * `maxStatusAgeSeconds` (default 30) unless `maxStatusAgeSeconds` is set on these options. It refuses
   * in-memory stores (CONFIGURATION) unless `singleInstance` says the service is a single process.
   */
  strict?: boolean | StrictOptions;
  /**
   * The wallet confirmation of this payment, presented by the agent with the invocation, when the amount is
   * above `limits.confirm_above` of a mandate in the chain: the root authorization of a one-time mandate built
   * with `createPaymentConfirmation` (spec section 6.2). Ignored when no confirmation is needed.
   */
  confirmation?: RootAuthorization;
  /** This relying party's identifier; must equal the invocation `aud`. */
  audience: string;
  /** Single-use nonce store. Required: without it a captured invocation could be replayed. */
  nonces: NonceStore;
  /** Current time in seconds; defaults to now. */
  now?: number;
  /** Maximum age of an invocation in seconds. Default 120. */
  maxInvocationAgeSeconds?: number;
  /** Clock skew tolerated on `nbf` and invocation `iat`, in seconds. Default 60. Never applied to `exp`. */
  skewSeconds?: number;
  revocation?: RevocationRegistry;
  /** Required when any mandate in the chain has a total, a limit per period or a count of payments. */
  ledger?: SpendingLedger;
  policy?: PolicyOptions;
  acceptedPidVcts?: string[];
  /** PID claims the wallet must have disclosed, e.g. ['given_name', 'family_name']. */
  requiredPrincipalClaims?: string[];
  /**
   * What the relying party is actually about to do. Each field given must match the invocation exactly.
   * Use it whenever the invocation is not checked against the call by other means.
   */
  expected?: {
    action?: string;
    /**
     * The counterparty of the call, or `null` to declare that the operation has none (a balance read,
     * blocking a card). With `null` the invocation must not declare a counterparty. Counterparty
     * restrictions of the mandates are lifted only when `amount` is `null` too: a call that may move money
     * under a mandate restricted to some counterparties is refused (COUNTERPARTY_NOT_PERMITTED), since money
     * that leaves without a payee the relying party can name could go anywhere (a card top-up, fund units).
     */
    counterparty?: string | null;
    /**
     * The amount of the call, or `null` to declare that the operation moves no money. With `null` the
     * invocation must not declare an amount, and no spending limit of the chain applies to this call: no
     * per-operation check, no total, no reservation. Declare `null` only for operations that cannot move
     * money in any way; the relying party is the one that knows.
     */
    amount?: Amount | null;
    args?: unknown;
    /**
     * The account the service is about to pay, as an IBAN. Required on calls that move money when a mandate of
     * the chain lists `accounts`: the account must be one of them on every such mandate. Unlike the other
     * fields it is not compared with the invocation: the agent names a payee, the service knows the account,
     * and the person approved the account. Ignored when no mandate lists accounts.
     */
    account?: string | null;
  };
  /** How TS12 e-mandate roots are accepted; see `EmandateVerifyOptions`. */
  emandate?: EmandateVerifyOptions;
  /** Trust and policy for representation attestations; required for mandates on behalf of a legal person. */
  representation?: RepresentationVerifyOptions;
  /**
   * Catalog versions this service accepts, each verified by `loadCatalog` (spec section 2.5). A root mandate that
   * names a catalog is refused with `CATALOG_UNKNOWN` unless one of these has its URI and hash and the profile it
   * names, and with `PROFILE_EXCEEDED` when it goes beyond that profile. Nothing is fetched while verifying.
   */
  catalogs?: LoadedCatalog[];
  /** Refuse, with `CATALOG_UNKNOWN`, a root mandate that names no catalog. Default false. */
  requireCatalog?: boolean;
  /**
   * Delegation link formats accepted in a chain. Default `['jws']`. Add `'sd-jwt'` to accept Delegate
   * SD-JWT links, which are experimental (see `plenipo/experimental`).
   */
  delegationFormats?: DelegationFormat[];
}

export interface StrictOptions {
  /** Accept mandates whose payees are wildcard patterns (`*.example.com`). Default false. */
  allowWildcardCounterparties?: boolean;
  /** Accept payees with punycode labels (`xn--`), which a person may read as another name. Default false. */
  allowPunycodeCounterparties?: boolean;
  /** Maximum age of a status list on money calls when `maxStatusAgeSeconds` is not set. Default 30. */
  maxStatusAgeSeconds?: number;
  /**
   * The service runs as one process, so in-memory stores see every call. Default false: strict mode refuses
   * the in-memory nonce store, ledger, idempotency and duplicate stores and revocation registry, with which a
   * second instance, or the same one after a restart, accepts a replay or spends a total again.
   */
  singleInstance?: boolean;
}

/**
 * The ledger unit in which `limits.max_operations` counts payments: ISO 4217 `XXX`, "no currency", so it never
 * meets a spending total, which is kept per currency.
 */
export const OPERATIONS_UNIT = 'XXX';

/** Default bound on the age of a status list for money calls under `strict`, in seconds. */
export const DEFAULT_STRICT_STATUS_AGE_SECONDS = 30;

class Deny extends Error {
  constructor(
    readonly code: DenyCode,
    message: string,
    readonly at?: number,
    /** Internal detail for logs; never sent to the caller by the MCP guard. */
    readonly detail?: string,
    /** With ALREADY_EXECUTED: the stored result of the attempt that ran. */
    readonly replay?: { result?: string },
  ) {
    super(message);
  }
}

/** The part of a shared ledger that tells what became of a reservation (Postgres and Redis ledgers have it). */
interface ReservationLookup {
  reservation(id: string): Promise<{ state: string } | undefined>;
}

function canLookUp(ledger: SpendingLedger | undefined): ledger is SpendingLedger & ReservationLookup {
  return typeof (ledger as Partial<ReservationLookup> | undefined)?.reservation === 'function';
}

/**
 * Claims the idempotency key of an invocation for this attempt, or explains why it cannot run. A key held by
 * an attempt of unknown outcome follows the ledger when it can: a committed reservation means the action
 * ran, a released one means it did not (the ledger releases only on certainty), which frees the key. The
 * record is then read again, so the answer always describes the key as it is now.
 */
async function claimIdempotencyKey(
  store: IdempotencyStore,
  key: string,
  fingerprint: string,
  ledger: SpendingLedger | undefined,
  consumeNonce: () => Promise<void>,
): Promise<{ key: string; attempt: string }> {
  const alreadyExecuted = async (record: IdempotencyRecord | undefined): Promise<never> => {
    // The retry is a fresh invocation: burning its nonce keeps a copied retry from reading the result again.
    await consumeNonce();
    throw new Deny('ALREADY_EXECUTED', 'an earlier attempt with this idempotency key already executed', undefined, undefined, {
      ...(record?.result !== undefined ? { result: record.result } : {}),
    });
  };
  // Every refusal below answers a fresh retry: its nonce is spent, so a copy of it cannot come back later,
  // once the first attempt has executed, to read the stored result.
  const refuse = async (code: DenyCode, message: string): Promise<never> => {
    await consumeNonce();
    throw new Deny(code, message);
  };
  for (let round = 0; round < 3; round++) {
    const claim = await store.claim(key, fingerprint);
    if (claim.claimed) return { key, attempt: claim.attempt };
    const record = claim.record;
    if (record.fingerprint !== fingerprint) {
      return refuse('IDEMPOTENCY_CONFLICT', 'the idempotency key was already used for a different request');
    }
    if (record.state === 'executed') return alreadyExecuted(record);
    if (record.state === 'in_progress') {
      return refuse('IDEMPOTENCY_IN_PROGRESS', 'an attempt with this idempotency key is still running');
    }
    // Unknown outcome, or an abandoned attempt. The ledger settles it only for the attempt that held the key
    // when it was read: `resolve` is compare-and-set on that attempt, so a concurrent retry that has already
    // freed and taken the key is never released or marked by this one.
    if (record.reservation !== undefined && canLookUp(ledger)) {
      const info = await ledger.reservation(record.reservation);
      if (info?.state === 'committed') {
        await store.resolve(key, 'executed', record.attempt);
        continue;
      }
      if (info?.state === 'released') {
        await store.resolve(key, 'not_executed', record.attempt);
        continue;
      }
    }
    return refuse('IDEMPOTENCY_UNRESOLVED', 'the outcome of an earlier attempt with this idempotency key is not known yet');
  }
  // The record changed under us twice (a concurrent retry freed and took the key): it is in use.
  return refuse('IDEMPOTENCY_IN_PROGRESS', 'an attempt with this idempotency key is still running');
}

/**
 * Claims the duplicate record of a payment for this attempt. A record held by an attempt that ran, is
 * running or ended with an unknown outcome means the same payment may already have left: DUPLICATE_SUSPECTED.
 * An unknown outcome follows the ledger when it can, as for idempotency keys: a released reservation frees
 * the record, a committed one marks it executed.
 */
async function claimDuplicate(
  store: IdempotencyStore,
  key: string,
  fingerprint: string,
  ledger: SpendingLedger | undefined,
  consumeNonce: () => Promise<void>,
): Promise<{ key: string; attempt: string }> {
  // As for idempotency refusals, the nonce is spent first: a captured copy of the call is answered REPLAY.
  const refuse = async (message: string): Promise<never> => {
    await consumeNonce();
    throw new Deny('DUPLICATE_SUSPECTED', message);
  };
  for (let round = 0; round < 3; round++) {
    const claim = await store.claim(key, fingerprint);
    if (claim.claimed) return { key, attempt: claim.attempt };
    const record = claim.record;
    if (record.state === 'unknown' && record.reservation !== undefined && canLookUp(ledger)) {
      const info = await ledger.reservation(record.reservation);
      if (info?.state === 'released') {
        await store.resolve(key, 'not_executed', record.attempt);
        continue;
      }
      if (info?.state === 'committed') await store.resolve(key, 'executed', record.attempt);
    }
    const when = record.state === 'in_progress' ? 'is running now' : record.state === 'executed' ? 'already ran' : 'may already have run';
    return refuse(`an identical payment under this mandate ${when}`);
  }
  return refuse('an identical payment under this mandate is running now');
}

/**
 * True when a catalog this service holds marks an entry covering `action` with `confirm: "always"`. Every held
 * version counts, expired ones included: a mandate built under no catalog, or under another, gets no way around
 * a confirmation the service asks for that action.
 */
function actionAlwaysConfirmed(catalogs: LoadedCatalog[] | undefined, action: string): boolean {
  return (catalogs ?? []).some((c) => c.payload.entries.some((e) => e.confirm === 'always' && anyActionCovers([e.action], action)));
}

/**
 * True when the similar-payment store holds a payment that ran, is running or may have run for `key`. An
 * attempt of unknown outcome whose ledger reservation was released did not run, and is freed on the way.
 */
async function similarHeld(store: IdempotencyStore, key: string, ledger: SpendingLedger | undefined): Promise<boolean> {
  const record = await store.get(key);
  if (!record) return false;
  if (record.state === 'unknown' && record.reservation !== undefined && canLookUp(ledger)) {
    const info = await ledger.reservation(record.reservation);
    if (info?.state === 'released') {
      await store.resolve(key, 'not_executed', record.attempt);
      return false;
    }
    if (info?.state === 'committed') await store.resolve(key, 'executed', record.attempt);
  }
  return true;
}

/** True when a host name has a punycode label (`xn--`). */
function hasPunycodeLabel(host: string): boolean {
  return host.split('.').some((label) => label.startsWith('xn--'));
}

/**
 * Verifies a wallet confirmation (spec section 6.2): a root authorization, from a trusted PID provider, of a
 * one-time mandate for exactly the invocation's action, payee, amount and account, given to the leaf agent's
 * key, valid now for at most MAX_CONFIRMATION_SECONDS, approved by the person who approved the chain. For a
 * call that moves no money (an action a catalog marks `confirm: "always"`), the mandate names the action, the
 * payee when the call has one, the account when the service names one, and no limits.
 */
async function verifyConfirmation(
  c: RootAuthorization,
  ctx: {
    opts: VerifyOptions;
    now: number;
    skew: number;
    root: Awaited<ReturnType<typeof verifyRoot>>;
    leaf: Mandate;
    inv: InvocationPayload;
    /** The confirmed call moves money: the confirmation names its amount. Otherwise it names no amount. */
    payment: boolean;
    account: PayeeAccount | undefined;
  },
): Promise<{ mandate: Mandate; approvedAt: number; spendKey: string }> {
  const { opts, now, skew, root, leaf, inv } = ctx;
  const bad = (why: string, detail?: string): never => {
    throw new Deny('CONFIRMATION_INVALID', `the confirmation ${why}`, undefined, detail);
  };
  if (!c || typeof c !== 'object' || c.presentations !== undefined || c.mandate !== undefined) bad('is not a plain wallet approval');
  let r: Awaited<ReturnType<typeof verifyRoot>>;
  try {
    // The PID status of the person was checked for the chain; this presentation proves the same person again.
    r = await verifyRoot(c, {
      trustedIssuers: opts.trustedIssuers,
      trustAnchors: opts.trustAnchors,
      requiredPolicyOids: opts.requiredPolicyOids,
      requiredEkus: opts.requiredEkus,
      now,
      acceptedVcts: opts.acceptedPidVcts,
      skewSeconds: skew,
      pidStatus: 'skip',
    });
  } catch (e) {
    if (e instanceof RootError) return bad('does not verify', e.message);
    throw e;
  }
  if (opts.acceptedRootAudiences && !opts.acceptedRootAudiences.includes(r.keyBinding.aud as string)) bad('was obtained by a platform this service does not accept');
  const m = r.mandate;
  if (validateMandate(m, opts.policy).length) bad('is not a valid mandate');
  if (r.pidIssuer !== root.pidIssuer) bad('comes from another PID provider');
  const claims = Object.entries(root.principal);
  if (!claims.length || claims.some(([k, v]) => JSON.stringify(r.principal[k]) !== JSON.stringify(v))) bad('was approved by another person');
  const [a, b] = await Promise.all([calculateJwkThumbprint(m.agent.jwk, 'sha256'), calculateJwkThumbprint(leaf.agent.jwk, 'sha256')]);
  if (a !== b) bad('is for another agent');
  const l = m.limits;
  const sameCounterparty =
    inv.counterparty === undefined ? m.counterparties === undefined : m.counterparties?.length === 1 && m.counterparties[0] === inv.counterparty;
  const sameAmount = ctx.payment
    ? !!l &&
      !!inv.amount &&
      l.currency === inv.amount.currency &&
      l.per_operation === inv.amount.value &&
      l.total === inv.amount.value &&
      l.max_operations === 1 &&
      !PERIOD_LIMITS.some((k) => l[k] !== undefined)
    : l === undefined;
  if (
    m.actions.length !== 1 ||
    m.actions[0] !== inv.action ||
    (ctx.payment ? inv.counterparty === undefined || !sameCounterparty : !sameCounterparty) ||
    !sameAmount ||
    (m.delegation?.max_depth ?? 0) !== 0 ||
    m.principal !== undefined
  ) {
    bad(ctx.payment ? 'is for another payment' : 'is for another call');
  }
  if (ctx.account) {
    // A payment names the approved account with its holder; a call that moves no money names only the IBAN.
    const sameName = !ctx.payment || m.accounts?.[0]?.name === ctx.account.name;
    if (m.accounts?.length !== 1 || m.accounts[0].iban !== ctx.account.iban || !sameName) bad('is for another account');
  } else if (!ctx.payment && m.accounts !== undefined) {
    bad('names an account the service does not name');
  }
  if (m.exp - m.nbf > MAX_CONFIRMATION_SECONDS) bad(`lasts more than ${MAX_CONFIRMATION_SECONDS} seconds`);
  if (now + skew < m.nbf || now >= m.exp) bad('is not valid now');
  return { mandate: m, approvedAt: r.approvedAt, spendKey: `plenipo-confirmation:${mandateHash(m)}` };
}

function statusOriginsOf(trust: TrustConfig): string[] {
  if (trust.statusOrigins) return trust.statusOrigins;
  return (trust.trustedIssuers ?? []).map((t) => httpsOrigin(t.iss)).filter((o): o is string => o !== undefined);
}

/** Payload members of a JWS delegation. */
const JWS_DELEGATION_MEMBERS = ['mandate', 'parent_id', 'parent_hash', 'iat'];

function entry(m: Mandate, depth: number): PathEntry {
  return { depth, mandate_id: m.id, actions: m.actions, exp: m.exp };
}

/**
 * Verifies a mandate chain and an invocation, and decides whether the agent may act.
 * Never throws for authorization failures: it returns DENY with a code and a reason.
 * On ALLOW with a `reservation`, the caller must commit or release it on the ledger.
 */
export async function verifyAuthorization(
  chain: MandateChain,
  invocation: string,
  opts: VerifyOptions,
): Promise<Decision> {
  const path: PathEntry[] = [];
  // Set once the invocation is verified (signature, shape, chain, audience, freshness), for the DENY decisions after it.
  let verifiedInvocation: InvocationPayload | undefined;
  try {
    if (!opts?.nonces) throw new Deny('CONFIGURATION', 'a nonce store is required to prevent replay');
    const strict: StrictOptions | undefined = opts.strict ? (opts.strict === true ? {} : opts.strict) : undefined;
    if (strict) {
      if (!strict.singleInstance) {
        const inMemory = [
          opts.nonces instanceof InMemoryNonceStore && 'nonces',
          opts.ledger instanceof InMemorySpendingLedger && 'ledger',
          opts.idempotency instanceof InMemoryIdempotencyStore && 'idempotency',
          opts.duplicates instanceof InMemoryIdempotencyStore && 'duplicates',
          opts.similarPayments instanceof InMemoryIdempotencyStore && 'similarPayments',
          opts.revocation instanceof InMemoryRevocationRegistry && 'revocation',
          opts.statusRecheck?.checkpoints instanceof InMemorySpendCheckpoints && 'statusRecheck.checkpoints',
        ].filter((x): x is string => typeof x === 'string');
        if (inMemory.length) {
          throw new Deny('CONFIGURATION', `strict mode refuses in-memory stores (${inMemory.join(', ')}) unless singleInstance is set`);
        }
      }
      const e = opts.expected;
      if (!e || e.action === undefined || e.counterparty === undefined || e.amount === undefined || e.args === undefined) {
        throw new Deny('CONFIGURATION', 'strict mode needs expected action, counterparty, amount and args (null where the call has none)');
      }
      if (e.amount !== null) {
        if (!opts.ledger) throw new Deny('CONFIGURATION', 'strict mode needs a ledger on calls that move money');
        if (!opts.idempotency) throw new Deny('CONFIGURATION', 'strict mode needs an idempotency store on calls that move money');
        if (!opts.duplicates) throw new Deny('CONFIGURATION', 'strict mode needs a duplicate store on calls that move money');
      }
    }
    if (opts.requireIdempotency && !opts.idempotency) throw new Deny('CONFIGURATION', 'requireIdempotency needs an idempotency store');
    const strictMoney = strict !== undefined && opts.expected?.amount !== null;
    const maxStatusAge =
      opts.maxStatusAgeSeconds ?? (strictMoney ? (strict!.maxStatusAgeSeconds ?? DEFAULT_STRICT_STATUS_AGE_SECONDS) : undefined);
    if (maxStatusAge !== undefined && (typeof maxStatusAge !== 'number' || !Number.isFinite(maxStatusAge) || maxStatusAge < 0)) {
      throw new Deny('CONFIGURATION', 'maxStatusAgeSeconds must be a non-negative number of seconds');
    }
    const statusAge = maxStatusAge !== undefined ? { maxStatusAgeSeconds: maxStatusAge } : {};
    const recheck = opts.statusRecheck;
    if (recheck !== undefined) {
      if (typeof recheck !== 'object' || recheck === null || !Number.isSafeInteger(recheck.afterSpend) || recheck.afterSpend < 0) {
        throw new Deny('CONFIGURATION', 'statusRecheck.afterSpend must be a non-negative integer in minor units');
      }
      const c = recheck.checkpoints;
      if (!c || typeof c.get !== 'function' || typeof c.set !== 'function' || typeof c.add !== 'function') {
        throw new Deny('CONFIGURATION', 'statusRecheck needs checkpoints with get, set and add');
      }
    }
    const maxSignedAge = opts.mandateStatusMaxSignedAgeSeconds;
    if (maxSignedAge !== undefined && (typeof maxSignedAge !== 'number' || !Number.isFinite(maxSignedAge) || maxSignedAge < 0)) {
      throw new Deny('CONFIGURATION', 'mandateStatusMaxSignedAgeSeconds must be a non-negative number of seconds');
    }
    const now = opts.now ?? nowSeconds();
    const skew = opts.skewSeconds ?? 60;
    // A nonce must be remembered for as long as an invocation carrying it can still be accepted.
    const retention = opts.nonces.retentionSeconds;
    if (typeof retention === 'number' && retention < (opts.maxInvocationAgeSeconds ?? 120) + skew) {
      throw new Deny('CONFIGURATION', 'the nonce store forgets nonces before invocations expire');
    }

    if (!chain || typeof chain !== 'object' || !Array.isArray(chain.delegations)) {
      throw new Deny('MALFORMED', 'chain must have root and delegations');
    }
    if (chain.delegations.length > MAX_DEPTH) throw new Deny('MALFORMED', `chain longer than ${MAX_DEPTH} delegations`);
    if (typeof invocation !== 'string') throw new Deny('MALFORMED', 'invocation must be a compact JWS');

    // 1. Root
    let root;
    try {
      root = await verifyRoot(chain.root, {
        trustedIssuers: opts.trustedIssuers,
        trustAnchors: opts.trustAnchors,
        requiredPolicyOids: opts.requiredPolicyOids,
        requiredEkus: opts.requiredEkus,
        now,
        acceptedVcts: opts.acceptedPidVcts,
        skewSeconds: skew,
        pidStatus: opts.pidStatus === 'skip' ? 'skip' : 'defer',
        requirePidStatus: opts.requirePidStatus,
        pidProvidersWithoutStatus: opts.pidProvidersWithoutStatus,
        statusFetcher: opts.statusFetcher,
        statusCache: opts.statusCache,
        emandate: opts.emandate,
        representation: opts.representation,
        attestationStatus: 'defer',
      });
    } catch (e) {
      if (e instanceof RootError) throw new Deny(e.code, e.message, 0, e.detail);
      throw e;
    }
    if (opts.acceptedRootAudiences && !opts.acceptedRootAudiences.includes(root.keyBinding.aud as string)) {
      throw new Deny('ROOT_INVALID', 'the root was obtained by a platform this service does not accept', 0);
    }
    const rootProblems = validateMandate(root.mandate, opts.policy);
    if (rootProblems.length) {
      const code: DenyCode = rootProblems.some((p) => p.includes('lifetime')) ? 'LIFETIME_POLICY' : 'MALFORMED';
      throw new Deny(code, `root mandate: ${rootProblems.join('; ')}`, 0);
    }
    if (root.pidExp !== undefined && root.mandate.exp > root.pidExp) {
      throw new Deny('LIFETIME_POLICY', 'root mandate outlives the PID that authorised it', 0);
    }
    for (const claim of opts.requiredPrincipalClaims ?? []) {
      if (root.principal[claim] === undefined) throw new Deny('ROOT_INVALID', `the wallet did not disclose ${claim}`, 0);
    }
    // The catalog the root names: an exact version this service holds, and a mandate within its profile.
    let catalogUsed: { uri: string; version: number; profile: string } | undefined;
    const ref = root.mandate.catalog;
    if (ref) {
      const held = (opts.catalogs ?? []).find((c) => c.uri === ref.uri && c.hash === ref.hash);
      if (!held) throw new Deny('CATALOG_UNKNOWN', `the root mandate names a catalog version this service does not hold (${ref.uri})`, 0);
      if (held.payload.exp !== undefined && now >= held.payload.exp) {
        throw new Deny('CATALOG_UNKNOWN', `catalog version ${held.version} of ${ref.uri} has expired`, 0);
      }
      if (!findProfile(held, ref.profile)) throw new Deny('CATALOG_UNKNOWN', `catalog ${ref.uri} has no profile ${ref.profile}`, 0);
      const outside = profileViolations(root.mandate, held, ref.profile);
      if (outside.length) throw new Deny('PROFILE_EXCEEDED', `the root mandate goes beyond profile ${ref.profile}: ${outside.join('; ')}`, 0);
      catalogUsed = { uri: held.uri, version: held.version, profile: ref.profile };
    } else if (opts.requireCatalog) {
      throw new Deny('CATALOG_UNKNOWN', 'this service accepts only mandates built under one of its catalog profiles', 0);
    }
    const mandates: Mandate[] = [root.mandate];
    path.push(entry(root.mandate, 0));

    // 2. Delegations
    for (let i = 0; i < chain.delegations.length; i++) {
      const depth = i + 1;
      const parent = mandates[i];
      let payload: DelegationPayload;
      const token = chain.delegations[i];
      if (isSdJwtDelegation(token)) {
        if (!(opts.delegationFormats ?? ['jws']).includes('sd-jwt')) {
          throw new Deny('MALFORMED', `delegation ${depth} is a Delegate SD-JWT, which this verifier does not accept`, depth);
        }
        try {
          payload = await verifyDelegateSdJwt(token, parent.agent.jwk);
        } catch (e) {
          if (!(e instanceof DelegationError)) throw e;
          const reason = e.code === 'MALFORMED' ? `delegation ${depth}: ${e.message}` : `delegation ${depth} is not signed by the parent agent: ${e.message}`;
          throw new Deny(e.code, reason, depth, e.detail);
        }
      } else {
        try {
          const key = await importJWK(parent.agent.jwk, 'ES256');
          const res = await jwtVerify(token, key, { typ: DELEGATION_TYP, algorithms: ['ES256'] });
          payload = res.payload as unknown as DelegationPayload;
        } catch (e) {
          throw new Deny('DELEGATION_SIGNATURE_INVALID', `delegation ${depth} is not signed by the parent agent`, depth, (e as Error)?.message);
        }
        // As for SD-JWT links: a member the verifier does not know could be a constraint it would ignore.
        const extra = Object.keys(payload).filter((k) => !JWS_DELEGATION_MEMBERS.includes(k));
        if (extra.length) throw new Deny('MALFORMED', `delegation ${depth}: unknown member ${extra.join(', ')}`, depth);
      }
      if (payload.parent_id !== parent.id || payload.parent_hash !== mandateHash(parent)) {
        throw new Deny('DELEGATION_PARENT_MISMATCH', `delegation ${depth} does not refer to its parent mandate`, depth);
      }
      const child = payload.mandate;
      // Only the root says on whose behalf the agent acts; a delegator cannot restate or change it.
      if (child && typeof child === 'object' && 'principal' in child) {
        throw new Deny('ATTENUATION_VIOLATION', `delegation ${depth} may not set a principal`, depth);
      }
      // The catalog profile binds the root, and attenuation keeps every delegation inside the root.
      if (child && typeof child === 'object' && 'catalog' in child) {
        throw new Deny('ATTENUATION_VIOLATION', `delegation ${depth} may not name a catalog`, depth);
      }
      const problems = validateMandate(child, opts.policy);
      if (problems.length) throw new Deny('MALFORMED', `mandate ${depth}: ${problems.join('; ')}`, depth);
      if (!allowsDelegation(parent)) {
        throw new Deny('DELEGATION_NOT_ALLOWED', `mandate ${depth - 1} does not allow sub-delegation`, depth);
      }
      const violations = attenuationViolations(parent, child);
      if (violations.length) throw new Deny('ATTENUATION_VIOLATION', `delegation ${depth}: ${violations.join('; ')}`, depth);
      mandates.push(child);
      path.push(entry(child, depth));
    }

    // 3. Time. Skew helps a slightly early clock on nbf, but a mandate is never used after exp.
    for (let i = 0; i < mandates.length; i++) {
      if (now + skew < mandates[i].nbf) throw new Deny('NOT_YET_VALID', `mandate ${i} is not valid yet`, i);
      if (now >= mandates[i].exp) throw new Deny('EXPIRED', `mandate ${i} has expired`, i);
    }

    // 4. Revocation in the local registry. Status lists need network access and come after the
    //    invocation and scope checks, so an unauthenticated caller cannot make this service fetch URLs.
    for (let i = 0; i < mandates.length; i++) {
      const m = mandates[i];
      if (opts.revocation && (await opts.revocation.isRevoked(m.id))) {
        throw new Deny('REVOKED', `mandate ${i} (${m.id}) has been revoked`, i);
      }
      if (m.status) {
        const trust = opts.mandateStatusTrust;
        if (!trust?.trustedIssuers?.length && !trust?.trustAnchors?.length) {
          throw new Deny('CONFIGURATION', `mandate ${i} has a status list and mandateStatusTrust is not configured`, i);
        }
      }
    }

    // 5. Invocation: signature, then strict shape, then binding to this relying party and call.
    const leaf = mandates[mandates.length - 1];
    let inv: InvocationPayload;
    try {
      const key = await importJWK(leaf.agent.jwk, 'ES256');
      const res = await jwtVerify(invocation, key, { typ: INVOCATION_TYP, algorithms: ['ES256'] });
      inv = res.payload as unknown as InvocationPayload;
    } catch (e) {
      throw new Deny('INVOCATION_SIGNATURE_INVALID', 'invocation is not signed by the leaf agent', undefined, (e as Error)?.message);
    }
    const shape = validateInvocationPayload(inv);
    if (shape.length) throw new Deny('MALFORMED', `invocation: ${shape.join('; ')}`);
    if (inv.mandate !== leaf.id) throw new Deny('INVOCATION_MANDATE_MISMATCH', 'invocation refers to a different mandate');
    // Mandate ids are chosen by delegators and public, so the id alone does not tie the invocation to this
    // chain: an agent key used in two chains could have its invocation replayed on the other one.
    if (typeof inv.chain_hash !== 'string' || inv.chain_hash !== chainHash(chain)) {
      throw new Deny('INVOCATION_MANDATE_MISMATCH', 'invocation was not signed for this mandate chain');
    }
    if (inv.aud !== opts.audience) throw new Deny('AUDIENCE_MISMATCH', `invocation is for ${inv.aud}, not ${opts.audience}`);
    const maxAge = opts.maxInvocationAgeSeconds ?? 120;
    if (inv.iat > now + skew || now - inv.iat > maxAge) {
      throw new Deny('INVOCATION_STALE', 'invocation is too old or from the future');
    }
    verifiedInvocation = inv;
    const ex = opts.expected;
    if (ex) {
      if (ex.action !== undefined && inv.action !== ex.action) {
        throw new Deny('INVOCATION_MISMATCH', `invocation is for ${inv.action}, the call performs ${ex.action}`);
      }
      if (ex.counterparty === null) {
        if (inv.counterparty !== undefined) throw new Deny('INVOCATION_MISMATCH', 'invocation declares a counterparty the call does not have');
      } else if (ex.counterparty !== undefined && inv.counterparty !== ex.counterparty) {
        throw new Deny('INVOCATION_MISMATCH', 'invocation counterparty does not match the call');
      }
      if (ex.amount === null) {
        if (inv.amount !== undefined) throw new Deny('INVOCATION_MISMATCH', 'invocation declares an amount the call does not move');
      } else if (ex.amount !== undefined && (inv.amount?.value !== ex.amount.value || inv.amount?.currency !== ex.amount.currency)) {
        throw new Deny('INVOCATION_MISMATCH', 'invocation amount does not match the call');
      }
      if (ex.args !== undefined && inv.args_hash !== argsHash(ex.args)) {
        throw new Deny('INVOCATION_MISMATCH', 'invocation does not match the call arguments');
      }
    }

    // 6. Scope, on every mandate of the chain. Counterparty and spending limits are skipped only when the
    //    relying party itself declared that the call has no counterparty or moves no money (see `expected`).
    const noMoney = ex?.amount === null;
    // Lifting counterparty restrictions on a call that moves money would let a "no payee" route spend
    // under a mandate restricted to a few payees, so `counterparty: null` counts only together with `amount: null`.
    const noCounterparty = ex?.counterparty === null && noMoney;
    let needsLedger = false;
    for (let i = 0; i < mandates.length; i++) {
      const m = mandates[i];
      if (!anyActionCovers(m.actions, inv.action)) {
        throw new Deny('ACTION_NOT_PERMITTED', `action ${inv.action} is outside mandate ${i}`, i);
      }
      if (m.counterparties && !noCounterparty) {
        if (ex?.counterparty === null) {
          throw new Deny('COUNTERPARTY_NOT_PERMITTED', `mandate ${i} restricts counterparties and the call may move money without one`, i);
        }
        if (!inv.counterparty || !counterpartyAllowed(m.counterparties, inv.counterparty)) {
          throw new Deny('COUNTERPARTY_NOT_PERMITTED', `counterparty ${String(inv.counterparty)} is outside mandate ${i}`, i);
        }
      }
      if (m.limits && !noMoney) {
        if (!inv.amount) throw new Deny('LIMIT_PER_OPERATION', `mandate ${i} has spending limits and the invocation declares no amount`, i);
        if (inv.amount.currency !== m.limits.currency) {
          throw new Deny('CURRENCY_MISMATCH', `invocation currency ${inv.amount.currency} differs from mandate ${i}`, i);
        }
        if (m.limits.per_operation !== undefined && inv.amount.value > m.limits.per_operation) {
          throw new Deny('LIMIT_PER_OPERATION', `amount ${inv.amount.value} exceeds ${m.limits.per_operation} on mandate ${i}`, i);
        }
        if (m.limits.total !== undefined || PERIOD_LIMITS.some((k) => m.limits![k] !== undefined)) needsLedger = true;
      }
    }
    if (needsLedger && !opts.ledger) throw new Deny('CONFIGURATION', 'the chain has a total or a limit per period and no ledger is configured');
    // Payments counted by `limits.max_operations`: calls that move money, whatever their amount.
    const countsOperations = !noMoney && mandates.some((m) => m.limits?.max_operations !== undefined);
    if (countsOperations && !opts.ledger) throw new Deny('CONFIGURATION', 'the chain counts payments and no ledger is configured');

    // 6b. Payee accounts: the account the service pays must be one the person approved, on every mandate that
    //     lists accounts. The service names it; the agent cannot, since it only knows the payee.
    let payeeAccount: PayeeAccount | undefined;
    if (!noMoney && mandates.some((m) => m.accounts)) {
      const iban = typeof ex?.account === 'string' ? normalizeIban(ex.account) : undefined;
      if (!iban) {
        throw new Deny('COUNTERPARTY_NOT_PERMITTED', 'a mandate restricts payee accounts and the service did not name a valid account it pays');
      }
      for (let i = 0; i < mandates.length; i++) {
        const listed = mandates[i].accounts;
        if (!listed) continue;
        const entry = listed.find((a) => a.iban === iban);
        if (!entry) throw new Deny('COUNTERPARTY_NOT_PERMITTED', `the account the service pays is outside mandate ${i}`, i);
        payeeAccount = entry;
      }
    }

    // 6c. Wallet confirmation above `limits.confirm_above`: a one-time mandate the same person approved for
    //     exactly this payment, by this agent, minutes ago. Verified without network access; spent at the end.
    let confirmation: { mandate: Mandate; approvedAt: number; spendKey: string } | undefined;
    const confirmAbove = mandates.reduce<number | undefined>(
      (min, m) => (m.limits?.confirm_above !== undefined && (min === undefined || m.limits.confirm_above < min) ? m.limits.confirm_above : min),
      undefined,
    );
    const aboveThreshold = !noMoney && confirmAbove !== undefined && inv.amount !== undefined && inv.amount.value > confirmAbove;
    // An action that a catalog this service holds marks `confirm: "always"` needs a confirmation on every call,
    // whatever its amount and whatever catalog the root names, or none: irreversibility belongs to the action.
    const alwaysConfirm = actionAlwaysConfirmed(opts.catalogs, inv.action);
    // A payment like one that ran within the window (same payee, account and amount, any arguments) asks the
    // person. Read here, claimed atomically at step 7c, where a payment that raced past this read is refused.
    const similarKey =
      opts.similarPayments && !noMoney && inv.amount !== undefined
        ? similarPaymentScope(mandateHash(mandates[0]), {
            action: inv.action,
            counterparty: inv.counterparty,
            account: payeeAccount?.iban ?? (typeof ex?.account === 'string' ? normalizeIban(ex.account) : undefined),
            amount: inv.amount,
          })
        : undefined;
    const similarSeen = similarKey !== undefined && (await similarHeld(opts.similarPayments!, similarKey, opts.ledger));
    if (aboveThreshold || alwaysConfirm || similarSeen) {
      const retention = opts.nonces.retentionSeconds;
      if (typeof retention === 'number' && retention < MAX_CONFIRMATION_SECONDS + skew) {
        throw new Deny('CONFIGURATION', 'the nonce store forgets used confirmations before they expire');
      }
      if (!opts.confirmation) {
        throw new Deny(
          'CONFIRMATION_REQUIRED',
          aboveThreshold
            ? `amount ${inv.amount!.value} is above the confirmation threshold ${confirmAbove} (minor units of ${inv.amount!.currency}): it needs a confirmation from the wallet`
            : alwaysConfirm
              ? `action ${inv.action} always needs a confirmation from the wallet at this service`
              : 'a payment to the same payee and account for the same amount ran under this mandate within the window: it needs a confirmation from the wallet',
        );
      }
      const payment = !noMoney && inv.amount !== undefined;
      let account = payeeAccount;
      if (!payment && typeof ex?.account === 'string') {
        const iban = normalizeIban(ex.account);
        if (!iban) throw new Deny('CONFIGURATION', 'the service named an account that is not a valid IBAN');
        account = { iban, name: '' };
      }
      confirmation = await verifyConfirmation(opts.confirmation, { opts, now, skew, root, leaf, inv, payment, account });
    }

    // 6a. Payment safeguards. A call moves money unless the relying party declared it does not; without a
    //     declaration, when the invocation states an amount.
    const movesMoney = !noMoney && (ex?.amount !== undefined || inv.amount !== undefined);
    if (strict && movesMoney) {
      if (!mandates.some((m) => m.counterparties)) {
        throw new Deny('MANDATE_TOO_BROAD', 'no mandate in the chain restricts payees, and this service requires it for payments');
      }
      if (!mandates.some((m) => m.limits?.total !== undefined)) {
        throw new Deny('MANDATE_TOO_BROAD', 'no mandate in the chain sets a total limit, and this service requires it for payments');
      }
      if (!strict.allowWildcardCounterparties) {
        const i = mandates.findIndex((m) => m.counterparties?.some((c) => c.startsWith('*')));
        if (i >= 0) throw new Deny('MANDATE_TOO_BROAD', `mandate ${i} names payees by wildcard, which this service refuses for payments`, i);
      }
      if (!strict.allowPunycodeCounterparties && inv.counterparty && hasPunycodeLabel(inv.counterparty)) {
        throw new Deny('COUNTERPARTY_NOT_PERMITTED', 'payees with punycode labels are refused for payments at this service');
      }
    }
    if ((opts.requireIdempotency || strict) && movesMoney && inv.idem === undefined) {
      throw new Deny('IDEMPOTENCY_REQUIRED', 'this service requires an idempotency key on calls that move money');
    }

    // 6b. Revocation of the PID provider certificate, then status lists: the PID, then every mandate that has one.
    const certRevocation = opts.certificateRevocation;
    if (certRevocation && certRevocation.policy !== 'off' && root.pidCertificateChain) {
      try {
        await checkChainRevocation(root.pidCertificateChain, certRevocation, now);
      } catch (e) {
        if (e instanceof TrustError) throw new Deny('PID_ISSUER_UNTRUSTED', 'PID provider certificate is revoked or its status could not be verified', 0, e.message);
        throw e;
      }
    }
    if (root.pidStatus) {
      try {
        await checkPidStatus(root.pidStatus, root.pidIssuer, {
          trustedIssuers: opts.trustedIssuers,
          trustAnchors: opts.trustAnchors,
          requiredPolicyOids: opts.requiredPolicyOids,
          requiredEkus: opts.requiredEkus,
          pidStatusTrust: opts.pidStatusTrust,
          ...(certRevocation ? { certificateRevocation: certRevocation } : {}),
          now,
          statusFetcher: opts.statusFetcher,
          statusCache: opts.statusCache,
          ...statusAge,
        });
      } catch (e) {
        if (e instanceof RootError) throw new Deny(e.code, e.message, 0, e.detail);
        throw e;
      }
    }
    for (const c of root.deferredCertificates ?? []) {
      try {
        await checkAttestationCertificates(c, now);
      } catch (e) {
        if (e instanceof RootError) throw new Deny(e.code, e.message, 0, e.detail);
        throw e;
      }
    }
    for (const d of root.deferredStatus ?? []) {
      try {
        await checkAttestationStatus(d, { now, statusFetcher: opts.statusFetcher, statusCache: opts.statusCache, ...statusAge });
      } catch (e) {
        if (e instanceof RootError) throw new Deny(e.code, e.message, 0, e.detail);
        throw e;
      }
    }
    for (let i = 0; i < mandates.length; i++) {
      const m = mandates[i];
      if (!m.status) continue;
      const trust = opts.mandateStatusTrust!;
      // Amount asked for since the last fresh read, from a running total that only grows: it counts this payment
      // atomically before the decision, so parallel payments see each other, and releases never give room back.
      let checkpoint: { key: string; total: number } | undefined;
      let fresh = false;
      if (recheck && inv.amount) {
        const base = [mandateHash(m), inv.amount.currency];
        const total = await recheck.checkpoints.add(JSON.stringify(base), inv.amount.value);
        const key = JSON.stringify([...base, m.status.status_list.uri, m.status.status_list.idx]);
        const at = await recheck.checkpoints.get(key);
        if (typeof total !== 'number' || !Number.isFinite(total)) throw new Error('statusRecheck checkpoints returned no running total');
        // A running total below its read means the store forgot it: read again.
        fresh = typeof at !== 'number' || !Number.isFinite(at) || total < at || total - at > recheck.afterSpend;
        if (fresh) checkpoint = { key, total };
      }
      const age = fresh ? 0 : maxStatusAge;
      let status: number;
      try {
        status = await checkStatus(m.status, {
          trust,
          signer: httpsOrigin(m.status.status_list.uri) ?? '',
          allowedOrigins: statusOriginsOf(trust),
          fetcher: opts.statusFetcher,
          now,
          cache: opts.statusCache,
          ...(age !== undefined ? { maxAgeSeconds: age } : {}),
          ...(maxSignedAge !== undefined ? { maxSignedAgeSeconds: maxSignedAge } : {}),
        });
      } catch (e) {
        throw new Deny(e instanceof StatusUnavailableError ? 'STATUS_UNAVAILABLE' : 'STATUS_UNTRUSTED', `status of mandate ${i} could not be verified`, i, (e as Error).message);
      }
      if (status !== 0) throw new Deny('REVOKED', `mandate ${i} is ${status === 2 ? 'suspended' : 'revoked'} in its status list`, i);
      // Only a list read just now, and valid, moves the checkpoint.
      if (checkpoint) await recheck!.checkpoints.set(checkpoint.key, checkpoint.total);
    }

    // 7. Idempotency. After every check that can refuse the call, so a refused attempt never claims or blocks
    //    a key; before the reservation, so the retry of an executed call is answered from its record instead
    //    of reserving again.
    let nonceConsumed = false;
    const consumeNonce = async (): Promise<void> => {
      const fresh = await opts.nonces.consume(inv.nonce);
      if (!fresh) throw new Deny('REPLAY', 'invocation nonce was already used or was not issued');
      nonceConsumed = true;
    };
    let idem: { key: string; attempt: string } | undefined;
    if (inv.idem !== undefined) {
      if (!opts.idempotency) {
        throw new Deny('CONFIGURATION', 'the invocation carries an idempotency key and this service keeps no idempotency store');
      }
      idem = await claimIdempotencyKey(
        opts.idempotency,
        idempotencyScope(opts.audience, inv.chain_hash, inv.idem),
        requestFingerprint(inv),
        opts.ledger,
        consumeNonce,
      );
    }

    // Until ALLOW is returned nothing has run: every failure below gives the reservation and the key back.
    let reservation: string | undefined;
    let operationReservation: string | undefined;
    let dup: { key: string; attempt: string } | undefined;
    let sim: { key: string; attempt: string } | undefined;
    try {
      // 7b. Duplicates: the same payment under the same approval, whatever the agent, nonce or idempotency key.
      //     After idempotency, so the retry of an executed call is answered ALREADY_EXECUTED.
      if (opts.duplicates && movesMoney) {
        const fp = requestFingerprint(inv);
        dup = await claimDuplicate(opts.duplicates, duplicateScope(mandateHash(mandates[0]), fp), fp, opts.ledger, consumeNonce);
      }
      // 7c. Similar payments: the record of this payment, for the next one like it. A payment that started after
      //     the read of step 6c and holds the record now is answered as that read would have been.
      if (similarKey !== undefined && movesMoney) {
        const claimed = await opts.similarPayments!.claim(similarKey, similarKey);
        if (claimed.claimed) sim = { key: similarKey, attempt: claimed.attempt };
        else if (!confirmation) {
          throw new Deny('CONFIRMATION_REQUIRED', 'a payment to the same payee and account for the same amount is running under this mandate: it needs a confirmation from the wallet');
        }
      }
      // 8. Atomic reservation against every total and every limit per period in the chain: one reservation, so
      //    the caller settles one id and a payment that did not run leaves its period too.
      if (needsLedger && inv.amount && opts.ledger) {
        const totals = mandates.map((m) => ({ key: mandateHash(m), total: m.limits?.total }));
        const periods = mandates.flatMap((m) =>
          PERIOD_LIMITS.filter((k) => m.limits?.[k] !== undefined).map((k) => ({ key: periodLedgerKey(m, k, now), total: m.limits![k] })),
        );
        const r = await opts.ledger.reserve([...totals, ...periods], inv.amount, {
          action: inv.action,
          ...(inv.counterparty !== undefined ? { payee: inv.counterparty } : {}),
        });
        if (r === null) {
          // The ledger does not say which limit refused, so the totals are read again: a payment they refuse too
          // has no later period to wait for. Read only: the answer is DENY either way, and only its code can
          // be out of date when other payments settle in between.
          if (periods.length) {
            let overTotal = false;
            for (const t of totals) {
              if (t.total !== undefined && (await opts.ledger.spent(t.key, inv.amount.currency)) + inv.amount.value > t.total) overTotal = true;
            }
            if (!overTotal) throw new Deny('LIMIT_PERIOD', `amount ${inv.amount.value} would exceed a limit per day, week or month in the chain`);
          }
          throw new Deny('LIMIT_TOTAL', `amount ${inv.amount.value} would exceed a total limit in the chain`);
        }
        reservation = r;
        if (idem) await opts.idempotency!.attach(idem.key, idem.attempt, r);
        if (dup) await opts.duplicates!.attach(dup.key, dup.attempt, r);
        if (sim) await opts.similarPayments!.attach(sim.key, sim.attempt, r);
      }
      // 8b. One operation reserved against every count limit in the chain, in a unit of its own.
      if (countsOperations && opts.ledger) {
        const entries = mandates.map((m) => ({ key: `${mandateHash(m)}#operations`, total: m.limits?.max_operations }));
        const r = await opts.ledger.reserve(entries, { value: 1, currency: OPERATIONS_UNIT });
        if (r === null) throw new Deny('LIMIT_OPERATIONS', 'the call would exceed the number of payments a mandate in the chain allows');
        operationReservation = r;
        // Reconciliation of an unknown outcome follows the money reservation; with none, this one.
        if (!reservation) {
          if (idem) await opts.idempotency!.attach(idem.key, idem.attempt, r);
          if (dup) await opts.duplicates!.attach(dup.key, dup.attempt, r);
          if (sim) await opts.similarPayments!.attach(sim.key, sim.attempt, r);
        }
      }
      // 9. Replay. Checked last, so a denied invocation does not burn its nonce.
      if (!nonceConsumed) await consumeNonce();
      // A confirmation is good for one payment: spent with the nonce of the call it confirmed.
      if (confirmation && !(await opts.nonces.consume(confirmation.spendKey))) {
        throw new Deny('CONFIRMATION_INVALID', 'this confirmation was already used');
      }
    } catch (e) {
      // Best effort: the original failure is what the caller must see. A reservation left pending keeps
      // counting (safe side); a key left in progress turns unresolved after the lease (safe side too).
      const ledger = opts.ledger;
      const store = opts.idempotency;
      if (reservation && ledger) await Promise.resolve().then(() => ledger.release(reservation!)).catch(() => undefined);
      if (operationReservation && ledger) await Promise.resolve().then(() => ledger.release(operationReservation!)).catch(() => undefined);
      if (idem && store) await store.finish(idem.key, idem.attempt, 'not_executed').catch(() => undefined);
      if (dup && opts.duplicates) await opts.duplicates.finish(dup.key, dup.attempt, 'not_executed').catch(() => undefined);
      if (sim && opts.similarPayments) await opts.similarPayments.finish(sim.key, sim.attempt, 'not_executed').catch(() => undefined);
      throw e;
    }

    return {
      decision: 'ALLOW',
      principal: (root.legalPrincipal as unknown as Record<string, unknown>) ?? root.principal,
      ...(root.representation ? { representation: root.representation } : {}),
      ...(root.binding ? { root_binding: root.binding } : {}),
      ...(catalogUsed ? { catalog: catalogUsed } : {}),
      pid_issuer: root.pidIssuer,
      pid_trusted_via: root.trustedVia,
      path,
      mandates,
      invocation: inv,
      ...(reservation ? { reservation } : {}),
      ...(operationReservation ? { operation_reservation: operationReservation } : {}),
      ...(payeeAccount ? { payee_account: payeeAccount } : {}),
      ...(confirmation ? { confirmation: { mandate_id: confirmation.mandate.id, approved_at: confirmation.approvedAt } } : {}),
      ...(idem ? { idempotency: idem } : {}),
      ...(dup ? { duplicate: dup } : {}),
      ...(sim ? { similar: sim } : {}),
      // Never throws: the reservation above must not be left behind by an identifier for policy engines.
      ...(root.holderJwk ? await calculateJwkThumbprint(root.holderJwk, 'sha256').then((t) => ({ pid_holder_jkt: t }), () => ({})) : {}),
    };
  } catch (e) {
    if (e instanceof Deny) {
      return {
        decision: 'DENY',
        code: e.code,
        reason: e.message,
        ...(e.at !== undefined ? { at: e.at } : {}),
        ...(e.detail !== undefined ? { detail: e.detail } : {}),
        ...(e.replay !== undefined ? { replay: e.replay } : {}),
        path,
        ...(verifiedInvocation ? { invocation: verifiedInvocation } : {}),
      };
    }
    return { decision: 'DENY', code: 'INTERNAL', reason: 'the request could not be processed', detail: (e as Error)?.message ?? String(e), path };
  }
}

/** Reads the invocation payload without verifying it, for logging and routing only. */
export function peekInvocation(invocation: string): InvocationPayload {
  return decodeJwt(invocation) as unknown as InvocationPayload;
}
