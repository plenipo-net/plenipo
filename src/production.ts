/**
 * Checks of a verifier configuration before it goes to production.
 *
 * Every default of `verifyAuthorization` is safe for one process and one call; some are not for a service
 * that runs on several instances or moves money. `productionConfigProblems` names those settings, so a
 * relying party can refuse to start with them (`assertProductionConfig`) instead of finding out from an
 * incident.
 */
import { InMemoryIdempotencyStore } from './idempotency.js';
import { InMemoryNonceStore, InMemoryRevocationRegistry, InMemorySpendCheckpoints, InMemorySpendingLedger } from './registry.js';
import type { VerifyOptions } from './verify.js';

export interface ProductionCheckOptions {
  /**
   * The service runs as a single process for its whole life, so in-memory stores are shared by every call.
   * Default false: a restart or a second instance forgets nonces, spending and idempotency keys.
   */
  singleInstance?: boolean;
  /** The service runs calls that move money. Default true. */
  movesMoney?: boolean;
}

/** One unsafe setting: which option, and what goes wrong with it. */
export interface ProductionProblem {
  option: string;
  problem: string;
}

/** Longest invocation age and clock skew that this check accepts, in seconds. */
const MAX_INVOCATION_AGE = 300;
const MAX_SKEW = 120;

/**
 * Lists the settings of `opts` that are unsafe in production. An empty list means none was found; it does not
 * certify the trust configuration (which PID providers and anchors are trusted is the service's decision).
 */
export function productionConfigProblems(opts: Omit<VerifyOptions, 'expected'>, check: ProductionCheckOptions = {}): ProductionProblem[] {
  const out: ProductionProblem[] = [];
  const add = (option: string, problem: string) => out.push({ option, problem });
  const shared = !check.singleInstance;
  const money = check.movesMoney !== false;

  if (shared) {
    if (opts.nonces instanceof InMemoryNonceStore) {
      add('nonces', 'an in-memory nonce store: another instance, or this one after a restart, accepts the same invocation again');
    }
    if (opts.ledger instanceof InMemorySpendingLedger) {
      add('ledger', 'an in-memory ledger: each instance spends the whole total and the whole of each period, and a restart forgets what was spent');
    }
    if (opts.idempotency instanceof InMemoryIdempotencyStore) {
      add('idempotency', 'an in-memory idempotency store: a retry that reaches another instance runs again');
    }
    if (opts.duplicates instanceof InMemoryIdempotencyStore) {
      add('duplicates', 'an in-memory duplicate store: the same payment through another instance is not recognised');
    }
    if (opts.similarPayments instanceof InMemoryIdempotencyStore) {
      add('similarPayments', 'an in-memory similar-payment store: a payment like one through another instance is not asked about');
    }
    if (opts.revocation instanceof InMemoryRevocationRegistry) {
      add('revocation', 'an in-memory revocation registry: a revocation reaches only one instance and is lost on restart');
    }
    if (opts.statusRecheck?.checkpoints instanceof InMemorySpendCheckpoints) {
      add('statusRecheck', 'in-memory spend checkpoints: each instance lets a revoked mandate pay up to afterSpend before reading its status list');
    }
  }
  if (money) {
    if (!opts.strict) add('strict', 'strict mode is off: payee, total and idempotency rules for payments are left to each call');
    if (!opts.ledger) add('ledger', 'no ledger: chains with a total, a limit per period or a count of payments are refused');
    if (!opts.idempotency) add('idempotency', 'no idempotency store: an agent that retries after a timeout pays twice');
    if (!opts.duplicates) add('duplicates', 'no duplicate store: the same bill signed twice by an agent is paid twice');
  }
  if (opts.pidStatus === 'skip') add('pidStatus', 'PID status is not checked: a revoked PID keeps working');
  if (opts.requirePidStatus === false) add('requirePidStatus', 'PIDs without a status entry are accepted from every provider');
  if (!opts.certificateRevocation || opts.certificateRevocation.policy === 'off') {
    add('certificateRevocation', 'the PID provider certificate is not checked for revocation (use hard-fail)');
  }
  if (!opts.acceptedRootAudiences?.length) {
    add('acceptedRootAudiences', 'roots obtained by any agent platform are accepted');
  }
  if ((opts.maxInvocationAgeSeconds ?? 120) > MAX_INVOCATION_AGE) {
    add('maxInvocationAgeSeconds', `invocations older than ${MAX_INVOCATION_AGE} seconds are accepted`);
  }
  if ((opts.skewSeconds ?? 60) > MAX_SKEW) add('skewSeconds', `a clock skew above ${MAX_SKEW} seconds is tolerated`);
  return out;
}

/** Throws when `productionConfigProblems` finds anything, listing every problem. */
export function assertProductionConfig(opts: Omit<VerifyOptions, 'expected'>, check: ProductionCheckOptions = {}): void {
  const problems = productionConfigProblems(opts, check);
  if (problems.length) {
    throw new Error(`unsafe production configuration:\n${problems.map((p) => `- ${p.option}: ${p.problem}`).join('\n')}`);
  }
}
