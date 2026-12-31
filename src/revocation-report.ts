/**
 * What may still happen after a revocation (lesson B of the repository map, 30/12/2026): the reservations still
 * open under a mandate, with amount, payee and time, and which of them have an outcome nobody knows yet. A
 * revocation stops new payments; these are the ones that started before it and may still settle.
 */
import { mandateHash } from './encoding.js';
import type { IdempotencyStore } from './idempotency.js';
import type { OpenReservation, SpendingLedger } from './registry.js';
import type { Amount, Mandate } from './types.js';

export interface MandateRevocationEntry {
  reservation: string;
  /** `pending`: the payment was allowed and its outcome not settled yet; `expired_spent`: a sweep counted it as spent. */
  state: OpenReservation['state'];
  amount: Amount;
  action?: string;
  payee?: string;
  /** When the reservation was made, ISO 8601. */
  reserved_at: string;
  /**
   * True when nobody knows whether the payment ran: the sweep counted it as spent, or an idempotency attempt that
   * holds it has an unknown outcome. Such a payment needs reconciliation against the payment rail.
   */
  outcome_unknown: boolean;
}

export interface MandateRevocationReport {
  mandate_id: string;
  mandate_hash: string;
  /** The currency of the mandate's limits; reservations in other currencies are not listed. */
  currency?: string;
  /**
   * The open reservations, oldest first, or `unavailable` when the ledger cannot list them (no
   * `openReservations`) or the mandate has no limits, so the verifier reserved nothing under it.
   */
  open: MandateRevocationEntry[] | 'unavailable';
  /** The sum of the open amounts, when `open` is a list. */
  total_open?: Amount;
  /** False when the idempotency store was not given, so `outcome_unknown` reflects the sweep only. */
  attempts_checked: boolean;
}

export interface MandateRevocationReportOptions {
  ledger: SpendingLedger;
  /** The service's idempotency store, to mark reservations held by attempts of unknown outcome. */
  idempotency?: IdempotencyStore;
  /** Most reservations listed. Default 1000. */
  limit?: number;
}

/**
 * The reservations still open under `mandate` on the ledger of a service, for the answer to a revocation
 * ("revoked; 2 payments for 340 EUR are still pending"). Every mandate of a chain is a key of the reservations
 * made under it, so a root lists the payments of its sub-agents too. Read only: nothing is released.
 */
export async function revocationReport(mandate: Mandate, opts: MandateRevocationReportOptions): Promise<MandateRevocationReport> {
  const hash = mandateHash(mandate);
  const base = { mandate_id: mandate.id, mandate_hash: hash };
  const currency = mandate.limits?.currency;
  if (!currency || typeof opts.ledger.openReservations !== 'function') {
    return { ...base, ...(currency ? { currency } : {}), open: 'unavailable', attempts_checked: opts.idempotency !== undefined };
  }
  const reservations = await opts.ledger.openReservations(hash, currency, { limit: opts.limit ?? 1000 });
  const unknown = new Set<string>();
  if (opts.idempotency) {
    for (const r of await opts.idempotency.unresolved({ limit: 10_000 })) {
      if (r.reservation !== undefined) unknown.add(r.reservation);
    }
  }
  const open = reservations.map((r) => ({
    reservation: r.id,
    state: r.state,
    amount: { ...r.amount },
    ...(r.action ? { action: r.action } : {}),
    ...(r.payee ? { payee: r.payee } : {}),
    reserved_at: r.createdAt.toISOString(),
    outcome_unknown: r.state === 'expired_spent' || unknown.has(r.id),
  }));
  const total = open.reduce((n, r) => n + r.amount.value, 0);
  return { ...base, currency, open, total_open: { value: total, currency }, attempts_checked: opts.idempotency !== undefined };
}
