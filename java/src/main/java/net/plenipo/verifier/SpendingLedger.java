package net.plenipo.verifier;

import java.util.List;

/**
 * Spending against totals and limits per period. {@link #reserve} is atomic over all its entries: it counts the amount
 * on every key, or on none when one cap would be exceeded, and returns null then.
 */
public interface SpendingLedger {
    String reserve(List<LedgerEntry> entries, String currency, long value);

    void commit(String reservationId);

    void release(String reservationId);

    long spent(String key, String currency);

    /**
     * What became of a reservation: {@code pending}, {@code committed} or {@code released}, or null when this ledger
     * cannot tell. A shared ledger answers it, so that an attempt of unknown outcome follows its reservation.
     */
    default String reservationState(String reservationId) {
        return null;
    }
}
