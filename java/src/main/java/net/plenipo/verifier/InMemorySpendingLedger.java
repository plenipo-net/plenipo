package net.plenipo.verifier;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** A spending ledger for one process, as InMemorySpendingLedger in TypeScript. */
public final class InMemorySpendingLedger implements SpendingLedger {
    private record Pending(List<String> keys, String currency, long value) {}

    private final Map<String, Long> totals = new HashMap<>();
    private final Map<String, Pending> pending = new HashMap<>();

    /** An empty InMemorySpendingLedger. */
    public InMemorySpendingLedger() {}

    private static String k(String key, String currency) {
        return key + "\u0000" + currency;
    }

    @Override
    public synchronized long spent(String key, String currency) {
        return totals.getOrDefault(k(key, currency), 0L);
    }

    @Override
    public synchronized String reserve(List<LedgerEntry> entries, String currency, long value) {
        for (LedgerEntry e : entries) {
            if (e.total() != null && spent(e.key(), currency) + value > e.total()) return null;
        }
        List<String> keys = new ArrayList<>();
        for (LedgerEntry e : entries) {
            totals.merge(k(e.key(), currency), value, Long::sum);
            keys.add(e.key());
        }
        String id = UUID.randomUUID().toString();
        pending.put(id, new Pending(keys, currency, value));
        return id;
    }

    @Override
    public synchronized void commit(String reservationId) {
        pending.remove(reservationId);
    }

    @Override
    public synchronized void release(String reservationId) {
        Pending p = pending.remove(reservationId);
        if (p == null) return;
        for (String key : p.keys()) totals.merge(k(key, p.currency()), -p.value(), Long::sum);
    }
}
