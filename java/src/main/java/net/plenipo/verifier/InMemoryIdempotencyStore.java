package net.plenipo.verifier;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.function.LongSupplier;

/** An idempotency store for one process, as InMemoryIdempotencyStore in TypeScript. Times in seconds. */
public final class InMemoryIdempotencyStore implements IdempotencyStore {
    private static final class Entry {
        String fingerprint, state, attempt, reservation, result;
        long until;
    }

    private final Map<String, Entry> entries = new HashMap<>();
    private final long leaseSeconds, retentionSeconds;
    private final LongSupplier clock;

    /** {@code clock} gives the time in seconds; lease and retention as for the TypeScript store (300 s and 24 h by default). */
    public InMemoryIdempotencyStore(long leaseSeconds, long retentionSeconds, LongSupplier clock) {
        this.leaseSeconds = leaseSeconds;
        this.retentionSeconds = retentionSeconds;
        this.clock = clock;
    }

    public InMemoryIdempotencyStore() {
        this(300, 24 * 3600, () -> java.time.Instant.now().getEpochSecond());
    }

    private Entry current(String key) {
        Entry e = entries.get(key);
        if (e == null) return null;
        long now = clock.getAsLong();
        if ((e.state.equals("executed") || e.state.equals("free")) && e.until <= now) {
            entries.remove(key);
            return null;
        }
        if (e.state.equals("in_progress") && e.until <= now) e.state = "unknown";
        return e;
    }

    @Override
    public synchronized Claim claim(String key, String fingerprint) {
        Entry held = current(key);
        if (held != null && !held.state.equals("free")) {
            return new Claim(null, new Held(held.fingerprint, held.state, held.attempt, held.reservation, held.result));
        }
        Entry e = new Entry();
        e.fingerprint = fingerprint;
        e.state = "in_progress";
        e.attempt = UUID.randomUUID().toString();
        e.until = clock.getAsLong() + leaseSeconds;
        entries.put(key, e);
        return new Claim(e.attempt, null);
    }

    @Override
    public synchronized void attach(String key, String attempt, String reservation) {
        Entry e = current(key);
        if (e != null && e.attempt.equals(attempt) && (e.state.equals("in_progress") || e.state.equals("unknown"))) e.reservation = reservation;
    }

    @Override
    public synchronized void finish(String key, String attempt, String outcome, String result) {
        Entry e = current(key);
        if (e == null || !e.attempt.equals(attempt) || e.state.equals("executed")) return;
        long now = clock.getAsLong();
        if (outcome.equals("executed")) {
            e.state = "executed";
            if (result != null) e.result = result;
            e.until = now + retentionSeconds;
        } else if (e.state.equals("free")) {
            return;
        } else if (outcome.equals("not_executed")) {
            e.state = "free";
            e.result = null;
            e.until = now + retentionSeconds;
        } else {
            e.state = "unknown";
        }
    }

    @Override
    public synchronized boolean resolve(String key, String outcome, String attempt) {
        Entry e = current(key);
        if (e == null || !e.attempt.equals(attempt) || (!e.state.equals("in_progress") && !e.state.equals("unknown"))) return false;
        e.state = outcome.equals("executed") ? "executed" : "free";
        e.until = clock.getAsLong() + retentionSeconds;
        return true;
    }
}
