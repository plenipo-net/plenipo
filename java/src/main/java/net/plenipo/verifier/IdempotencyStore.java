package net.plenipo.verifier;

/**
 * Keeps idempotency keys (docs/spec.md section 5.1), and duplicate records (section 6.1) with the same life. Claiming a
 * free key is atomic. States: {@code in_progress}, {@code unknown}, {@code executed}; a key whose attempt certainly did
 * not run is free again.
 */
public interface IdempotencyStore {
    /** A key held by another attempt. */
    record Held(String fingerprint, String state, String attempt, String reservation, String result) {}

    /** The attempt that claimed the key, or the record that holds it. */
    record Claim(String attempt, Held held) {
        public boolean claimed() {
            return attempt != null;
        }
    }

    Claim claim(String key, String fingerprint);

    /** Links the reservation of the attempt, so that a reconciliation of the reservation settles the key. */
    void attach(String key, String attempt, String reservation);

    /** Ends the attempt: {@code executed}, {@code not_executed} or {@code unknown}; a stored result for a replay. */
    void finish(String key, String attempt, String outcome, String result);

    /** Settles an attempt of unknown outcome, compare-and-set on that attempt. */
    boolean resolve(String key, String outcome, String attempt);
}
