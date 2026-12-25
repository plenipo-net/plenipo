package net.plenipo.verifier;

/** Single-use nonces: {@link #consume} returns false for a nonce already used. */
public interface NonceStore {
    boolean consume(String nonce);

    /** How long a used nonce is remembered, in seconds; null when it is never forgotten. */
    default Long retentionSeconds() {
        return null;
    }
}
