package net.plenipo.verifier;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/** A nonce store for one process that never forgets. */
public final class InMemoryNonceStore implements NonceStore {
    private final Set<String> seen = Collections.synchronizedSet(new HashSet<>());

    /** An empty InMemoryNonceStore. */
    public InMemoryNonceStore() {}

    @Override
    public boolean consume(String nonce) {
        return nonce != null && seen.add(nonce);
    }
}
