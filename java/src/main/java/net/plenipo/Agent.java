package net.plenipo;

import java.util.Map;
import java.util.Objects;

/**
 * An agent: a signer (an in-memory {@link AgentKey}, or a KMS or HSM adapter) and the chain whose leaf mandate
 * names its key. A convenience over {@link Plenipo#invoke} and {@link Plenipo#delegate}, which do the checks.
 */
public final class Agent {
    private final Signer key;
    private final Chain chain;

    /** Refuses a chain whose leaf mandate names another key. */
    public Agent(Signer key, Chain chain) {
        Map<String, Object> jwk = key.publicJwk();
        Map<?, ?> named = (Map<?, ?>) ((Map<?, ?>) chain.leaf().get("agent")).get("jwk");
        if (!Objects.equals(named.get("x"), jwk.get("x")) || !Objects.equals(named.get("y"), jwk.get("y"))) {
            throw new IllegalArgumentException("the leaf mandate of the chain names another agent key");
        }
        this.key = key;
        this.chain = chain;
    }

    public Signer key() {
        return key;
    }

    public Chain chain() {
        return chain;
    }

    /** The leaf mandate: the one this agent acts under. */
    public Map<String, Object> mandate() {
        return chain.leaf();
    }

    /** Signs an invocation under the leaf mandate; see {@link Plenipo#invoke}. */
    public Invocation invoke(InvocationRequest request) {
        return Plenipo.invoke(key, chain, request);
    }

    /** Signs a narrower mandate for another agent and returns that agent's chain; see {@link Plenipo#delegate}. */
    public Chain delegate(Map<String, Object> child) {
        return Plenipo.delegate(key, chain, child);
    }

    public Chain delegate(Map<String, Object> child, Long now, long maxLifetimeSeconds) {
        return Plenipo.delegate(key, chain, child, now, maxLifetimeSeconds);
    }
}
