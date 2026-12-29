package net.plenipo;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Plenipo for agents, in Java: hold the agent key and the mandate chain, delegate, and sign invocations
 * (docs/spec.md). The same functions as the Python package {@code plenipo}, with Java names.
 */
public final class Plenipo {
    public static final String DELEGATION_TYP = "plenipo-delegation+jwt";
    public static final String INVOCATION_TYP = "plenipo-invocation+jwt";
    public static final int MAX_CHAIN_DELEGATIONS = 5;
    /** The member of the MCP request {@code _meta} that carries the chain and the invocation. */
    public static final String META_KEY = "plenipo/authorization";
    static final Pattern IDEMPOTENCY_KEY_RE = Pattern.compile("[A-Za-z0-9_-]{16,128}");

    private Plenipo() {}

    /**
     * Signs {@code child} for a sub-agent with the key of the leaf mandate (section 4) and returns the sub-agent's chain.
     *
     * <p>Refuses, before signing, everything a verifier would deny: a signer that is not the leaf agent, a child that
     * is not well formed, a parent that allows no further hop, a sixth delegation, and a child that widens the parent.
     */
    public static Chain delegate(Signer signer, Chain chain, Map<String, Object> child) {
        return delegate(signer, chain, child, null, Scope.DEFAULT_MAX_LIFETIME);
    }

    public static Chain delegate(Signer signer, Chain chain, Map<String, Object> child, Long now, long maxLifetimeSeconds) {
        Map<String, Object> parent = chain.leaf();
        Object named = parent.get("agent") instanceof Map ? ((Map<?, ?>) parent.get("agent")).get("jwk") : null;
        if (!(named instanceof Map) || !Keys.sameKey((Map<?, ?>) named, signer.publicJwk())) {
            throw new IllegalArgumentException("the signer is not the agent named in the leaf mandate");
        }
        if (child != null && child.containsKey("catalog")) {
            throw new IllegalArgumentException("a delegated mandate may not name a catalog: the profile binds the root");
        }
        List<String> errors = Scope.validateMandate(child, maxLifetimeSeconds);
        if (!errors.isEmpty()) throw new IllegalArgumentException("invalid child mandate: " + String.join("; ", errors));
        if (Scope.maxDepth(parent) < 1) throw new IllegalArgumentException("parent mandate does not allow sub-delegation");
        if (chain.delegations().size() >= MAX_CHAIN_DELEGATIONS) {
            throw new IllegalArgumentException("a chain holds at most " + MAX_CHAIN_DELEGATIONS + " delegations");
        }
        List<String> violations = Scope.attenuationViolations(parent, child);
        if (!violations.isEmpty()) throw new IllegalArgumentException("child widens parent authority: " + String.join("; ", violations));
        // The child becomes the parent of the next hop: a mandate without a hash (a lone surrogate) is refused now.
        Encoding.mandateHash(child);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("mandate", child);
        payload.put("parent_id", parent.get("id"));
        payload.put("parent_hash", Encoding.mandateHash(parent));
        payload.put("iat", now == null ? Instant.now().getEpochSecond() : now);
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "ES256");
        header.put("typ", DELEGATION_TYP);
        return chain.extend(Keys.signJwt(signer, header, payload));
    }

    /**
     * Signs what the agent is about to do, as createInvocation does, with the key named in the leaf mandate.
     */
    public static Invocation invoke(Signer signer, Chain chain, InvocationRequest r) {
        Map<String, Object> jwk = signer.publicJwk();
        Map<String, Object> leaf = chain.leaf();
        Map<?, ?> named = (Map<?, ?>) ((Map<?, ?>) leaf.get("agent")).get("jwk");
        if (!java.util.Objects.equals(named.get("x"), jwk.get("x")) || !java.util.Objects.equals(named.get("y"), jwk.get("y"))) {
            throw new IllegalArgumentException("the signer does not hold the key of the leaf mandate");
        }
        if (r.idempotencyKey != null) {
            if (!IDEMPOTENCY_KEY_RE.matcher(r.idempotencyKey).matches()) {
                throw new IllegalArgumentException("idempotency_key must be 16 to 128 base64url characters");
            }
            if (r.args == null) throw new IllegalArgumentException("idempotency_key requires args, so that the key covers the operation");
        }
        if (r.counterparty != null && r.counterparty.isEmpty()) {
            throw new IllegalArgumentException("counterparty must be a non-empty string, or null when the action has none");
        }
        if (r.amount != null) {
            List<String> problems = Scope.amountProblems(r.amount);
            if (!problems.isEmpty()) throw new IllegalArgumentException(String.join("; ", problems));
        }
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("mandate", leaf.get("id"));
        p.put("action", r.action);
        if (r.counterparty != null) p.put("counterparty", r.counterparty);
        if (r.amount != null) p.put("amount", r.amount);
        p.put("aud", r.aud);
        p.put("nonce", r.nonce == null ? UUID.randomUUID().toString() : r.nonce);
        p.put("iat", r.now == null ? Instant.now().getEpochSecond() : r.now);
        if (r.args != null) p.put("args_hash", argsHash(r.args));
        p.put("chain_hash", chain.hash());
        if (r.idempotencyKey != null) p.put("idem", r.idempotencyKey);
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "ES256");
        header.put("typ", INVOCATION_TYP);
        return new Invocation(Keys.signJwt(signer, header, p), chain, r.confirmation);
    }

    /** args_hash of the invocation: the hash of the canonical JSON of the tool or API arguments ({@code {}} for null). */
    public static String argsHash(Object args) {
        return Encoding.sha256(Encoding.canonicalize(args == null ? Map.of() : args));
    }

    /** A fresh key for one intention of the agent: reuse it for every retry of that intention, never for another. */
    public static String newIdempotencyKey() {
        return UUID.randomUUID().toString().replace("-", "");
    }

    /** Problems with a mandate; empty means well formed. See {@link Scope#validateMandate(Object, long)}. */
    public static List<String> validateMandate(Object mandate) {
        return Scope.validateMandate(mandate);
    }

    /** How a child mandate widens its parent; empty means it does not. */
    public static List<String> attenuationViolations(Map<String, Object> parent, Map<String, Object> child) {
        return Scope.attenuationViolations(parent, child);
    }

    /** The hash of the canonical JSON of a mandate. */
    public static String mandateHash(Map<String, Object> mandate) {
        return Encoding.mandateHash(mandate);
    }

    /** RFC 8785 canonical JSON. */
    public static String canonicalize(Object value) {
        return Encoding.canonicalize(value);
    }
}
