package net.plenipo;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A mandate chain (docs/spec.md sections 2 to 5): the root authorisation the person approved in the wallet, then
 * the delegations, each a compact JWS. Immutable: {@link #extend} returns a new chain.
 */
public final class Chain {
    private final Map<String, Object> root;
    private final List<String> delegations;

    public Chain(Map<String, Object> root, List<String> delegations) {
        this.root = root;
        this.delegations = Collections.unmodifiableList(new ArrayList<>(delegations));
    }

    public Chain(Map<String, Object> root) {
        this(root, List.of());
    }

    /** A chain from its JSON form, {@code { "root": ..., "delegations": [...] }}. */
    public static Chain fromJson(String json) {
        return fromJson(Json.parseObject(json));
    }

    /** A chain from its parsed JSON form. */
    @SuppressWarnings("unchecked")
    public static Chain fromJson(Map<String, Object> d) {
        Object root = d.get("root");
        if (!(root instanceof Map)) throw new IllegalArgumentException("chain root missing");
        List<String> dels = new ArrayList<>();
        Object list = d.get("delegations");
        if (list != null) {
            if (!(list instanceof List)) throw new IllegalArgumentException("chain delegations must be an array");
            for (Object o : (List<?>) list) {
                if (!(o instanceof String)) throw new IllegalArgumentException("a delegation is a compact JWS");
                dels.add((String) o);
            }
        }
        return new Chain((Map<String, Object>) root, dels);
    }

    public Map<String, Object> root() {
        return root;
    }

    public List<String> delegations() {
        return delegations;
    }

    /** The JSON form of the chain. */
    public Map<String, Object> toJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("root", root);
        m.put("delegations", delegations);
        return m;
    }

    /** chain_hash (section 5): the root members present, then every delegation in order. */
    public String hash() {
        if (!root.containsKey("transaction_data") || !root.containsKey("presentation")) {
            throw new IllegalArgumentException("the chain root needs transaction_data and presentation");
        }
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("transaction_data", root.get("transaction_data"));
        r.put("presentation", root.get("presentation"));
        for (String k : List.of("mandate", "presentations")) if (root.containsKey(k)) r.put(k, root.get(k));
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("typ", "plenipo-chain");
        c.put("root", r);
        c.put("delegations", delegations);
        return Encoding.sha256(Encoding.canonicalize(c));
    }

    /** The mandate the person approved: beside the TS12 transaction data for an e-mandate root, inside it otherwise. */
    @SuppressWarnings("unchecked")
    public Map<String, Object> rootMandate() {
        if (root.containsKey("mandate")) return (Map<String, Object>) root.get("mandate");
        String td = new String(Encoding.b64urlDecode((String) root.get("transaction_data")), StandardCharsets.UTF_8);
        Object m = Json.parseObject(td).get("mandate");
        if (!(m instanceof Map)) throw new IllegalArgumentException("the root transaction data carries no mandate");
        return (Map<String, Object>) m;
    }

    /** The mandate at the end of the chain: the one the holder of this chain acts under. */
    @SuppressWarnings("unchecked")
    public Map<String, Object> leaf() {
        if (delegations.isEmpty()) return rootMandate();
        DecodedJwt d = Keys.decodeJwt(delegations.get(delegations.size() - 1));
        if (!Plenipo.DELEGATION_TYP.equals(d.header().get("typ"))) {
            throw new IllegalArgumentException("the last delegation is not a " + Plenipo.DELEGATION_TYP);
        }
        return (Map<String, Object>) d.payload().get("mandate");
    }

    /** This chain with one more delegation at the end. */
    public Chain extend(String delegation) {
        List<String> l = new ArrayList<>(delegations);
        l.add(delegation);
        return new Chain(root, l);
    }
}
