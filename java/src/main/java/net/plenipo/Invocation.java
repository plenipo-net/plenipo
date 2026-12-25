package net.plenipo;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A signed invocation with the chain it is presented with, and the wallet confirmation when the payment is above
 * {@code limits.confirm_above} (section 6.2).
 */
public final class Invocation {
    private final String token;
    private final Chain chain;
    private final Map<String, Object> confirmation;

    Invocation(String token, Chain chain, Map<String, Object> confirmation) {
        this.token = token;
        this.chain = chain;
        this.confirmation = confirmation;
    }

    /** The compact JWS of the invocation. */
    public String token() {
        return token;
    }

    public Chain chain() {
        return chain;
    }

    /** The root authorisation ({@code transaction_data}, {@code presentation}) the person approved for this payment, or null. */
    public Map<String, Object> confirmation() {
        return confirmation;
    }

    /** The HTTP binding (section 7): Plenipo-Chain, Plenipo-Invocation and, when present, Plenipo-Confirmation. */
    public Map<String, String> httpHeaders() {
        Map<String, String> h = new LinkedHashMap<>();
        h.put("Plenipo-Chain", Encoding.b64url(Json.write(chain.toJson())));
        h.put("Plenipo-Invocation", token);
        if (confirmation != null) h.put("Plenipo-Confirmation", Encoding.b64url(Json.write(confirmationMembers())));
        return h;
    }

    /** The MCP binding (section 8): merge it into the {@code _meta} of the tools/call request. */
    public Map<String, Object> mcpMeta() {
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("chain", chain.toJson());
        meta.put("invocation", token);
        if (confirmation != null) meta.put("confirmation", confirmationMembers());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(Plenipo.META_KEY, meta);
        return out;
    }

    // The two members the verifier reads, and nothing else, so that both bindings carry the same object.
    private Map<String, Object> confirmationMembers() {
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("transaction_data", confirmation.get("transaction_data"));
        c.put("presentation", confirmation.get("presentation"));
        return c;
    }
}
