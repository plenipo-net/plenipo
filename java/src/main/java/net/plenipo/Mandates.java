package net.plenipo;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Builds a mandate (section 3) with the members in the order createMandate uses. */
public final class Mandates {
    private Mandates() {}

    /** A builder for a mandate that names {@code agentJwk} and allows {@code actions}. */
    public static Builder builder(Map<String, Object> agentJwk, List<String> actions) {
        return new Builder(agentJwk, actions);
    }

    public static final class Builder {
        private final Map<String, Object> agentJwk;
        private final List<String> actions;
        private List<String> counterparties;
        private List<Map<String, Object>> accounts;
        private Map<String, Object> limits;
        private Long nbf, exp;
        private long ttlSeconds = 7L * 24 * 3600;
        private Integer maxDepth;
        private String purpose;
        private Map<String, Object> status;
        private String id;
        private long maxLifetimeSeconds = Scope.DEFAULT_MAX_LIFETIME;

        private Builder(Map<String, Object> agentJwk, List<String> actions) {
            this.agentJwk = agentJwk;
            this.actions = actions;
        }

        /** The hosts the agent may act towards; an empty list is refused by validation, never dropped. */
        public Builder counterparties(List<String> v) { this.counterparties = v; return this; }
        /** Payee accounts, each {@code { iban, name }}. */
        public Builder accounts(List<Map<String, Object>> v) { this.accounts = v; return this; }
        /** {@code { currency, per_operation?, total?, per_day?, per_week?, per_month?, max_operations?, confirm_above? }}. */
        public Builder limits(Map<String, Object> v) { this.limits = v; return this; }
        /** Not before, seconds since the epoch; now by default. */
        public Builder nbf(long v) { this.nbf = v; return this; }
        /** Expiry; {@code nbf + ttlSeconds} by default. */
        public Builder exp(long v) { this.exp = v; return this; }
        public Builder ttlSeconds(long v) { this.ttlSeconds = v; return this; }
        public Builder maxDepth(int v) { this.maxDepth = v; return this; }
        public Builder purpose(String v) { this.purpose = v; return this; }
        /** {@code { status_list: { uri, idx } }}. */
        public Builder status(Map<String, Object> v) { this.status = v; return this; }
        public Builder id(String v) { this.id = v; return this; }
        public Builder maxLifetimeSeconds(long v) { this.maxLifetimeSeconds = v; return this; }

        /** The mandate; throws {@link IllegalArgumentException} when it is not well formed. */
        public Map<String, Object> build() {
            long start = nbf == null ? Instant.now().getEpochSecond() : nbf;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("v", Scope.MANDATE_VERSION);
            m.put("id", id != null ? id : UUID.randomUUID().toString());
            Map<String, Object> agent = new LinkedHashMap<>();
            agent.put("jwk", agentJwk);
            m.put("agent", agent);
            m.put("actions", actions);
            if (counterparties != null) m.put("counterparties", counterparties);
            if (accounts != null) {
                List<Object> l = new ArrayList<>();
                for (Map<String, Object> a : accounts) {
                    Map<String, Object> x = new LinkedHashMap<>();
                    x.put("iban", a.get("iban"));
                    x.put("name", a.get("name"));
                    l.add(x);
                }
                m.put("accounts", l);
            }
            if (limits != null) m.put("limits", limits);
            m.put("nbf", start);
            m.put("exp", exp == null ? start + ttlSeconds : exp);
            if (maxDepth != null) {
                Map<String, Object> d = new LinkedHashMap<>();
                d.put("max_depth", maxDepth);
                m.put("delegation", d);
            }
            if (purpose != null && !purpose.isEmpty()) m.put("purpose", purpose);
            if (status != null) m.put("status", status);
            List<String> errors = Scope.validateMandate(m, maxLifetimeSeconds);
            if (!errors.isEmpty()) throw new IllegalArgumentException("invalid mandate: " + String.join("; ", errors));
            return m;
        }
    }
}
