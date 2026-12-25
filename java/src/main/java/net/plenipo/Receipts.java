package net.plenipo;

import java.nio.charset.StandardCharsets;
import java.security.interfaces.ECPublicKey;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Decision receipts (experimental, docs/receipts.md): check offline what a verifier decided.
 *
 * <p>A receipt is a compact JWS signed by the verifier, {@code typ: plenipo-receipt+jwt} for a decision and
 * {@code plenipo-outcome+jwt} for how the action ended. Anyone who trusts the verifier's key can check it. The payee
 * is a salted digest unless the verifier chose to show it: its disclosure reveals it. Formats 0.1 and 0.2 are accepted.
 */
public final class Receipts {
    public static final String RECEIPT_TYP = "plenipo-receipt+jwt";
    public static final String OUTCOME_RECEIPT_TYP = "plenipo-outcome+jwt";
    public static final String RECEIPT_VERSION = "0.2";
    public static final List<String> RECEIPT_VERSIONS = List.of("0.1", "0.2");
    public static final List<String> SERVICE_DENY_CODES = List.of(
        "POLICY_DENIED", "PLATFORM_NOT_ADMITTED", "STEP_UP_DENIED", "STEP_UP_EXPIRED", "INVOCATION_MISMATCH", "SERVICE_REFUSED");
    public static final int MAX_RECEIPT_LENGTH = 16 * 1024;

    private static final Set<String> RECEIPT_MEMBERS = Set.of(
        "v", "iss", "iat", "jti", "service", "result", "code", "at", "invocation_hash", "chain_hash", "mandates", "action",
        "amount", "counterparty", "account", "principal", "reservation", "operation_reservation", "catalog", "audit");
    private static final Set<String> RECEIPT_MEMBERS_0_2 = Set.of("by", "confirmed");
    private static final Set<String> OUTCOME_MEMBERS = Set.of("v", "iss", "iat", "jti", "receipt", "outcome");

    private Receipts() {}

    /**
     * Checks a decision receipt. {@code trustedVerifiers} is a list of {@code { "iss": ..., "jwk": ... }}, as a
     * verifier publishes it. Each disclosure must match a digest of the receipt.
     */
    public static VerifiedReceipt verifyReceipt(String token, List<Map<String, Object>> trustedVerifiers, List<String> disclosures)
            throws ReceiptException {
        Map<String, Object> p = verify(token, RECEIPT_TYP, trustedVerifiers);
        List<String> problems = shape(p);
        if (!problems.isEmpty()) throw new ReceiptException("MALFORMED", "receipt: " + String.join("; ", problems));
        Map<String, String> revealed = new LinkedHashMap<>();
        for (String d : disclosures == null ? List.<String>of() : disclosures) {
            Object parsed;
            try {
                parsed = Json.parse(new String(Encoding.b64urlDecode(d), StandardCharsets.UTF_8));
            } catch (IllegalArgumentException e) {
                throw new ReceiptException("MALFORMED", "a disclosure cannot be decoded");
            }
            if (!(parsed instanceof List) || ((List<?>) parsed).size() != 3 || !((List<?>) parsed).stream().allMatch(x -> x instanceof String)) {
                throw new ReceiptException("MALFORMED", "a disclosure must be [salt, name, value]");
            }
            String name = (String) ((List<?>) parsed).get(1), value = (String) ((List<?>) parsed).get(2);
            Object slot = p.get(name);
            if (!(name.equals("counterparty") || name.equals("account")) || !(slot instanceof Map)
                    || !Encoding.sha256(d).equals(((Map<?, ?>) slot).get("_sd"))) {
                throw new ReceiptException("MALFORMED", "the disclosure of " + name + " does not match the receipt");
            }
            revealed.put(name, value);
        }
        return new VerifiedReceipt(p, revealed);
    }

    public static VerifiedReceipt verifyReceipt(String token, List<Map<String, Object>> trustedVerifiers) throws ReceiptException {
        return verifyReceipt(token, trustedVerifiers, List.of());
    }

    /** Checks an outcome receipt and returns its payload; {@code payload.get("receipt")} is the {@code jti} of the decision. */
    public static Map<String, Object> verifyOutcomeReceipt(String token, List<Map<String, Object>> trustedVerifiers) throws ReceiptException {
        Map<String, Object> p = verify(token, OUTCOME_RECEIPT_TYP, trustedVerifiers);
        boolean ok = OUTCOME_MEMBERS.containsAll(p.keySet())
            && in(RECEIPT_VERSIONS, p.get("v"))
            && p.get("iss") instanceof String && p.get("jti") instanceof String && p.get("receipt") instanceof String
            && Scope.isInt(p.get("iat"))
            && in(List.of("executed", "not_executed", "unknown"), p.get("outcome"));
        if (!ok) throw new ReceiptException("MALFORMED", "outcome receipt is malformed");
        return p;
    }

    private static Map<String, Object> verify(String token, String typ, List<Map<String, Object>> trusted) throws ReceiptException {
        if (token == null || token.length() > MAX_RECEIPT_LENGTH || token.chars().filter(c -> c == '.').count() != 2) {
            throw new ReceiptException("MALFORMED", "not a receipt token, or too long");
        }
        String[] parts = token.split("\\.", -1);
        Object header, payload;
        byte[] signature;
        try {
            header = Json.parse(new String(Encoding.b64urlDecode(parts[0]), StandardCharsets.UTF_8));
            payload = Json.parse(new String(Encoding.b64urlDecode(parts[1]), StandardCharsets.UTF_8));
            signature = Encoding.b64urlDecode(parts[2]);
        } catch (IllegalArgumentException e) {
            throw new ReceiptException("MALFORMED", "the receipt cannot be decoded");
        }
        if (!(header instanceof Map) || !typ.equals(((Map<?, ?>) header).get("typ")) || !"ES256".equals(((Map<?, ?>) header).get("alg"))) {
            throw new ReceiptException("MALFORMED", "expected typ " + typ + " and alg ES256");
        }
        if (!(payload instanceof Map)) throw new ReceiptException("MALFORMED", "the receipt payload is not an object");
        @SuppressWarnings("unchecked")
        Map<String, Object> p = (Map<String, Object>) payload;
        List<Object> keys = new ArrayList<>();
        for (Map<String, Object> t : trusted) if (t != null && t.get("iss") != null && t.get("iss").equals(p.get("iss"))) keys.add(t.get("jwk"));
        if (keys.isEmpty()) throw new ReceiptException("UNTRUSTED", "the receipt is signed by " + Scope.shown(p.get("iss")) + ", which is not a trusted verifier");
        if (signature.length != 64) throw new ReceiptException("SIGNATURE_INVALID", "an ES256 signature is 64 bytes");
        byte[] input = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
        for (Object jwk : keys) {
            ECPublicKey key = Keys.publicKeyFromJwk(jwk);
            if (key != null && Keys.verifyEs256(key, input, signature)) return p;
        }
        throw new ReceiptException("SIGNATURE_INVALID", "the receipt signature does not verify with the keys of its verifier");
    }

    /** List.contains, which a list from List.of refuses to answer for null. */
    private static boolean in(List<String> l, Object x) {
        return x != null && l.contains(x);
    }

    private static boolean sdOrValue(Object x) {
        if (!(x instanceof Map) || ((Map<?, ?>) x).size() != 1) return false;
        Map.Entry<?, ?> e = ((Map<?, ?>) x).entrySet().iterator().next();
        return (e.getKey().equals("_sd") || e.getKey().equals("value")) && e.getValue() instanceof String;
    }

    private static List<String> shape(Map<String, Object> p) {
        List<String> e = new ArrayList<>();
        boolean v2 = "0.2".equals(p.get("v"));
        Set<String> extra = new TreeSet<>(p.keySet());
        extra.removeAll(RECEIPT_MEMBERS);
        if (v2) extra.removeAll(RECEIPT_MEMBERS_0_2);
        if (!extra.isEmpty()) e.add("unknown member " + String.join(", ", extra));
        if (!in(RECEIPT_VERSIONS, p.get("v"))) e.add("unsupported version");
        Object result = p.get("result"), code = p.get("code"), by = p.get("by");
        if (v2) {
            if (!"verifier".equals(by) && !"service".equals(by)) e.add("by must be verifier or service");
            if ("service".equals(by) && (!"DENY".equals(result) || !in(SERVICE_DENY_CODES, code))) {
                e.add("a decision by the service is a DENY with a service deny code");
            }
            if ("verifier".equals(by) && in(SERVICE_DENY_CODES, code) && !"INVOCATION_MISMATCH".equals(code)) {
                e.add("a service deny code needs by: service");
            }
            if (p.containsKey("confirmed") && (!"ALLOW".equals(result) || !in(List.of("wallet", "sca"), p.get("confirmed")))) {
                e.add("confirmed is wallet or sca, on an ALLOW");
            }
        }
        for (String k : List.of("iss", "jti", "service", "invocation_hash", "chain_hash", "action")) {
            if (!(p.get(k) instanceof String)) e.add(k + " must be a string");
        }
        if (!Scope.isInt(p.get("iat"))) e.add("iat must be an integer");
        if (!"ALLOW".equals(result) && !"DENY".equals(result)) e.add("result must be ALLOW or DENY");
        if ("DENY".equals(result) && !(code instanceof String)) e.add("a DENY needs a code");
        if ("ALLOW".equals(result) && (p.containsKey("code") || p.containsKey("at"))) e.add("an ALLOW has no code");
        if (p.containsKey("at") && !Scope.isInt(p.get("at"))) e.add("at must be an integer");
        if (p.containsKey("amount")) {
            Object a = p.get("amount");
            boolean ok = a instanceof Map && ((Map<?, ?>) a).keySet().equals(Set.of("value", "currency"))
                && Scope.isInt(((Map<?, ?>) a).get("value")) && ((Map<?, ?>) a).get("currency") instanceof String;
            if (!ok) e.add("amount is malformed");
        }
        for (String k : List.of("principal", "reservation", "operation_reservation")) {
            if (p.containsKey(k) && !(p.get(k) instanceof String)) e.add(k + " must be a string");
        }
        if (p.containsKey("audit")) {
            Object a = p.get("audit");
            boolean ok = a instanceof Map && ((Map<?, ?>) a).keySet().equals(Set.of("seq", "hash"))
                && Scope.isInt(((Map<?, ?>) a).get("seq")) && ((Map<?, ?>) a).get("hash") instanceof String;
            if (!ok) e.add("audit is malformed");
        }
        Object mandates = p.get("mandates");
        if (!(mandates instanceof List) || !((List<?>) mandates).stream().allMatch(x -> x instanceof String)) e.add("mandates must be a list of ids");
        for (String k : List.of("counterparty", "account")) {
            if (p.containsKey(k) && !sdOrValue(p.get(k))) e.add(k + " must be { _sd } or { value }");
        }
        if ("DENY".equals(result) && (p.containsKey("principal") || p.containsKey("reservation") || p.containsKey("operation_reservation"))) {
            e.add("a DENY has no principal or reservation");
        }
        return e;
    }
}
