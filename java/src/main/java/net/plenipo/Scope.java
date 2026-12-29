package net.plenipo;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Mandate rules (docs/spec.md sections 3 and 4), as src/scope.ts and the Python package apply them: a well-formed
 * mandate, and a child that narrows its parent, never widens it. The messages are those of the TypeScript library.
 */
public final class Scope {
    public static final String MANDATE_VERSION = "0.1";
    public static final int MAX_DEPTH = 5;
    public static final int MAX_OPERATIONS = 1_000_000;
    public static final List<String> PERIOD_LIMITS = List.of("per_day", "per_week", "per_month");
    public static final int MAX_PURPOSE_LENGTH = 500;
    public static final int MAX_ACCOUNTS = 20;
    public static final int MAX_ACCOUNT_NAME_LENGTH = 140;
    public static final long DEFAULT_MAX_LIFETIME = 90L * 24 * 3600;

    static final Pattern CONCRETE_ACTION_RE = Pattern.compile("[a-z0-9_-]+(\\.[a-z0-9_-]+)*");
    static final Pattern CONCRETE_HOST_RE = Pattern.compile("([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");
    static final Pattern IDEMPOTENCY_KEY_RE = Pattern.compile("[A-Za-z0-9_-]{16,128}");
    private static final Set<String> INVOCATION_MEMBERS = Set.of("mandate", "action", "counterparty", "amount", "aud", "nonce", "iat", "args_hash", "chain_hash", "idem");
    static final Pattern ACTION_RE = Pattern.compile("(\\*|[a-z0-9_-]+(\\.[a-z0-9_-]+)*(\\.\\*)?)");
    static final Pattern HOST_RE = Pattern.compile("(\\*\\.)?([a-z0-9-]+\\.)*[a-z0-9-]+");
    static final Pattern CURRENCY_RE = Pattern.compile("[A-Z]{3}");
    static final Pattern IBAN_RE = Pattern.compile("[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}");
    static final Pattern CATALOG_HASH_RE = Pattern.compile("[A-Za-z0-9_-]{43}");
    static final Pattern CATALOG_ID_RE = Pattern.compile("[a-z0-9][a-z0-9_-]{0,63}");

    private static final List<String> AMOUNT_LIMITS = List.of("per_operation", "total", "per_day", "per_week", "per_month", "confirm_above");
    private static final List<String> ALL_LIMITS = List.of("per_operation", "total", "per_day", "per_week", "per_month", "max_operations", "confirm_above");
    private static final Map<String, Set<String>> MEMBERS = Map.of(
        "mandate", Set.of("v", "id", "agent", "actions", "counterparties", "accounts", "limits", "nbf", "exp", "delegation", "purpose", "status", "principal", "catalog"),
        "account", Set.of("iban", "name"),
        "agent", Set.of("jwk"),
        "limits", Set.of("currency", "per_operation", "total", "per_day", "per_week", "per_month", "max_operations", "confirm_above"),
        "delegation", Set.of("max_depth"),
        "status", Set.of("status_list"),
        "status_list", Set.of("uri", "idx"));

    private Scope() {}

    /** True when {@code pattern} covers the concrete or wildcard action {@code action}. */
    public static boolean actionCovers(String pattern, String action) {
        if (pattern.equals("*") || pattern.equals(action)) return true;
        if (pattern.endsWith(".*")) {
            String base = pattern.substring(0, pattern.length() - 2);
            return action.equals(base) || action.startsWith(base + ".");
        }
        return false;
    }

    /** True when {@code pattern} covers the host or host pattern {@code host}. */
    public static boolean hostCovers(String pattern, String host) {
        String p = pattern.toLowerCase(Locale.ROOT), h = host.toLowerCase(Locale.ROOT);
        if (p.equals(h)) return true;
        if (p.startsWith("*.")) {
            String base = p.substring(2);
            String target = h.startsWith("*.") ? h.substring(2) : h;
            return target.equals(base) || target.endsWith("." + base);
        }
        return false;
    }

    /** True when one of {@code patterns} covers {@code action}. */
    public static boolean anyActionCovers(List<?> patterns, String action) {
        for (Object p : patterns) if (p instanceof String && actionCovers((String) p, action)) return true;
        return false;
    }

    /** True when {@code patterns} is null (no restriction) or one of them covers {@code host}. */
    public static boolean counterpartyAllowed(List<?> patterns, String host) {
        if (patterns == null) return true;
        for (Object p : patterns) if (p instanceof String && hostCovers((String) p, host)) return true;
        return false;
    }

    /** The largest single payment the amounts of {@code limits} allow; null when none caps it. */
    public static BigDecimal largestPayment(Map<?, ?> limits) {
        BigDecimal min = null;
        for (String k : List.of("per_operation", "total", "per_day", "per_week", "per_month")) {
            if (limits.get(k) == null) continue;
            BigDecimal v = decimal(limits.get(k));
            if (min == null || v.compareTo(min) < 0) min = v;
        }
        return min;
    }

    /**
     * The calendar period that contains {@code now}, named by its first day in UTC: {@code day:2026-12-20},
     * {@code week:2026-12-14} (weeks start on Monday), {@code month:2026-12}.
     */
    public static String periodOf(String limit, long now) {
        java.time.LocalDate d = java.time.Instant.ofEpochSecond(now).atZone(java.time.ZoneOffset.UTC).toLocalDate();
        switch (limit) {
            case "per_month": return "month:" + d.toString().substring(0, 7);
            case "per_week": return "week:" + d.minusDays(d.getDayOfWeek().getValue() - 1L);
            case "per_day": return "day:" + d;
            default: throw new IllegalArgumentException("not a limit per period: " + limit);
        }
    }

    /**
     * The ledger key of the spending of one mandate in one calendar period. A payment accepted just before
     * {@code nbf}, within the clock skew, counts in the period in which the mandate starts.
     */
    public static String periodLedgerKey(Map<String, Object> m, String limit, long now) {
        long nbf = decimal(m.get("nbf")).longValue();
        return Encoding.mandateHash(m) + "#" + periodOf(limit, Math.max(now, nbf));
    }

    /**
     * Problems with an amount object, as amountProblems in TypeScript: exactly {@code value}, a non-negative safe
     * integer in minor units, and {@code currency}, an ISO 4217 code. Another member is refused, like an unknown
     * member of the invocation: a reader that took it into account would see another amount.
     */
    public static List<String> amountProblems(Map<?, ?> a) {
        List<String> e = new ArrayList<>();
        Object v = a.get("value"), c = a.get("currency");
        if (!isSafeInt(v) || decimal(v).signum() < 0) e.add("amount.value must be a non-negative integer in minor units");
        if (!(c instanceof String) || !CURRENCY_RE.matcher((String) c).matches()) e.add("amount.currency must be an ISO 4217 code");
        List<String> extra = new ArrayList<>();
        for (Object k : a.keySet()) if (!"value".equals(k) && !"currency".equals(k)) extra.add(String.valueOf(k));
        if (!extra.isEmpty()) e.add("amount has an unknown member " + String.join(", ", extra));
        return e;
    }

    /**
     * Problems with an untrusted invocation payload, as validateInvocationPayload in TypeScript: every member the
     * verifier compares has exactly the expected type and shape.
     */
    public static List<String> validateInvocationPayload(Object p) {
        if (!(p instanceof Map)) return List.of("invocation payload is not an object");
        Map<?, ?> x = (Map<?, ?>) p;
        List<String> e = new ArrayList<>();
        if (!(x.get("mandate") instanceof String) || ((String) x.get("mandate")).isEmpty()) e.add("mandate must be a string");
        if (!(x.get("action") instanceof String) || !CONCRETE_ACTION_RE.matcher((String) x.get("action")).matches()) {
            e.add("action must be a concrete action name without wildcards");
        }
        if (x.containsKey("counterparty")) {
            Object c = x.get("counterparty");
            if (!(c instanceof String) || ((String) c).length() > 253 || !CONCRETE_HOST_RE.matcher((String) c).matches()) {
                e.add("counterparty must be a concrete lowercase host name");
            }
        }
        if (x.containsKey("amount")) {
            Object a = x.get("amount");
            if (!(a instanceof Map)) {
                e.add("amount must be an object");
            } else {
                e.addAll(amountProblems((Map<?, ?>) a));
            }
        }
        if (!(x.get("aud") instanceof String) || ((String) x.get("aud")).isEmpty()) e.add("aud must be a string");
        Object nonce = x.get("nonce");
        if (!(nonce instanceof String) || ((String) nonce).isEmpty() || ((String) nonce).length() > 256) e.add("nonce must be a string of 1 to 256 characters");
        if (!(x.get("iat") instanceof Number) || !isInt(x.get("iat"))) e.add("iat must be an integer");
        if (x.containsKey("args_hash") && !(x.get("args_hash") instanceof String)) e.add("args_hash must be a string");
        if (x.containsKey("idem")) {
            if (!(x.get("idem") instanceof String) || !IDEMPOTENCY_KEY_RE.matcher((String) x.get("idem")).matches()) e.add("idem must be 16 to 128 base64url characters");
            if (!x.containsKey("args_hash")) e.add("idem requires args_hash");
        }
        List<String> extra = new ArrayList<>();
        for (Object k : x.keySet()) if (!INVOCATION_MEMBERS.contains(k)) extra.add(String.valueOf(k));
        if (!extra.isEmpty()) e.add("unknown member " + String.join(", ", extra));
        return e;
    }

    /** {@code delegation.max_depth}, 0 when absent. */
    public static int maxDepth(Map<String, Object> m) {
        Object d = m.get("delegation");
        if (d instanceof Map && ((Map<?, ?>) d).get("max_depth") instanceof Number) {
            return ((Number) ((Map<?, ?>) d).get("max_depth")).intValue();
        }
        return 0;
    }

    /** How {@code child} widens {@code parent}; empty means the delegation narrows or keeps the parent authority. */
    public static List<String> attenuationViolations(Map<String, Object> parent, Map<String, Object> child) {
        List<String> v = new ArrayList<>();
        for (Object a : list(child.get("actions"))) {
            boolean covered = false;
            for (Object p : list(parent.get("actions"))) covered |= actionCovers((String) p, (String) a);
            if (!covered) v.add("action " + a + " is not covered by the parent");
        }
        if (parent.containsKey("counterparties")) {
            if (!child.containsKey("counterparties")) {
                v.add("parent restricts counterparties but child does not");
            } else {
                for (Object c : list(child.get("counterparties"))) {
                    boolean covered = false;
                    for (Object p : list(parent.get("counterparties"))) covered |= hostCovers((String) p, (String) c);
                    if (!covered) v.add("counterparty " + c + " is not covered by the parent");
                }
            }
        }
        if (parent.containsKey("accounts")) {
            if (!child.containsKey("accounts")) {
                v.add("parent restricts accounts but child does not");
            } else {
                for (Object o : list(child.get("accounts"))) {
                    Map<?, ?> a = (Map<?, ?>) o;
                    Map<?, ?> found = null;
                    for (Object p : list(parent.get("accounts"))) {
                        if (((Map<?, ?>) p).get("iban").equals(a.get("iban"))) {
                            found = (Map<?, ?>) p;
                            break;
                        }
                    }
                    if (found == null) v.add("account " + a.get("iban") + " is not covered by the parent");
                    else if (!found.get("name").equals(a.get("name"))) v.add("account " + a.get("iban") + " names another holder than the parent");
                }
            }
        }
        if (parent.containsKey("limits")) {
            Map<?, ?> pl = (Map<?, ?>) parent.get("limits");
            Object c = child.get("limits");
            if (c == null) {
                v.add("parent has limits but child does not");
            } else {
                Map<?, ?> cl = (Map<?, ?>) c;
                if (!java.util.Objects.equals(cl.get("currency"), pl.get("currency"))) {
                    v.add("currency " + shownMember(cl, "currency") + " differs from parent " + shownMember(pl, "currency"));
                }
                for (String k : ALL_LIMITS) {
                    if (!pl.containsKey(k)) continue;
                    if (!cl.containsKey(k)) v.add("parent sets limits." + k + " but child does not");
                    else if (decimal(cl.get(k)).compareTo(decimal(pl.get(k))) > 0) {
                        v.add("limits." + k + " " + shown(cl.get(k)) + " exceeds parent " + shown(pl.get(k)));
                    }
                }
            }
        }
        if (decimal(child.get("nbf")).compareTo(decimal(parent.get("nbf"))) < 0) v.add("child starts before parent");
        if (decimal(child.get("exp")).compareTo(decimal(parent.get("exp"))) > 0) v.add("child expires after parent");
        if (maxDepth(parent) >= 1 && maxDepth(child) > maxDepth(parent) - 1) {
            v.add("child max_depth " + maxDepth(child) + " exceeds " + (maxDepth(parent) - 1));
        }
        return v;
    }

    /** Problems with a mandate with the default policy; empty means well formed. */
    public static List<String> validateMandate(Object m) {
        return validateMandate(m, DEFAULT_MAX_LIFETIME);
    }

    /** Problems with a mandate, as validateMandate in the TypeScript library; empty means well formed. */
    @SuppressWarnings("unchecked")
    public static List<String> validateMandate(Object mandate, long maxLifetimeSeconds) {
        if (!(mandate instanceof Map)) return List.of("mandate is not an object");
        Map<String, Object> m = (Map<String, Object>) mandate;
        List<String> e = new ArrayList<>();
        if (!MANDATE_VERSION.equals(m.get("v"))) e.add("unsupported version " + shownMember(m, "v"));
        e.addAll(unknownMembers(m));
        if (!(m.get("id") instanceof String) || ((String) m.get("id")).length() < 8) e.add("id missing or too short");
        Object agent = m.get("agent");
        if (!(agent instanceof Map) || !(((Map<?, ?>) agent).get("jwk") instanceof Map)) e.add("agent.jwk missing");
        else if (((Map<?, ?>) ((Map<?, ?>) agent).get("jwk")).containsKey("d")) e.add("agent.jwk contains a private key");
        Object actions = m.get("actions");
        if (!(actions instanceof List) || ((List<?>) actions).isEmpty()) {
            e.add("actions missing");
        } else {
            for (Object a : (List<?>) actions) {
                if (!(a instanceof String) || !ACTION_RE.matcher((String) a).matches()) e.add("invalid action " + shown(a));
            }
        }
        if (m.containsKey("counterparties")) {
            Object cps = m.get("counterparties");
            if (!(cps instanceof List) || ((List<?>) cps).isEmpty()) {
                e.add("counterparties must be a non-empty array when present");
            } else {
                for (Object c : (List<?>) cps) {
                    if (!(c instanceof String) || !HOST_RE.matcher(((String) c).toLowerCase(Locale.ROOT)).matches()) e.add("invalid counterparty " + shown(c));
                }
            }
        }
        if (m.containsKey("accounts")) e.addAll(validateAccounts(m.get("accounts")));
        if (m.containsKey("limits")) e.addAll(validateLimits(m.get("limits")));
        Object nbf = m.get("nbf"), exp = m.get("exp");
        if (!isInt(nbf)) e.add("nbf missing");
        if (!isInt(exp)) e.add("exp missing");
        if (isInt(nbf) && isInt(exp)) {
            BigDecimal n = decimal(nbf), x = decimal(exp);
            if (x.compareTo(n) <= 0) e.add("exp must be after nbf");
            if (x.subtract(n).compareTo(BigDecimal.valueOf(maxLifetimeSeconds)) > 0) e.add("lifetime exceeds " + maxLifetimeSeconds + " seconds");
        }
        if (m.containsKey("delegation")) {
            Object d = m.get("delegation");
            Object md = d instanceof Map ? ((Map<?, ?>) d).get("max_depth") : null;
            if (!isInt(md) || decimal(md).compareTo(BigDecimal.ZERO) < 0 || decimal(md).compareTo(BigDecimal.valueOf(MAX_DEPTH)) > 0) {
                e.add("delegation.max_depth must be an integer between 0 and " + MAX_DEPTH);
            }
        }
        if (m.containsKey("purpose")) {
            Object p = m.get("purpose");
            if (!(p instanceof String)) e.add("purpose must be a string");
            else if (((String) p).length() > MAX_PURPOSE_LENGTH) e.add("purpose must be at most " + MAX_PURPOSE_LENGTH + " characters");
            else if (hasControl((String) p)) e.add("purpose must not contain control, format or line separator characters");
            else if (straySpaces((String) p)) e.add("purpose must not start or end with spaces or contain consecutive spaces");
        }
        if (m.containsKey("status") && !isStatusReference(m.get("status"))) e.add("status must be { status_list: { uri, idx } }");
        if (m.containsKey("catalog")) e.addAll(catalogReferenceProblems(m.get("catalog")));
        return e;
    }

    /** An IBAN in its electronic form (uppercase, no spaces), or null when it is not a valid IBAN (mod 97). */
    public static String normalizeIban(Object value) {
        if (!(value instanceof String) || ((String) value).length() > 64) return null;
        String iban = ((String) value).replace(" ", "").toUpperCase(Locale.ROOT);
        if (!IBAN_RE.matcher(iban).matches()) return null;
        String moved = iban.substring(4) + iban.substring(0, 4);
        int rest = 0;
        for (char ch : moved.toCharArray()) {
            String digits = ch >= 'A' ? Integer.toString(ch - 55) : String.valueOf(ch);
            for (char d : digits.toCharArray()) rest = (rest * 10 + (d - '0')) % 97;
        }
        return rest == 1 ? iban : null;
    }

    /** Problems with the {@code catalog} member of a mandate (spec section 2.5), as catalogReferenceProblems in TypeScript. */
    public static List<String> catalogReferenceProblems(Object r) {
        if (!(r instanceof Map)) return List.of("catalog must be { uri, hash, profile }");
        Map<?, ?> x = (Map<?, ?>) r;
        List<String> e = new ArrayList<>();
        for (Object k : x.keySet()) if (!Set.of("uri", "hash", "profile").contains(k)) e.add("unknown member catalog." + k);
        if (!(x.get("uri") instanceof String) || !Urls.isNormalHttpsUrl((String) x.get("uri"))) {
            e.add("catalog.uri must be an https URI without fragment or credentials");
        }
        if (!(x.get("hash") instanceof String) || !CATALOG_HASH_RE.matcher((String) x.get("hash")).matches()) {
            e.add("catalog.hash must be the base64url SHA-256 of the signed catalog");
        }
        if (!(x.get("profile") instanceof String) || !CATALOG_ID_RE.matcher((String) x.get("profile")).matches()) {
            e.add("catalog.profile must be a profile id");
        }
        return e;
    }

    public static boolean isStatusReference(Object x) {
        if (!(x instanceof Map)) return false;
        Object sl = ((Map<?, ?>) x).get("status_list");
        if (!(sl instanceof Map)) return false;
        Object uri = ((Map<?, ?>) sl).get("uri"), idx = ((Map<?, ?>) sl).get("idx");
        if (!(uri instanceof String) || ((String) uri).length() > 2048 || !isSafeInt(idx) || decimal(idx).signum() < 0) return false;
        return Urls.isHttpsUrl((String) uri);
    }

    private static List<String> unknownMembers(Map<String, Object> x) {
        List<String> found = new ArrayList<>();
        check(found, x, "mandate", "");
        check(found, x.get("agent"), "agent", "agent.");
        check(found, x.get("limits"), "limits", "limits.");
        check(found, x.get("delegation"), "delegation", "delegation.");
        check(found, x.get("status"), "status", "status.");
        if (x.get("accounts") instanceof List) {
            List<?> l = (List<?>) x.get("accounts");
            for (int i = 0; i < l.size(); i++) check(found, l.get(i), "account", "accounts[" + i + "].");
        }
        if (x.get("status") instanceof Map) check(found, ((Map<?, ?>) x.get("status")).get("status_list"), "status_list", "status.status_list.");
        return found;
    }

    private static void check(List<String> found, Object o, String kind, String path) {
        if (!(o instanceof Map)) return;
        for (Object k : ((Map<?, ?>) o).keySet()) if (!MEMBERS.get(kind).contains(k)) found.add("unknown member " + path + k);
    }

    private static List<String> validateAccounts(Object accounts) {
        if (!(accounts instanceof List) || ((List<?>) accounts).isEmpty() || ((List<?>) accounts).size() > MAX_ACCOUNTS) {
            return List.of("accounts must be a non-empty array of at most " + MAX_ACCOUNTS + " entries when present");
        }
        List<String> e = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        List<?> l = (List<?>) accounts;
        for (int i = 0; i < l.size(); i++) {
            if (!(l.get(i) instanceof Map)) {
                e.add("accounts[" + i + "] is not an object");
                continue;
            }
            Map<?, ?> a = (Map<?, ?>) l.get(i);
            Object iban = a.get("iban"), name = a.get("name");
            if (!(iban instanceof String) || !iban.equals(normalizeIban(iban))) e.add("accounts[" + i + "].iban must be a valid IBAN, uppercase and without spaces");
            else if (!seen.add((String) iban)) e.add("accounts[" + i + "].iban is listed twice");
            if (!(name instanceof String) || ((String) name).isEmpty() || ((String) name).length() > MAX_ACCOUNT_NAME_LENGTH) {
                e.add("accounts[" + i + "].name must be 1 to " + MAX_ACCOUNT_NAME_LENGTH + " characters");
            } else if (hasControl((String) name) || straySpaces((String) name)) {
                e.add("accounts[" + i + "].name must not contain control or format characters or stray spaces");
            }
        }
        return e;
    }

    private static List<String> validateLimits(Object limits) {
        if (!(limits instanceof Map)) return List.of("limits is not an object");
        Map<?, ?> l = (Map<?, ?>) limits;
        List<String> e = new ArrayList<>();
        if (!(l.get("currency") instanceof String) || !CURRENCY_RE.matcher((String) l.get("currency")).matches()) e.add("limits.currency must be an ISO 4217 code");
        for (String k : AMOUNT_LIMITS) {
            if (l.containsKey(k) && (!isSafeInt(l.get(k)) || decimal(l.get(k)).signum() < 0)) e.add("limits." + k + " must be a non-negative integer in minor units");
        }
        if (l.containsKey("max_operations")) {
            Object ops = l.get("max_operations");
            if (!isSafeInt(ops) || decimal(ops).compareTo(BigDecimal.ONE) < 0 || decimal(ops).compareTo(BigDecimal.valueOf(MAX_OPERATIONS)) > 0) {
                e.add("limits.max_operations must be an integer from 1 to " + MAX_OPERATIONS);
            }
        }
        boolean any = false;
        for (String k : ALL_LIMITS) any |= l.containsKey(k);
        if (!any) e.add("limits needs per_operation, total, per_day, per_week, per_month, max_operations or confirm_above");
        return e;
    }

    /** As {@code /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u}. */
    public static boolean hasControl(String s) {
        return s.codePoints().anyMatch(c -> {
            int t = Character.getType(c);
            return t == Character.CONTROL || t == Character.FORMAT || t == Character.LINE_SEPARATOR || t == Character.PARAGRAPH_SEPARATOR;
        });
    }

    /** As {@code /^\s|\s$|\s\s/u}, with the white space of ECMAScript. */
    public static boolean straySpaces(String s) {
        if (s.isEmpty()) return false;
        if (jsSpace(s.charAt(0)) || jsSpace(s.charAt(s.length() - 1))) return true;
        for (int i = 1; i < s.length(); i++) if (jsSpace(s.charAt(i - 1)) && jsSpace(s.charAt(i))) return true;
        return false;
    }

    private static boolean jsSpace(char c) {
        return c == '\t' || c == '\n' || c == 0x0B || c == '\f' || c == '\r' || c == ' ' || c == 0xA0 || c == 0x1680
            || (c >= 0x2000 && c <= 0x200A) || c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F || c == 0x3000 || c == 0xFEFF;
    }

    /** As Number.isInteger: a JSON number with an integral value. */
    public static boolean isInt(Object x) {
        if (x instanceof Long || x instanceof Integer || x instanceof Short || x instanceof Byte || x instanceof BigInteger) return true;
        if (x instanceof Double || x instanceof Float) {
            double d = ((Number) x).doubleValue();
            return !Double.isInfinite(d) && !Double.isNaN(d) && d == Math.rint(d);
        }
        if (x instanceof BigDecimal) return ((BigDecimal) x).stripTrailingZeros().scale() <= 0;
        return false;
    }

    /** As Number.isSafeInteger. */
    public static boolean isSafeInt(Object x) {
        return isInt(x) && decimal(x).abs().compareTo(BigDecimal.valueOf(Encoding.MAX_SAFE_INTEGER)) <= 0;
    }

    /** A JSON number as a BigDecimal, for comparisons; throws for anything else. */
    public static BigDecimal decimal(Object x) {
        if (x instanceof BigDecimal) return (BigDecimal) x;
        if (x instanceof BigInteger) return new BigDecimal((BigInteger) x);
        if (x instanceof Long || x instanceof Integer || x instanceof Short || x instanceof Byte) return BigDecimal.valueOf(((Number) x).longValue());
        if (x instanceof Number) return new BigDecimal(((Number) x).doubleValue());
        throw new IllegalArgumentException("not a number: " + shown(x));
    }

    private static List<?> list(Object o) {
        return o instanceof List ? (List<?>) o : List.of();
    }

    private static String shownMember(Map<?, ?> m, String k) {
        return m.containsKey(k) ? shown(m.get(k)) : "undefined";
    }

    /** An untrusted value for an error message, as {@code shown} in src/scope.ts writes it. */
    public static String shown(Object v) {
        if (v instanceof Map) return "an object";
        if (v instanceof List) return "an array";
        if (v instanceof Number) {
            try {
                return Encoding.number((Number) v);
            } catch (IllegalArgumentException e) {
                return v.toString();
            }
        }
        return String.valueOf(v);
    }
}
