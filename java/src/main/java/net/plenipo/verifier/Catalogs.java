package net.plenipo.verifier;

import java.math.BigDecimal;
import java.security.interfaces.ECPublicKey;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import net.plenipo.DecodedJwt;
import net.plenipo.Encoding;
import net.plenipo.Scope;

/** Catalogs and customer profiles (docs/spec.md section 2.5), as src/catalog.ts loads and applies them. */
public final class Catalogs {
    public static final String CATALOG_TYP = "plenipo-catalog+jwt";
    public static final int MAX_CATALOG_LENGTH = 256 * 1024;
    private static final Pattern ID_RE = Pattern.compile("[a-z0-9][a-z0-9_-]{0,63}");
    private static final Pattern ACTION_RE = Pattern.compile("(\\*|[a-z0-9_-]+(\\.[a-z0-9_-]+)*(\\.\\*)?)");
    private static final Pattern HOST_RE = Pattern.compile("(\\*\\.)?([a-z0-9-]+\\.)*[a-z0-9-]+");
    private static final Pattern LANG_RE = Pattern.compile("[a-z]{2,3}(-[A-Z]{2})?");
    private static final Pattern CURRENCY_RE = Pattern.compile("[A-Z]{3}");
    private static final List<String> CAPS = List.of("per_operation", "total", "per_day", "per_week", "per_month", "max_operations", "confirm_above");

    /** A catalog version the verifier holds, verified ahead of time. {@code hash} is hash(signed catalog). */
    public record Loaded(String uri, String iss, long version, String hash, Map<String, Object> payload, String token) {}

    /** Why a signed catalog was refused. */
    public static final class CatalogException extends Exception {
        private static final long serialVersionUID = 1L;

        CatalogException(String m) {
            super(m);
        }
    }

    private Catalogs() {}

    /** Verifies a signed catalog against {@code issuers} ({@code { uri, iss, jwk }}) at {@code now}. */
    public static Loaded load(String token, List<Map<String, Object>> issuers, long now) throws CatalogException {
        if (token == null || token.isEmpty() || token.length() > MAX_CATALOG_LENGTH) throw new CatalogException("a signed catalog is a compact JWS of at most " + MAX_CATALOG_LENGTH + " characters");
        DecodedJwt d;
        try {
            d = SdJwtVc.decodeJwt(token);
        } catch (SdJwtVc.Invalid e) {
            throw new CatalogException("the catalog is not a compact JWS");
        }
        if (!CATALOG_TYP.equals(d.header().get("typ")) || !"ES256".equals(d.header().get("alg"))) throw new CatalogException("the catalog must be signed with ES256 and typ " + CATALOG_TYP);
        Map<String, Object> claimed = d.payload();
        boolean any = false, verified = false;
        for (Map<String, Object> i : issuers) {
            if (!java.util.Objects.equals(i.get("uri"), claimed.get("sub")) || !java.util.Objects.equals(i.get("iss"), claimed.get("iss"))) continue;
            any = true;
            ECPublicKey key = Jwks.publicKey(i.get("jwk"));
            if (key != null && SdJwtVc.signatureValid(token, key)) {
                verified = true;
                break;
            }
        }
        if (!any) throw new CatalogException("no trusted issuer for this catalog URI and issuer");
        if (!verified) throw new CatalogException("the catalog signature does not verify with a trusted key");
        List<String> problems = problems(claimed);
        if (!problems.isEmpty()) throw new CatalogException("invalid catalog: " + String.join("; ", problems));
        if (claimed.get("exp") != null && now >= Scope.decimal(claimed.get("exp")).longValue()) throw new CatalogException("catalog version has expired");
        return new Loaded((String) claimed.get("sub"), (String) claimed.get("iss"), Scope.decimal(claimed.get("version")).longValue(),
            Encoding.sha256(token), claimed, token);
    }

    /**
     * True when a held catalog marks an entry covering {@code action} with {@code confirm: "always"}. Every held
     * version counts, expired ones included, so a root under no catalog or another one gets no way around it.
     */
    public static boolean alwaysConfirmed(List<Loaded> catalogs, Object action) {
        if (catalogs == null || !(action instanceof String)) return false;
        for (Loaded c : catalogs) {
            for (Object x : (List<?>) c.payload().get("entries")) {
                Map<?, ?> en = (Map<?, ?>) x;
                if ("always".equals(en.get("confirm")) && net.plenipo.Scope.anyActionCovers(List.of(en.get("action")), (String) action)) return true;
            }
        }
        return false;
    }

    /** The profile {@code id} of the catalog, or null. */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> findProfile(Loaded c, String id) {
        for (Object p : (List<Object>) c.payload().get("profiles")) if (id.equals(((Map<?, ?>) p).get("id"))) return (Map<String, Object>) p;
        return null;
    }

    /** How a mandate goes beyond a profile of the catalog; empty when it stays within. */
    public static List<String> profileViolations(Map<String, Object> mandate, Loaded c, String profileId) {
        Map<String, Object> profile = findProfile(c, profileId);
        if (profile == null) return List.of("catalog " + c.uri() + " has no profile " + profileId);
        List<String> v = new ArrayList<>();
        List<Object> actions = new ArrayList<>();
        for (Object id : (List<?>) profile.get("entries")) {
            for (Object e : (List<?>) c.payload().get("entries")) if (id.equals(((Map<?, ?>) e).get("id"))) actions.add(((Map<?, ?>) e).get("action"));
        }
        String pid = (String) profile.get("id");
        for (Object a : (List<?>) mandate.get("actions")) if (!Scope.anyActionCovers(actions, (String) a)) v.add("action " + a + " is not in profile " + pid);
        if (profile.get("counterparties") != null) {
            List<?> pc = (List<?>) profile.get("counterparties");
            if (mandate.get("counterparties") == null) {
                v.add("profile " + pid + " restricts payees, the mandate does not");
            } else {
                for (Object cp : (List<?>) mandate.get("counterparties")) {
                    boolean covered = false;
                    for (Object p : pc) covered |= Scope.hostCovers((String) p, (String) cp);
                    if (!covered) v.add("payee " + cp + " is outside profile " + pid);
                }
            }
        }
        Map<?, ?> pl = (Map<?, ?>) profile.get("limits");
        if (pl != null) {
            Map<?, ?> ml = (Map<?, ?>) mandate.get("limits");
            if (ml == null) {
                v.add("profile " + pid + " has caps, the mandate has no limits");
            } else if (!java.util.Objects.equals(ml.get("currency"), pl.get("currency"))) {
                v.add("the mandate is in " + ml.get("currency") + ", profile " + pid + " in " + pl.get("currency"));
            } else {
                if (pl.get("per_operation") != null) {
                    BigDecimal largest = Scope.largestPayment(ml);
                    BigDecimal cap = Scope.decimal(pl.get("per_operation"));
                    if (largest == null || largest.compareTo(cap) > 0) {
                        v.add("a payment of up to " + (largest == null ? "any amount" : largest.toPlainString()) + " exceeds the profile's " + cap.toPlainString());
                    }
                }
                for (String k : List.of("total", "per_day", "per_week", "per_month", "max_operations", "confirm_above")) {
                    if (pl.get(k) == null) continue;
                    if (ml.get(k) == null) v.add("profile " + pid + " sets limits." + k + ", the mandate does not");
                    else if (Scope.decimal(ml.get(k)).compareTo(Scope.decimal(pl.get(k))) > 0) v.add("limits." + k + " " + ml.get(k) + " exceeds the profile's " + pl.get(k));
                }
            }
        }
        if (profile.get("max_lifetime_seconds") != null
                && Scope.decimal(mandate.get("exp")).subtract(Scope.decimal(mandate.get("nbf"))).compareTo(Scope.decimal(profile.get("max_lifetime_seconds"))) > 0) {
            v.add("the mandate lasts longer than the profile's " + profile.get("max_lifetime_seconds") + " seconds");
        }
        int depth = Scope.maxDepth(mandate);
        if (profile.get("max_delegation_depth") != null && depth > Scope.decimal(profile.get("max_delegation_depth")).intValue()) {
            v.add("delegation depth " + depth + " exceeds the profile's " + profile.get("max_delegation_depth"));
        }
        return v;
    }

    private static boolean closed(Object o, Set<String> allowed, String path, List<String> e) {
        if (!(o instanceof Map)) {
            e.add(path + " must be an object");
            return false;
        }
        for (Object k : ((Map<?, ?>) o).keySet()) if (!allowed.contains(k)) e.add("unknown member " + path + "." + k);
        return true;
    }

    private static boolean shownText(Object v) {
        return v instanceof String && !((String) v).isEmpty() && ((String) v).length() <= 200 && !Scope.hasControl((String) v) && !Scope.straySpaces((String) v);
    }

    private static void checkLabel(Object l, String path, List<String> e) {
        if (!(l instanceof Map) || ((Map<?, ?>) l).isEmpty()) {
            e.add(path + " must map at least one language tag to a text");
            return;
        }
        for (Map.Entry<?, ?> x : ((Map<?, ?>) l).entrySet()) {
            if (!LANG_RE.matcher((String) x.getKey()).matches()) e.add(path + " has an invalid language tag " + x.getKey());
            if (!shownText(x.getValue())) e.add(path + "." + x.getKey() + " must be 1 to 200 characters, without control or format characters or stray spaces");
        }
    }

    private static boolean isAmount(Object v) {
        return Scope.isSafeInt(v) && Scope.decimal(v).signum() >= 0;
    }

    /** Problems with a catalog payload, as catalogProblems in TypeScript. */
    static List<String> problems(Map<String, Object> p) {
        List<String> e = new ArrayList<>();
        if (!closed(p, Set.of("iss", "sub", "version", "iat", "exp", "entries", "profiles"), "catalog", e)) return e;
        if (!(p.get("iss") instanceof String) || ((String) p.get("iss")).isEmpty()) e.add("catalog.iss must be a string");
        // The catalog URI follows the same rule as the catalog member of a mandate.
        if (!Scope.catalogReferenceProblems(Map.of("uri", p.get("sub") == null ? 0 : p.get("sub"), "hash", "A".repeat(43), "profile", "p")).isEmpty()) {
            e.add("catalog.sub must be an https URI without fragment or credentials");
        }
        if (!Scope.isSafeInt(p.get("version")) || Scope.decimal(p.get("version")).compareTo(BigDecimal.ONE) < 0) e.add("catalog.version must be a positive integer");
        if (!Scope.isSafeInt(p.get("iat"))) e.add("catalog.iat must be an integer");
        if (p.containsKey("exp") && (!Scope.isSafeInt(p.get("exp")) || !Scope.isSafeInt(p.get("iat")) || Scope.decimal(p.get("exp")).compareTo(Scope.decimal(p.get("iat"))) <= 0)) {
            e.add("catalog.exp must be an integer after iat");
        }
        Set<String> ids = new HashSet<>();
        Object entries = p.get("entries");
        if (!(entries instanceof List) || ((List<?>) entries).isEmpty() || ((List<?>) entries).size() > 500) {
            e.add("catalog.entries must hold 1 to 500 entries");
        } else {
            List<?> l = (List<?>) entries;
            for (int i = 0; i < l.size(); i++) {
                String path = "catalog.entries[" + i + "]";
                if (!closed(l.get(i), Set.of("id", "action", "label", "moves_money", "endpoints", "rar", "confirm"), path, e)) continue;
                Map<?, ?> x = (Map<?, ?>) l.get(i);
                if (!(x.get("id") instanceof String) || !ID_RE.matcher((String) x.get("id")).matches()) e.add(path + ".id must be 1 to 64 lowercase letters, digits, _ or -");
                else if (!ids.add((String) x.get("id"))) e.add(path + ".id " + x.get("id") + " is used twice");
                if (!(x.get("action") instanceof String) || !ACTION_RE.matcher((String) x.get("action")).matches()) e.add(path + ".action is not an action name");
                checkLabel(x.get("label"), path + ".label", e);
                if (!(x.get("moves_money") instanceof Boolean)) e.add(path + ".moves_money must be a boolean");
                if (x.containsKey("endpoints") && (!(x.get("endpoints") instanceof List) || ((List<?>) x.get("endpoints")).stream().anyMatch(s -> !shownText(s)))) {
                    e.add(path + ".endpoints must be an array of short texts");
                }
                if (x.containsKey("confirm") && !"always".equals(x.get("confirm"))) e.add(path + ".confirm must be \"always\" when present");
                if (x.containsKey("rar")) {
                    Object r = x.get("rar");
                    if (!(r instanceof Map) || !(((Map<?, ?>) r).get("type") instanceof String) || ((String) ((Map<?, ?>) r).get("type")).isEmpty()) {
                        e.add(path + ".rar must be an object with a type");
                    }
                }
            }
        }
        Set<String> profileIds = new HashSet<>();
        Object profiles = p.get("profiles");
        if (!(profiles instanceof List) || ((List<?>) profiles).isEmpty() || ((List<?>) profiles).size() > 200) {
            e.add("catalog.profiles must hold 1 to 200 profiles");
        } else {
            List<?> l = (List<?>) profiles;
            for (int i = 0; i < l.size(); i++) {
                String path = "catalog.profiles[" + i + "]";
                if (!closed(l.get(i), Set.of("id", "label", "entries", "counterparties", "limits", "max_lifetime_seconds", "max_delegation_depth"), path, e)) continue;
                Map<?, ?> x = (Map<?, ?>) l.get(i);
                if (!(x.get("id") instanceof String) || !ID_RE.matcher((String) x.get("id")).matches()) e.add(path + ".id must be 1 to 64 lowercase letters, digits, _ or -");
                else if (!profileIds.add((String) x.get("id"))) e.add(path + ".id " + x.get("id") + " is used twice");
                checkLabel(x.get("label"), path + ".label", e);
                if (!(x.get("entries") instanceof List) || ((List<?>) x.get("entries")).isEmpty()) {
                    e.add(path + ".entries must name at least one entry");
                } else {
                    for (Object id : (List<?>) x.get("entries")) {
                        if (!(id instanceof String) || !ids.contains(id)) e.add(path + ".entries names " + Scope.shown(id) + ", which is not an entry of the catalog");
                    }
                }
                if (x.containsKey("counterparties")) {
                    Object cps = x.get("counterparties");
                    if (!(cps instanceof List) || ((List<?>) cps).isEmpty()) e.add(path + ".counterparties must be a non-empty array when present");
                    else for (Object c : (List<?>) cps) if (!(c instanceof String) || !HOST_RE.matcher((String) c).matches()) e.add(path + ".counterparties holds an invalid host pattern");
                }
                if (x.containsKey("limits")) {
                    String lpath = path + ".limits";
                    Set<String> keys = new HashSet<>(CAPS);
                    keys.add("currency");
                    if (closed(x.get("limits"), keys, lpath, e)) {
                        Map<?, ?> lim = (Map<?, ?>) x.get("limits");
                        if (!(lim.get("currency") instanceof String) || !CURRENCY_RE.matcher((String) lim.get("currency")).matches()) e.add(lpath + ".currency must be an ISO 4217 code");
                        boolean any = false;
                        for (String k : CAPS) {
                            if (!lim.containsKey(k)) continue;
                            any = true;
                            boolean ok = k.equals("max_operations") ? Scope.isSafeInt(lim.get(k)) && Scope.decimal(lim.get(k)).compareTo(BigDecimal.ONE) >= 0 : isAmount(lim.get(k));
                            if (!ok) e.add(lpath + "." + k + " is not a valid limit");
                        }
                        if (!any) e.add(lpath + " needs at least one cap");
                    }
                }
                if (x.containsKey("max_lifetime_seconds") && !(Scope.isSafeInt(x.get("max_lifetime_seconds")) && Scope.decimal(x.get("max_lifetime_seconds")).signum() > 0)) {
                    e.add(path + ".max_lifetime_seconds must be a positive integer");
                }
                if (x.containsKey("max_delegation_depth")) {
                    Object d = x.get("max_delegation_depth");
                    if (!(Scope.isInt(d) && Scope.decimal(d).signum() >= 0 && Scope.decimal(d).compareTo(BigDecimal.valueOf(5)) <= 0)) e.add(path + ".max_delegation_depth must be an integer from 0 to 5");
                }
            }
        }
        return e;
    }
}
