package net.plenipo.verifier;

import java.nio.charset.StandardCharsets;
import java.security.interfaces.ECPublicKey;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import net.plenipo.DecodedJwt;
import net.plenipo.Encoding;
import net.plenipo.Json;

/**
 * Verification of an SD-JWT VC presentation with a key binding JWT (RFC 9901, SD-JWT VC), as the TypeScript library
 * does through `@sd-jwt/sd-jwt-vc`: the issuer JWT signed with ES256 by the given key, `typ` `dc+sd-jwt`, its time
 * claims with the clock skew, every disclosure referenced exactly once, and the key binding JWT (`typ` `kb+jwt`)
 * signed by `cnf.jwk` over the `sd_hash` of the presentation.
 */
final class SdJwtVc {
    /** Claims that SD-JWT VC forbids making selectively disclosable. */
    static final Set<String> PROTECTED_CLAIMS = Set.of("iss", "nbf", "exp", "iat", "cnf", "vct", "vct#integrity", "status");

    static final class Invalid extends Exception {
        private static final long serialVersionUID = 1L;

        Invalid(String message) {
            super(message);
        }
    }

    /** What a verified presentation holds. */
    record Verified(Map<String, Object> header, Map<String, Object> signed, Map<String, Object> payload, Map<String, Object> kb) {}

    private SdJwtVc() {}

    /** The parts of a presentation: issuer JWT, disclosures, and the key binding JWT (empty when there is none). */
    static String[] parts(String presentation) {
        return presentation.split("~", -1);
    }

    static Map<String, Object> decodeSegment(String b64) throws Invalid {
        try {
            return Json.parseObject(new String(Encoding.b64urlDecode(b64), StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            throw new Invalid("a JWT segment is not base64url JSON");
        }
    }

    /** Header and payload of a compact JWS, without checking it. */
    static DecodedJwt decodeJwt(String jwt) throws Invalid {
        String[] p = jwt.split("\\.", -1);
        if (p.length != 3) throw new Invalid("not a compact JWS");
        return new DecodedJwt(decodeSegment(p[0]), decodeSegment(p[1]));
    }

    /** Names of the object-property disclosures (`[salt, name, value]`) of a presentation, at any depth. */
    static List<String> disclosureNames(String presentation) throws Invalid {
        String[] parts = parts(presentation);
        List<String> names = new ArrayList<>();
        for (int i = 1; i < parts.length - 1; i++) {
            if (parts[i].isEmpty()) continue;
            Object d = disclosure(parts[i]);
            List<?> l = (List<?>) d;
            if (l.size() == 3) names.add(String.valueOf(l.get(1)));
        }
        return names;
    }

    private static Object disclosure(String b64) throws Invalid {
        Object d;
        try {
            d = Json.parse(new String(Encoding.b64urlDecode(b64), StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            throw new Invalid("a disclosure cannot be decoded");
        }
        if (!(d instanceof List)) throw new Invalid("a disclosure is not an array");
        return d;
    }

    /**
     * Verifies the presentation with the issuer key, at {@code now} with {@code skew} seconds of tolerance, and the key
     * binding JWT with the holder key, for the nonce the key binding JWT carries.
     */
    static Verified verify(String presentation, ECPublicKey issuerKey, long now, long skew) throws Invalid {
        String[] parts = parts(presentation);
        if (parts.length < 2) throw new Invalid("not an SD-JWT");
        String issuerJwt = parts[0];
        String kbJwt = parts[parts.length - 1];
        if (kbJwt.isEmpty()) throw new Invalid("Key Binding JWT not exist");

        DecodedJwt hp = decodeJwt(issuerJwt);
        Map<String, Object> header = hp.header(), signed = hp.payload();
        if (!"ES256".equals(header.get("alg"))) throw new Invalid("disallowed alg");
        if (header.containsKey("crit")) throw new Invalid("unsupported critical header parameters");
        if (!isMediaType(header.get("typ"), "dc+sd-jwt")) throw new Invalid("invalid typ header: it must be dc+sd-jwt");
        timeClaims(signed, now, skew, "JWT");
        if (!signatureValid(issuerJwt, issuerKey)) throw new Invalid("Invalid JWT Signature");

        Object alg = signed.containsKey("_sd_alg") ? signed.get("_sd_alg") : "sha-256";
        if (!"sha-256".equals(alg)) throw new Invalid("unsupported _sd_alg");

        Map<String, Object> disclosures = new LinkedHashMap<>();
        for (int i = 1; i < parts.length - 1; i++) {
            if (parts[i].isEmpty()) throw new Invalid("empty disclosure");
            String digest = Encoding.sha256(parts[i]);
            if (disclosures.containsKey(digest)) throw new Invalid("duplicate disclosure");
            disclosures.put(digest, disclosure(parts[i]));
        }
        Set<String> seen = new HashSet<>();
        @SuppressWarnings("unchecked")
        Map<String, Object> payload = (Map<String, Object>) unpack(signed, disclosures, seen, true);
        payload.remove("_sd_alg");
        for (String d : disclosures.keySet()) if (!seen.contains(d)) throw new Invalid("Unreferenced disclosure(s) detected in SD-JWT");

        DecodedJwt kp = decodeJwt(kbJwt);
        Map<String, Object> kbHeader = kp.header(), kb = kp.payload();
        if (!"ES256".equals(kbHeader.get("alg")) || !isMediaType(kbHeader.get("typ"), "kb+jwt")
                || !(kb.get("iat") instanceof Number) || !(kb.get("aud") instanceof String) || !(kb.get("nonce") instanceof String)
                || !(kb.get("sd_hash") instanceof String) || ((String) kb.get("sd_hash")).isEmpty()) {
            throw new Invalid("Invalid Key Binding Jwt");
        }
        if (kbHeader.containsKey("crit")) throw new Invalid("unsupported critical header parameters in Key Binding JWT");
        timeClaims(kb, now, skew, "Key Binding JWT");
        Object cnf = payload.get("cnf");
        Object holder = cnf instanceof Map ? ((Map<?, ?>) cnf).get("jwk") : null;
        ECPublicKey holderKey = Jwks.publicKey(holder);
        if (holderKey == null || !signatureValid(kbJwt, holderKey)) throw new Invalid("Key Binding JWT signature is not valid");
        String withoutKb = presentation.substring(0, presentation.length() - kbJwt.length());
        if (!Encoding.sha256(withoutKb).equals(kb.get("sd_hash"))) throw new Invalid("Invalid sd_hash in Key Binding JWT");
        return new Verified(header, signed, payload, kb);
    }

    private static boolean isMediaType(Object typ, String expected) {
        if (!(typ instanceof String)) return false;
        String t = ((String) typ).toLowerCase(java.util.Locale.ROOT);
        return t.equals(expected) || t.equals("application/" + expected);
    }

    private static void timeClaims(Map<String, Object> p, long now, long skew, String what) throws Invalid {
        for (String k : List.of("iat", "nbf", "exp")) {
            if (p.containsKey(k) && !(p.get(k) instanceof Number && Double.isFinite(((Number) p.get(k)).doubleValue()))) {
                throw new Invalid(what + " " + k + " must be a number");
            }
        }
        if (p.get("iat") instanceof Number && ((Number) p.get("iat")).doubleValue() - skew > now) throw new Invalid(what + " is not yet valid");
        if (p.get("nbf") instanceof Number && ((Number) p.get("nbf")).doubleValue() - skew > now) throw new Invalid(what + " is not yet valid");
        if (p.get("exp") instanceof Number && ((Number) p.get("exp")).doubleValue() + skew <= now) throw new Invalid(what + " is expired");
    }

    static boolean signatureValid(String jwt, ECPublicKey key) {
        int dot = jwt.lastIndexOf('.');
        if (dot < 0) return false;
        byte[] sig;
        try {
            sig = Encoding.b64urlDecode(jwt.substring(dot + 1));
        } catch (IllegalArgumentException e) {
            return false;
        }
        return sig.length == 64 && Jwks.verifyEs256(key, jwt.substring(0, dot).getBytes(StandardCharsets.US_ASCII), sig);
    }

    /** Replaces the digests of disclosed claims and array elements with their values, as `unpackObj` does. */
    private static Object unpack(Object value, Map<String, Object> disclosures, Set<String> seen, boolean top) throws Invalid {
        if (value instanceof List) {
            List<Object> out = new ArrayList<>();
            for (Object item : (List<?>) value) {
                if (item instanceof Map && ((Map<?, ?>) item).size() == 1 && ((Map<?, ?>) item).containsKey("...")) {
                    Object digest = ((Map<?, ?>) item).get("...");
                    if (!(digest instanceof String)) throw new Invalid("invalid array digest");
                    if (!seen.add((String) digest)) throw new Invalid("Duplicate digest found in SD-JWT payload");
                    Object d = disclosures.get(digest);
                    if (d == null) continue;
                    List<?> l = (List<?>) d;
                    if (l.size() != 2) throw new Invalid("Object disclosure cannot be used as an array element");
                    out.add(unpack(l.get(1), disclosures, seen, false));
                } else {
                    out.add(unpack(item, disclosures, seen, false));
                }
            }
            return out;
        }
        if (!(value instanceof Map)) return value;
        Map<?, ?> record = (Map<?, ?>) value;
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> e : record.entrySet()) {
            String k = (String) e.getKey();
            if (!top && k.equals("_sd_alg")) throw new Invalid("Nested _sd_alg is not allowed");
            if (k.equals("_sd")) continue;
            out.put(k, unpack(e.getValue(), disclosures, seen, false));
        }
        Object sd = record.get("_sd");
        if (sd != null) {
            if (!(sd instanceof List)) throw new Invalid("Invalid _sd claim: expected array of strings");
            Map<String, Object> claims = new HashMap<>();
            for (Object h : (List<?>) sd) {
                if (!(h instanceof String)) throw new Invalid("Invalid _sd claim: expected array of strings");
                if (!seen.add((String) h)) throw new Invalid("Duplicate digest found in SD-JWT payload");
                Object d = disclosures.get(h);
                if (d == null) continue;
                List<?> l = (List<?>) d;
                if (l.size() != 3 || !(l.get(1) instanceof String)) throw new Invalid("Array disclosure cannot be used as an object property");
                String name = (String) l.get(1);
                if (name.equals("_sd") || name.equals("...")) throw new Invalid("invalid disclosed claim name");
                if (out.containsKey(name) || claims.containsKey(name)) throw new Invalid("Disclosed claim name " + name + " conflicts");
                claims.put(name, unpack(l.get(2), disclosures, seen, false));
            }
            out.putAll(claims);
        }
        return out;
    }
}
