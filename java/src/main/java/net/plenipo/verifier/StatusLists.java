package net.plenipo.verifier;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.security.interfaces.ECPublicKey;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import net.plenipo.DecodedJwt;
import net.plenipo.Encoding;

/**
 * IETF Token Status List checks, as src/status.ts does them: the list is fetched by URI only from an allowed origin,
 * its JWT ({@code typ} {@code statuslist+jwt}, ES256) is verified with the key of the signer named for it, its claims
 * ({@code sub} equal to the URI, {@code iat} and {@code exp} required) are checked, and the entry is read.
 */
public final class StatusLists {
    public static final int DEFAULT_MAX_LIST_BYTES = 1024 * 1024;
    private static final Pattern B64URL = Pattern.compile("[A-Za-z0-9_-]+");
    private static final long CLAIM_SKEW = 30;

    /** Fetches a status list token by URI. Throws when it cannot be obtained. */
    @FunctionalInterface
    public interface Fetcher {
        String fetch(String uri) throws Exception;
    }

    /** The list could not be obtained: STATUS_UNAVAILABLE. Any other failure is STATUS_UNTRUSTED. */
    static final class Unavailable extends Exception {
        private static final long serialVersionUID = 1L;

        Unavailable(String m) {
            super(m);
        }
    }

    static final class Untrusted extends Exception {
        private static final long serialVersionUID = 1L;

        Untrusted(String m) {
            super(m);
        }
    }

    private StatusLists() {}

    /** The WHATWG origin of an https URI ({@code https://host[:port]}), or null when it is not one. */
    public static String httpsOrigin(String uri) {
        try {
            URI u = new URI(uri);
            if (u.getScheme() == null || !u.getScheme().equalsIgnoreCase("https") || u.getHost() == null) return null;
            String host = u.getHost().toLowerCase(Locale.ROOT);
            int port = u.getPort();
            return "https://" + host + (port == -1 || port == 443 ? "" : ":" + port);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * The status of entry {@code idx} of the list at {@code uri}: 0 valid, 1 revoked, 2 suspended. {@code signers} are
     * the {@code { iss, jwk }} that may sign it; one whose {@code iss} is {@code signer} must have signed it.
     */
    static int check(String uri, long idx, String signer, List<Map<String, Object>> signers, List<String> allowedOrigins, Fetcher fetcher, long now)
            throws Unavailable, Untrusted {
        String origin = httpsOrigin(uri);
        if (origin == null || !allowedOrigins.contains(origin)) throw new Untrusted("status list origin is not allowed");
        String token;
        try {
            if (fetcher == null) throw new Exception("no status fetcher is configured");
            token = fetcher.fetch(uri);
        } catch (Exception e) {
            throw new Unavailable(String.valueOf(e.getMessage()));
        }
        if (token == null) throw new Unavailable("no status list");
        DecodedJwt d;
        try {
            d = SdJwtVc.decodeJwt(token);
        } catch (SdJwtVc.Invalid e) {
            throw new Untrusted("status list token is not a JWT");
        }
        Object typ = d.header().get("typ");
        if (!"statuslist+jwt".equals(typ) && !"application/statuslist+jwt".equals(typ)) throw new Untrusted("status list token has the wrong typ");
        if (!"ES256".equals(d.header().get("alg"))) throw new Untrusted("status list token must use ES256");
        boolean verified = false;
        for (Map<String, Object> s : signers) {
            if (!signer.equals(s.get("iss"))) continue;
            ECPublicKey key = Jwks.publicKey(s.get("jwk"));
            if (key != null && SdJwtVc.signatureValid(token, key)) {
                verified = true;
                break;
            }
        }
        if (!verified) throw new Untrusted("status list token is not signed by a trusted key for " + signer);
        Map<String, Object> p = d.payload();
        if (!(p.get("exp") instanceof Number) || ((Number) p.get("exp")).doubleValue() <= now) throw new Untrusted("status list token has expired or has no exp");
        if (p.get("nbf") instanceof Number && ((Number) p.get("nbf")).doubleValue() > now) throw new Untrusted("status list token is not valid yet");
        if (!(p.get("iat") instanceof Number) || ((Number) p.get("iat")).doubleValue() > now + CLAIM_SKEW) throw new Untrusted("status list token has a bad iat");
        if (!uri.equals(p.get("sub"))) throw new Untrusted("status list token is for another URI");
        Object sl = p.get("status_list");
        if (!(sl instanceof Map)) throw new Untrusted("status list token has no status_list");
        Object bitsObj = ((Map<?, ?>) sl).get("bits"), lst = ((Map<?, ?>) sl).get("lst");
        int bits = bitsObj instanceof Number ? ((Number) bitsObj).intValue() : -1;
        if (!(bitsObj instanceof Long) || (bits != 1 && bits != 2 && bits != 4 && bits != 8)) throw new Untrusted("status_list.bits must be 1, 2, 4 or 8");
        if (!(lst instanceof String) || !B64URL.matcher((String) lst).matches()) throw new Untrusted("status_list.lst must be base64url");
        byte[] bytes = inflate(Encoding.b64urlDecode((String) lst), DEFAULT_MAX_LIST_BYTES);
        long total = (long) bytes.length * 8 / bits;
        if (idx < 0 || idx >= total) throw new Untrusted("status index is outside the list");
        long bit = idx * bits;
        return (bytes[(int) (bit / 8)] >> (bit % 8)) & ((1 << bits) - 1);
    }

    private static byte[] inflate(byte[] data, int max) throws Untrusted {
        Inflater inf = new Inflater();
        try {
            inf.setInput(data);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            while (!inf.finished()) {
                int n = inf.inflate(buf);
                if (n == 0 && (inf.needsInput() || inf.needsDictionary())) throw new Untrusted("status list cannot be inflated");
                out.write(buf, 0, n);
                if (out.size() > max) throw new Untrusted("status list cannot be inflated within " + max + " bytes");
            }
            if (out.size() == 0) throw new Untrusted("status list is empty");
            return out.toByteArray();
        } catch (DataFormatException e) {
            throw new Untrusted("status list cannot be inflated");
        } finally {
            inf.end();
        }
    }
}
