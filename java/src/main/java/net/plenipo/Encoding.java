package net.plenipo;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.math.MathContext;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Map;

/** Conventions of docs/spec.md section 1: base64url, RFC 8785 canonical JSON and hash(). */
public final class Encoding {
    static final long MAX_SAFE_INTEGER = (1L << 53) - 1;

    private Encoding() {}

    /** base64url without padding. */
    public static String b64url(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    /** base64url of the UTF-8 bytes of a string. */
    public static String b64url(String data) {
        return b64url(data.getBytes(StandardCharsets.UTF_8));
    }

    /** Decodes base64url, with or without padding. */
    public static byte[] b64urlDecode(String s) {
        return Base64.getUrlDecoder().decode(s);
    }

    /** RFC 8785 (JCS). Object members are sorted by UTF-16 code units, as the RFC requires. */
    public static String canonicalize(Object value) {
        StringBuilder sb = new StringBuilder();
        Json.write(sb, value, true);
        return sb.toString();
    }

    /** hash(x) of the spec: SHA-256 of the UTF-8 bytes, base64url. */
    public static String sha256(String s) {
        return b64url(sha256(s.getBytes(StandardCharsets.UTF_8)));
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The hash of the canonical JSON of a mandate, as parent_hash and mandateHash compute it. */
    public static String mandateHash(Map<String, Object> mandate) {
        return sha256(canonicalize(mandate));
    }

    /** A number as ECMAScript Number::toString writes it (RFC 8785 section 3.2.2.3). */
    static String number(Number n) {
        if (n instanceof Long || n instanceof Integer || n instanceof Short || n instanceof Byte) {
            long v = n.longValue();
            if (Math.abs(v) > MAX_SAFE_INTEGER) throw new IllegalArgumentException("integer outside the IEEE 754 safe range");
            return Long.toString(v);
        }
        if (n instanceof BigInteger) {
            BigInteger b = (BigInteger) n;
            if (b.abs().compareTo(BigInteger.valueOf(MAX_SAFE_INTEGER)) > 0) {
                throw new IllegalArgumentException("integer outside the IEEE 754 safe range");
            }
            return b.toString();
        }
        double d = n.doubleValue();
        if (Double.isNaN(d) || Double.isInfinite(d)) throw new IllegalArgumentException("NaN and Infinity cannot be canonicalized");
        if (d == 0) return "0";
        String sign = d < 0 ? "-" : "";
        double x = Math.abs(d);
        // The shortest digits that read back as the same double: the exact value rounded to the fewest
        // significant digits that still round-trip (the closest such number, as ECMAScript chooses).
        BigDecimal exact = new BigDecimal(x);
        BigDecimal shortest = null;
        for (int p = 1; p <= 17; p++) {
            BigDecimal r = exact.round(new MathContext(p, RoundingMode.HALF_EVEN));
            if (r.doubleValue() == x) {
                shortest = r;
                break;
            }
        }
        if (shortest == null) shortest = exact.round(new MathContext(17, RoundingMode.HALF_EVEN));
        shortest = shortest.stripTrailingZeros();
        String digits = shortest.unscaledValue().toString();
        int exp = -shortest.scale();
        int k = digits.length();
        int point = exp + k;
        String body;
        if (k <= point && point <= 21) {
            body = digits + "0".repeat(point - k);
        } else if (0 < point && point <= 21) {
            body = digits.substring(0, point) + "." + digits.substring(point);
        } else if (-6 < point && point <= 0) {
            body = "0." + "0".repeat(-point) + digits;
        } else {
            int e = point - 1;
            String mant = digits.charAt(0) + (k > 1 ? "." + digits.substring(1) : "");
            body = mant + "e" + (e >= 0 ? "+" : "-") + Math.abs(e);
        }
        return sign + body;
    }
}
