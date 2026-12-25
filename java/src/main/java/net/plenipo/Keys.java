package net.plenipo;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** ES256 keys and compact JWS (P-256). The private key never leaves the agent, or never leaves its KMS or HSM. */
public final class Keys {
    static final ECParameterSpec P256;

    static {
        try {
            AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
            p.init(new ECGenParameterSpec("secp256r1"));
            P256 = p.getParameterSpec(ECParameterSpec.class);
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private Keys() {}

    /** A DER-encoded ECDSA P-256 signature as raw {@code r || s} (RFC 7518 section 3.4). */
    public static byte[] derToRaw(byte[] der) {
        int[] i = {0};
        expect(der, i, 0x30);
        int seqLen = length(der, i);
        if (i[0] + seqLen != der.length) throw new IllegalArgumentException("not a DER ECDSA signature");
        byte[] out = new byte[64];
        for (int part = 0; part < 2; part++) {
            expect(der, i, 0x02);
            int len = length(der, i);
            if (len < 1 || i[0] + len > der.length) throw new IllegalArgumentException("not a DER ECDSA signature");
            BigInteger v = new BigInteger(1, Arrays.copyOfRange(der, i[0], i[0] + len));
            i[0] += len;
            if (v.bitLength() > 256) throw new IllegalArgumentException("integer too long for P-256");
            System.arraycopy(fixed(v), 0, out, part * 32, 32);
        }
        if (i[0] != der.length) throw new IllegalArgumentException("not a DER ECDSA signature");
        return out;
    }

    private static void expect(byte[] der, int[] i, int tag) {
        if (i[0] >= der.length || (der[i[0]++] & 0xff) != tag) throw new IllegalArgumentException("not a DER ECDSA signature");
    }

    private static int length(byte[] der, int[] i) {
        if (i[0] >= der.length) throw new IllegalArgumentException("not a DER ECDSA signature");
        int b = der[i[0]++] & 0xff;
        if (b < 0x80) return b;
        int n = b & 0x7f;
        if (n < 1 || n > 2 || i[0] + n > der.length) throw new IllegalArgumentException("not a DER ECDSA signature");
        int len = 0;
        for (int k = 0; k < n; k++) len = (len << 8) | (der[i[0]++] & 0xff);
        return len;
    }

    /** The public JWK of a P-256 key, for example one a KMS exports. */
    public static Map<String, Object> publicJwkFromKey(PublicKey key) {
        if (!(key instanceof ECPublicKey)) throw new IllegalArgumentException("an agent key is a P-256 key");
        ECPublicKey ec = (ECPublicKey) key;
        if (!ec.getParams().getCurve().equals(P256.getCurve())) throw new IllegalArgumentException("an agent key is a P-256 key");
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "EC");
        jwk.put("crv", "P-256");
        jwk.put("x", Encoding.b64url(fixed(ec.getW().getAffineX())));
        jwk.put("y", Encoding.b64url(fixed(ec.getW().getAffineY())));
        return jwk;
    }

    /** The P-256 public key of a JWK, or null when the JWK is not one. */
    public static ECPublicKey publicKeyFromJwk(Object jwk) {
        try {
            if (!(jwk instanceof Map)) return null;
            Map<?, ?> m = (Map<?, ?>) jwk;
            if (!"EC".equals(m.get("kty")) || !"P-256".equals(m.get("crv"))) return null;
            if (!(m.get("x") instanceof String) || !(m.get("y") instanceof String)) return null;
            BigInteger x = new BigInteger(1, Encoding.b64urlDecode((String) m.get("x")));
            BigInteger y = new BigInteger(1, Encoding.b64urlDecode((String) m.get("y")));
            KeyFactory kf = KeyFactory.getInstance("EC");
            return (ECPublicKey) kf.generatePublic(new ECPublicKeySpec(new ECPoint(x, y), P256));
        } catch (Exception e) {
            return null;
        }
    }

    static byte[] fixed(BigInteger v) {
        byte[] b = v.toByteArray();
        byte[] out = new byte[32];
        int n = Math.min(b.length, 32);
        System.arraycopy(b, b.length - n, out, 32 - n, n);
        return out;
    }

    /** Compact JWS, ES256, signed by any {@link Signer}. */
    public static String signJwt(Signer signer, Map<String, Object> header, Map<String, Object> payload) {
        String input = Encoding.b64url(Json.write(header)) + "." + Encoding.b64url(Json.write(payload));
        byte[] sig = signer.sign(input.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        if (sig == null || sig.length != 64) {
            throw new IllegalArgumentException("an ES256 signature is raw r || s, 64 bytes (use Keys.derToRaw for DER)");
        }
        return input + "." + Encoding.b64url(sig);
    }

    /** Header and payload of a compact JWS, without checking the signature. */
    public static DecodedJwt decodeJwt(String token) {
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) throw new IllegalArgumentException("not a compact JWS");
        String h = new String(Encoding.b64urlDecode(parts[0]), java.nio.charset.StandardCharsets.UTF_8);
        String p = new String(Encoding.b64urlDecode(parts[1]), java.nio.charset.StandardCharsets.UTF_8);
        return new DecodedJwt(Json.parseObject(h), Json.parseObject(p));
    }

    /** Checks an ES256 signature (raw r || s) with a public key. */
    public static boolean verifyEs256(ECPublicKey key, byte[] data, byte[] raw) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
            s.initVerify(key);
            s.update(data);
            return s.verify(raw);
        } catch (Exception e) {
            return false;
        }
    }

    /** True when two JWKs name the same EC key. */
    static boolean sameKey(Map<?, ?> a, Map<?, ?> b) {
        for (String k : List.of("kty", "crv", "x", "y")) {
            Object x = a.get(k), y = b.get(k);
            if (x == null ? y != null : !x.equals(y)) return false;
        }
        return true;
    }
}
