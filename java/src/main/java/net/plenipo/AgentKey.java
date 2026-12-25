package net.plenipo;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Map;

/**
 * A {@link Signer} that holds a P-256 private key in memory.
 *
 * <p>{@link #fromPem} reads an unencrypted PKCS#8 ({@code BEGIN PRIVATE KEY}) or SEC 1 ({@code BEGIN EC PRIVATE KEY})
 * key. For an encrypted key, load it with a {@link java.security.KeyStore} and use {@link #of(ECPrivateKey, ECPublicKey)}.
 */
public final class AgentKey implements Signer {
    private final ECPrivateKey privateKey;
    private final ECPublicKey publicKey;
    private final Map<String, Object> jwk;

    private AgentKey(ECPrivateKey privateKey, ECPublicKey publicKey) {
        this.privateKey = privateKey;
        this.publicKey = publicKey;
        this.jwk = java.util.Collections.unmodifiableMap(Keys.publicJwkFromKey(publicKey));
    }

    /** A new P-256 key. */
    public static AgentKey generate() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair kp = g.generateKeyPair();
            return new AgentKey((ECPrivateKey) kp.getPrivate(), (ECPublicKey) kp.getPublic());
        } catch (Exception e) {
            throw new IllegalStateException("P-256 is not available", e);
        }
    }

    /** A key pair loaded elsewhere, for example from a KeyStore. */
    public static AgentKey of(ECPrivateKey privateKey, ECPublicKey publicKey) {
        if (!privateKey.getParams().getCurve().equals(Keys.P256.getCurve())) throw new IllegalArgumentException("an agent key is a P-256 key");
        return new AgentKey(privateKey, publicKey);
    }

    /** Reads an unencrypted PKCS#8 or SEC 1 PEM private key. */
    public static AgentKey fromPem(String pem) {
        String type;
        if (pem.contains("-----BEGIN PRIVATE KEY-----")) type = "PRIVATE KEY";
        else if (pem.contains("-----BEGIN EC PRIVATE KEY-----")) type = "EC PRIVATE KEY";
        else throw new IllegalArgumentException("expected an unencrypted PKCS#8 or SEC 1 private key in PEM");
        String body = pem.substring(pem.indexOf("-----BEGIN " + type + "-----") + ("-----BEGIN " + type + "-----").length());
        int end = body.indexOf("-----END " + type + "-----");
        if (end < 0) throw new IllegalArgumentException("PEM end line missing");
        byte[] der = Base64.getMimeDecoder().decode(body.substring(0, end));
        if (type.equals("EC PRIVATE KEY")) der = sec1ToPkcs8(der);
        try {
            KeyFactory kf = KeyFactory.getInstance("EC");
            ECPrivateKey priv = (ECPrivateKey) kf.generatePrivate(new PKCS8EncodedKeySpec(der));
            if (!priv.getParams().getCurve().equals(Keys.P256.getCurve())) throw new IllegalArgumentException("an agent key is a P-256 key");
            ECPoint w = Curve.multiplyG(priv.getS());
            ECPublicKey pub = (ECPublicKey) kf.generatePublic(new ECPublicKeySpec(w, Keys.P256));
            return new AgentKey(priv, pub);
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("cannot read the private key", e);
        }
    }

    /** The private key as unencrypted PKCS#8 PEM: store it where your agent keeps secrets. */
    public String toPem() {
        String b = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(privateKey.getEncoded());
        return "-----BEGIN PRIVATE KEY-----\n" + b + "\n-----END PRIVATE KEY-----\n";
    }

    @Override
    public Map<String, Object> publicJwk() {
        return jwk;
    }

    @Override
    public byte[] sign(byte[] data) {
        try {
            Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
            s.initSign(privateKey);
            s.update(data);
            return s.sign();
        } catch (Exception e) {
            throw new IllegalStateException("signing failed", e);
        }
    }

    /** Compact JWS signed with this key. */
    public String signJwt(Map<String, Object> header, Map<String, Object> payload) {
        return Keys.signJwt(this, header, payload);
    }

    /** The private key, for a test or to move it into a KeyStore. */
    public ECPrivateKey privateKey() {
        return privateKey;
    }

    public ECPublicKey publicKey() {
        return publicKey;
    }

    /** Wraps an RFC 5915 ECPrivateKey in a PKCS#8 PrivateKeyInfo for P-256. */
    private static byte[] sec1ToPkcs8(byte[] sec1) {
        byte[] algId = {
            0x30, 0x13, 0x06, 0x07, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x02, 0x01,
            0x06, 0x08, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x03, 0x01, 0x07
        };
        byte[] octet = concat(new byte[] {0x04}, derLength(sec1.length), sec1);
        byte[] inner = concat(new byte[] {0x02, 0x01, 0x00}, algId, octet);
        return concat(new byte[] {0x30}, derLength(inner.length), inner);
    }

    private static byte[] derLength(int n) {
        if (n < 0x80) return new byte[] {(byte) n};
        if (n < 0x100) return new byte[] {(byte) 0x81, (byte) n};
        return new byte[] {(byte) 0x82, (byte) (n >> 8), (byte) n};
    }

    private static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int o = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, o, p.length);
            o += p.length;
        }
        return out;
    }
}
