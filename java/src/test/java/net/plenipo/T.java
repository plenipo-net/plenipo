package net.plenipo;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Test helpers: JSON literals, the repository paths, an ES256 check and a stand-in for a KMS. */
final class T {
    static final long NOW = Instant.now().getEpochSecond();
    static final Path REPO = Path.of(System.getProperty("plenipo.repo", "..")).toAbsolutePath().normalize();

    private T() {}

    /** An object from alternating names and values, in order. */
    static Map<String, Object> obj(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
        return m;
    }

    /** A copy of {@code m} with these members set (a null value removes the member). */
    static Map<String, Object> with(Map<String, Object> m, Object... kv) {
        Map<String, Object> c = new LinkedHashMap<>(m);
        for (int i = 0; i < kv.length; i += 2) {
            if (kv[i + 1] == null) c.remove(kv[i]);
            else c.put((String) kv[i], kv[i + 1]);
        }
        return c;
    }

    static List<Object> list(Object... v) {
        return new ArrayList<>(Arrays.asList(v));
    }

    static String read(String relative) throws Exception {
        return Files.readString(REPO.resolve(relative), StandardCharsets.UTF_8);
    }

    /** Fails unless {@code token} is signed by the P-256 key {@code jwk}. */
    static void verifyEs256(String token, Map<String, Object> jwk) {
        String[] p = token.split("\\.");
        byte[] sig = Encoding.b64urlDecode(p[2]);
        assertTrue(sig.length == 64);
        assertTrue(Keys.verifyEs256(Keys.publicKeyFromJwk(jwk), (p[0] + "." + p[1]).getBytes(StandardCharsets.US_ASCII), sig), "bad signature");
    }

    /** Holds the key out of reach, exports only the public key, returns DER signatures, like a cloud KMS. */
    static final class FakeKms {
        private final KeyPair kp;

        FakeKms() {
            try {
                KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
                g.initialize(new ECGenParameterSpec("secp256r1"));
                kp = g.generateKeyPair();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        PublicKey publicKey() {
            return kp.getPublic();
        }

        byte[] signDer(byte[] data) {
            try {
                Signature s = Signature.getInstance("SHA256withECDSA");
                s.initSign(kp.getPrivate());
                s.update(data);
                return s.sign();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /** The adapter an integrator writes around a KMS client. */
    static class KmsSigner implements Signer {
        final FakeKms kms;
        private final Map<String, Object> jwk;

        KmsSigner(FakeKms kms) {
            this.kms = kms;
            this.jwk = Keys.publicJwkFromKey(kms.publicKey());
        }

        @Override
        public Map<String, Object> publicJwk() {
            return jwk;
        }

        @Override
        public byte[] sign(byte[] data) {
            return Keys.derToRaw(kms.signDer(data));
        }
    }

    static Signer kms() {
        return new KmsSigner(new FakeKms());
    }
}
