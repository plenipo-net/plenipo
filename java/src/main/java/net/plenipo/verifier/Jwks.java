package net.plenipo.verifier;

import java.security.interfaces.ECPublicKey;
import java.util.Map;
import net.plenipo.Encoding;
import net.plenipo.Keys;

/** JWK helpers for the verifier. */
final class Jwks {
    private Jwks() {}

    static ECPublicKey publicKey(Object jwk) {
        return Keys.publicKeyFromJwk(jwk);
    }

    static boolean verifyEs256(ECPublicKey key, byte[] data, byte[] sig) {
        return Keys.verifyEs256(key, data, sig);
    }

    /** The RFC 7638 thumbprint of an EC JWK, or null when it is not one. */
    static String thumbprint(Object jwk) {
        if (!(jwk instanceof Map)) return null;
        Map<?, ?> m = (Map<?, ?>) jwk;
        for (String k : new String[] {"crv", "kty", "x", "y"}) if (!(m.get(k) instanceof String)) return null;
        String json = "{\"crv\":" + Encoding.canonicalize(m.get("crv")) + ",\"kty\":" + Encoding.canonicalize(m.get("kty"))
            + ",\"x\":" + Encoding.canonicalize(m.get("x")) + ",\"y\":" + Encoding.canonicalize(m.get("y")) + "}";
        return Encoding.sha256(json);
    }
}
