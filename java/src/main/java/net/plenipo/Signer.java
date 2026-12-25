package net.plenipo;

import java.util.Map;

/**
 * What an agent needs from its key: the public JWK and ES256 signatures.
 *
 * <p>{@link #sign} receives the JWS signing input and returns the ECDSA P-256 / SHA-256 signature as raw
 * {@code r || s} (64 bytes). A KMS or HSM that returns DER can convert with {@link Keys#derToRaw}.
 */
public interface Signer {
    /** The public JWK of the key: {@code kty}, {@code crv}, {@code x}, {@code y}. */
    Map<String, Object> publicJwk();

    /** An ES256 signature of {@code data}, raw {@code r || s}. */
    byte[] sign(byte[] data);
}
