package net.plenipo;

import static net.plenipo.T.obj;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/** The Signer interface: the agent key in memory, or kept in a KMS or HSM behind a small adapter. */
class SignerTest {
    static Stream<Supplier<Signer>> signers() {
        return Stream.of(AgentKey::generate, T::kms);
    }

    @ParameterizedTest
    @MethodSource("signers")
    void signJwt(Supplier<Signer> make) {
        Signer s = make.get();
        String token = Keys.signJwt(s, obj("alg", "ES256", "typ", "x"), obj("a", 1, "€", "è"));
        T.verifyEs256(token, s.publicJwk());
        assertEquals(obj("a", 1L, "€", "è"), Keys.decodeJwt(token).payload());
    }

    @Test
    void derSignatureIsRefused() {
        T.FakeKms kms = new T.FakeKms();
        Signer der = new T.KmsSigner(kms) {
            @Override
            public byte[] sign(byte[] data) {
                return kms.signDer(data);
            }
        };
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Keys.signJwt(der, obj("alg", "ES256"), obj()));
        assertTrue(e.getMessage().contains("derToRaw"));
    }

    @Test
    void pemRoundTrip() {
        AgentKey key = AgentKey.generate();
        assertEquals(key.publicJwk(), AgentKey.fromPem(key.toPem()).publicJwk());
        assertEquals(Set.of("kty", "crv", "x", "y"), key.publicJwk().keySet());
    }

    @Test
    void sec1Pem() {
        // An RFC 5915 ECPrivateKey without the optional public key, as some tools write it: the public key is derived.
        AgentKey key = AgentKey.generate();
        byte[] d = Keys.fixed(key.privateKey().getS());
        byte[] oid = {(byte) 0xa0, 0x0a, 0x06, 0x08, 0x2a, (byte) 0x86, 0x48, (byte) 0xce, 0x3d, 0x03, 0x01, 0x07};
        byte[] body = new byte[3 + 2 + 32 + oid.length];
        int i = 0;
        body[i++] = 0x02; body[i++] = 0x01; body[i++] = 0x01;
        body[i++] = 0x04; body[i++] = 0x20;
        System.arraycopy(d, 0, body, i, 32);
        System.arraycopy(oid, 0, body, i + 32, oid.length);
        byte[] der = new byte[2 + body.length];
        der[0] = 0x30;
        der[1] = (byte) body.length;
        System.arraycopy(body, 0, der, 2, body.length);
        String pem = "-----BEGIN EC PRIVATE KEY-----\n" + java.util.Base64.getMimeEncoder().encodeToString(der) + "\n-----END EC PRIVATE KEY-----\n";
        assertEquals(key.publicJwk(), AgentKey.fromPem(pem).publicJwk());
    }

    @Test
    void derToRawKeepsLeadingZeros() {
        byte[] der = {0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x07};
        byte[] raw = Keys.derToRaw(der);
        assertEquals(64, raw.length);
        assertEquals(5, raw[31]);
        assertEquals(7, raw[63]);
        assertArrayEquals(new byte[31], java.util.Arrays.copyOf(raw, 31));
        assertThrows(IllegalArgumentException.class, () -> Keys.derToRaw(new byte[] {0x30, 0x01, 0x02}));
    }
}
