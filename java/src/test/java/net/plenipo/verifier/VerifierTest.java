package net.plenipo.verifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** What the vectors do not cover: configuration and inputs of the wrong shape, which must deny and never throw. */
class VerifierTest {
    @SuppressWarnings("unchecked")
    static Map<String, Object> firstAllow() throws Exception {
        Map<String, Object> f = VerifierVectorsTest.file("plenipo-0.2.json");
        for (Object v : (List<Object>) f.get("vectors")) {
            Map<String, Object> vector = (Map<String, Object>) v;
            if ("ALLOW".equals(((Map<?, ?>) vector.get("expect")).get("decision"))) return Map.of("file", f, "vector", vector);
        }
        throw new AssertionError("no ALLOW vector");
    }

    @SuppressWarnings("unchecked")
    static VerifyOptions options(Map<String, Object> file, Map<String, Object> vector) {
        Map<String, Object> v = (Map<String, Object>) vector.get("verifier");
        return new VerifyOptions()
            .trustedIssuers((List<Map<String, Object>>) file.get("trustedIssuers"))
            .audience((String) v.get("audience"))
            .now(((Number) v.get("now")).longValue())
            .nonces(new InMemoryNonceStore())
            .ledger(new InMemorySpendingLedger());
    }

    @SuppressWarnings("unchecked")
    @Test
    void configurationAndShape() throws Exception {
        Map<String, Object> t = firstAllow();
        Map<String, Object> file = (Map<String, Object>) t.get("file"), vector = (Map<String, Object>) t.get("vector");
        Map<String, Object> chain = (Map<String, Object>) vector.get("chain");
        String inv = (String) vector.get("invocation");

        assertEquals("ALLOW", Verifier.verifyAuthorization(chain, inv, options(file, vector)).decision());
        assertEquals("CONFIGURATION", Verifier.verifyAuthorization(chain, inv, options(file, vector).nonces(null)).code());
        assertEquals("CONFIGURATION", Verifier.verifyAuthorization(chain, inv, null).code());
        assertEquals("CONFIGURATION", Verifier.verifyAuthorization(chain, inv, options(file, vector).requireIdempotency(true)).code());
        assertEquals("MALFORMED", Verifier.verifyAuthorization(null, inv, options(file, vector)).code());
        assertEquals("MALFORMED", Verifier.verifyAuthorization(chain, null, options(file, vector)).code());
        assertEquals("MALFORMED", Verifier.verifyAuthorization(Map.of("root", "x", "delegations", List.of()), inv, options(file, vector)).code());
        assertFalse(Verifier.verifyAuthorization(chain, "not.a.jws", options(file, vector)).allowed());
        assertEquals("CONFIGURATION", Verifier.verifyAuthorization(chain, inv, options(file, vector).trustedIssuers(List.of())).code());
    }

    @SuppressWarnings("unchecked")
    @Test
    void sameInvocationTwiceIsReplay() throws Exception {
        Map<String, Object> t = firstAllow();
        Map<String, Object> file = (Map<String, Object>) t.get("file"), vector = (Map<String, Object>) t.get("vector");
        VerifyOptions o = options(file, vector);
        Map<String, Object> chain = (Map<String, Object>) vector.get("chain");
        String inv = (String) vector.get("invocation");
        assertEquals("ALLOW", Verifier.verifyAuthorization(chain, inv, o).decision());
        assertEquals("REPLAY", Verifier.verifyAuthorization(chain, inv, o).code());
    }
}
