package net.plenipo.verifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import net.plenipo.Encoding;
import org.junit.jupiter.api.Test;

/**
 * Similar payments (#202): a payment like one held in the store (same payee, account and amount, any arguments)
 * needs a wallet confirmation. The ALLOW side with a confirmation comes with the test vectors of the next release.
 */
class SimilarPaymentsTest {
    @SuppressWarnings("unchecked")
    @Test
    void aPaymentLikeOneHeldNeedsAConfirmation() throws Exception {
        Map<String, Object> t = VerifierTest.firstAllow();
        Map<String, Object> file = (Map<String, Object>) t.get("file"), vector = (Map<String, Object>) t.get("vector");
        Map<String, Object> chain = (Map<String, Object>) vector.get("chain");
        String inv = (String) vector.get("invocation");

        InMemoryIdempotencyStore first = new InMemoryIdempotencyStore();
        Decision d = Verifier.verifyAuthorization(chain, inv, VerifierTest.options(file, vector).similarPayments(first));
        assertEquals("ALLOW", d.decision(), String.valueOf(d));
        assertNotNull(d.similar());
        Map<String, Object> i = d.invocation();
        String account = d.payeeAccount() == null ? null : (String) d.payeeAccount().get("iban");
        String key = Verifier.similarPaymentScope(Encoding.mandateHash(d.mandates().get(0)), (String) i.get("action"), (String) i.get("counterparty"), account, (Map<?, ?>) i.get("amount"));
        assertEquals(key, d.similar().key());

        // The record of an earlier payment like this one, still running: the call asks the person.
        InMemoryIdempotencyStore held = new InMemoryIdempotencyStore();
        IdempotencyStore.Claim earlier = held.claim(key, key);
        assertTrue(earlier.claimed());
        Decision asked = Verifier.verifyAuthorization(chain, inv, VerifierTest.options(file, vector).similarPayments(held));
        assertEquals("CONFIRMATION_REQUIRED", asked.code());
        assertTrue(asked.reason().contains("same payee and account for the same amount"), asked.reason());

        // The earlier payment did not run: the record is free again and the call needs nothing more.
        held.finish(key, earlier.attempt(), "not_executed", null);
        assertEquals("ALLOW", Verifier.verifyAuthorization(chain, inv, VerifierTest.options(file, vector).similarPayments(held)).decision());
    }
}
