package net.plenipo;

import static net.plenipo.T.obj;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** Decision receipts (experimental): the vectors of test-vectors/receipts-0.1.json and receipts-0.2.json, checked offline. */
class ReceiptsTest {
    static Map<String, Object> file(String name) throws Exception {
        return Json.parseObject(T.read("test-vectors/" + name));
    }

    @SuppressWarnings("unchecked")
    static Stream<Arguments> cases() throws Exception {
        List<Arguments> out = new ArrayList<>();
        for (String name : List.of("receipts-0.1.json", "receipts-0.2.json")) {
            Map<String, Object> f = file(name);
            for (Object v : (List<Object>) f.get("vectors")) out.add(Arguments.of(name + " " + ((Map<?, ?>) v).get("id"), f, v));
        }
        return out.stream();
    }

    @SuppressWarnings("unchecked")
    @ParameterizedTest(name = "{0}")
    @MethodSource("cases")
    void receiptVector(String id, Map<String, Object> f, Map<String, Object> v) throws Exception {
        List<Map<String, Object>> trusted = (List<Map<String, Object>>) f.get("trustedVerifiers");
        String token = (String) v.get("receipt");
        Map<String, Object> expect = (Map<String, Object>) v.get("expect");
        String typ = (String) Json.parseObject(new String(Encoding.b64urlDecode(token.split("\\.")[0]), StandardCharsets.UTF_8)).get("typ");
        Receipt check = () -> {
            if ("plenipo-outcome+jwt".equals(typ)) return new Object[] {"outcome", Receipts.verifyOutcomeReceipt(token, trusted), Map.of()};
            VerifiedReceipt r = Receipts.verifyReceipt(token, trusted, (List<String>) v.get("disclosures"));
            return new Object[] {"decision", r.payload(), r.revealed()};
        };
        if (!Boolean.TRUE.equals(expect.get("valid"))) {
            ReceiptException e = assertThrows(ReceiptException.class, check::run);
            assertEquals(expect.get("error"), e.code());
            return;
        }
        Object[] got = check.run();
        assertEquals(expect.get("kind"), got[0]);
        Map<String, Object> payload = (Map<String, Object>) got[1];
        for (String k : List.of("result", "code", "by", "confirmed")) if (expect.containsKey(k)) assertEquals(expect.get(k), payload.get(k), k);
        if (expect.containsKey("revealed")) assertEquals(expect.get("revealed"), got[2]);
    }

    interface Receipt {
        Object[] run() throws ReceiptException;
    }

    @SuppressWarnings("unchecked")
    @Test
    void aBadKeyOfTheSameVerifierIsSkipped() throws Exception {
        Map<String, Object> f = file("receipts-0.1.json");
        Map<String, Object> v = ((List<Map<String, Object>>) f.get("vectors")).stream().filter(x -> "allow".equals(x.get("id"))).findFirst().orElseThrow();
        Map<String, Object> good = ((List<Map<String, Object>>) f.get("trustedVerifiers")).get(0);
        Map<String, Object> bad = obj("iss", good.get("iss"), "jwk", obj("kty", "EC", "crv", "P-256", "x", "AA", "y", "AA"));
        assertEquals("ALLOW", Receipts.verifyReceipt((String) v.get("receipt"), List.of(bad, good)).payload().get("result"));
        ReceiptException e = assertThrows(ReceiptException.class, () -> Receipts.verifyReceipt((String) v.get("receipt"), List.of(bad)));
        assertEquals("SIGNATURE_INVALID", e.code());
    }
}
