package net.plenipo;

import static net.plenipo.T.list;
import static net.plenipo.T.obj;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.api.Test;

/** What an agent computes must match, byte for byte, the test vectors of the profile (docs/spec.md section 10). */
class VectorsTest {
    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> vectors() throws Exception {
        List<Map<String, Object>> all = new ArrayList<>();
        for (String f : List.of("test-vectors/plenipo-0.2.json", "test-vectors/plenipo-0.3.json")) {
            all.addAll((List<Map<String, Object>>) Json.parseObject(T.read(f)).get("vectors"));
        }
        assertTrue(all.size() >= 31);
        return all;
    }

    @SuppressWarnings("unchecked")
    @ParameterizedTest(name = "{0}")
    @MethodSource("ids")
    void chainHashParentHashAndLeaf(String id, Map<String, Object> v) {
        Map<String, Object> inv = Keys.decodeJwt((String) v.get("invocation")).payload();
        Chain chain = Chain.fromJson((Map<String, Object>) v.get("chain"));
        assertEquals(inv.get("chain_hash"), chain.hash());
        assertEquals(inv.get("mandate"), chain.leaf().get("id"));
        Map<String, Object> parent = chain.rootMandate();
        for (String d : chain.delegations()) {
            Map<String, Object> p = Keys.decodeJwt(d).payload();
            assertEquals(parent.get("id"), p.get("parent_id"));
            assertEquals(Encoding.mandateHash(parent), p.get("parent_hash"));
            parent = (Map<String, Object>) p.get("mandate");
        }
    }

    static Stream<Arguments> ids() throws Exception {
        return vectors().stream().map(v -> Arguments.of(v.get("id"), v));
    }

    static Stream<Arguments> canonical() {
        return Stream.of(
            // RFC 8785 appendix B and section 3.2.3
            Arguments.of(1e30, "1e+30"), Arguments.of(4.50, "4.5"), Arguments.of(2e-3, "0.002"),
            Arguments.of(0.000001, "0.000001"), Arguments.of(1e-7, "1e-7"), Arguments.of(-0.0, "0"),
            Arguments.of(9007199254740991L, "9007199254740991"), Arguments.of(333333333.3333333, "333333333.3333333"),
            Arguments.of(1e21, "1e+21"), Arguments.of(1e20, "100000000000000000000"), Arguments.of(5e-324, "5e-324"),
            Arguments.of(Math.pow(2, 60), "1152921504606847000"), Arguments.of(0.1 + 0.2, "0.30000000000000004"),
            Arguments.of(-1.5e-9, "-1.5e-9"), Arguments.of(123456789012345680000.0, "123456789012345680000"),
            Arguments.of(obj("b", 1, "a", list(true, null, "€\n")), "{\"a\":[true,null,\"€\\n\"],\"b\":1}"),
            Arguments.of(obj("€", 1, "\ud83d\ude00", 2, "\ufb33", 3), "{\"€\":1,\"\ud83d\ude00\":2,\"\ufb33\":3}"),
            Arguments.of("\u0001\u001f\"\\\u007f\u2028", "\"\\u0001\\u001f\\\"\\\\\u007f\u2028\""));
    }

    @ParameterizedTest
    @MethodSource("canonical")
    void canonicalize(Object value, String expected) {
        assertEquals(expected, Encoding.canonicalize(value));
    }

    static Stream<Object> refused() {
        return Stream.of(Double.NaN, Double.POSITIVE_INFINITY, 1L << 53, BigInteger.TWO.pow(64), Map.of(1, "a"), new Object());
    }

    @ParameterizedTest
    @MethodSource("refused")
    void canonicalizeRefuses(Object value) {
        assertThrows(IllegalArgumentException.class, () -> Encoding.canonicalize(value));
    }

    @Test
    void loneSurrogateIsRefused() {
        for (Object v : List.of("a\ud83d", obj("purpose", "a\ud83d"), obj("a\ud83d", 1), list("\ude00"))) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Encoding.canonicalize(v));
            assertTrue(e.getMessage().contains("lone surrogate"));
        }
        assertEquals("\"\ud83d\ude00\"", Encoding.canonicalize("\ud83d\ude00"));
    }

    @Test
    void jsonRoundTrip() {
        Object v = Json.parse(" {\"a\": [1, -0, 1.5e3, 2E-2, 12345678901234567890, \"\\u00e8\\ud83d\\ude00\\n\"], \"a\": true, \"b\": null} ");
        assertEquals("{\"a\":true,\"b\":null}", Json.write(v));
        List<?> l = (List<?>) Json.parseObject("{\"x\":[1,-0,1.5e3,2E-2,12345678901234567890,\"\\u00e8\"]}").get("x");
        assertEquals(List.of(1L, 0L, 1500.0, 0.02, new BigInteger("12345678901234567890"), "è"), l);
        for (String bad : List.of("", "{", "[1,]", "{\"a\":1,}", "01", "1.", "-", "\"\u0001\"", "nul", "[1] x", "\"\\x\"", "1e999", "\"\\u\uff11234\"", "\uff11")) {
            assertThrows(IllegalArgumentException.class, () -> Json.parse(bad), bad);
        }
    }
}
