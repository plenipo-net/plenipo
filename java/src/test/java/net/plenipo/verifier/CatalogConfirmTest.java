package net.plenipo.verifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import net.plenipo.Json;
import org.junit.jupiter.api.Test;

/**
 * Catalog entries with confirm "always" (#199): the call needs a wallet confirmation whatever its amount, under
 * any root. The ALLOW side, with a confirmation approved in a wallet, comes with the test vectors of the next
 * release, as the conformance job runs the vectors against the package on npm.
 */
class CatalogConfirmTest {
    static Map<String, Object> entry(String id, String action, boolean always) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("id", id);
        e.put("action", action);
        e.put("label", Map.of("en", "An operation"));
        e.put("moves_money", true);
        if (always) e.put("confirm", "always");
        return e;
    }

    static Map<String, Object> catalog(List<Map<String, Object>> entries) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("iss", "https://bank.example");
        p.put("sub", "https://bank.example/catalog");
        p.put("version", 1);
        p.put("iat", 1);
        p.put("entries", entries);
        List<String> ids = new ArrayList<>();
        for (Map<String, Object> e : entries) ids.add((String) e.get("id"));
        p.put("profiles", List.of(Map.of("id", "retail", "label", Map.of("en", "Retail"), "entries", ids)));
        return p;
    }

    static Catalogs.Loaded loaded(Map<String, Object> payload) {
        return new Catalogs.Loaded("https://bank.example/catalog", "https://bank.example", 1, "hash", payload, "token");
    }

    @Test
    void shape() {
        assertEquals(List.of(), Catalogs.problems(catalog(List.of(entry("a", "payments.transfer", true)))));
        Map<String, Object> bad = entry("a", "payments.transfer", false);
        bad.put("confirm", "sometimes");
        assertTrue(Catalogs.problems(catalog(List.of(bad))).contains("catalog.entries[0].confirm must be \"always\" when present"));
        bad.put("confirm", true);
        assertEquals(1, Catalogs.problems(catalog(List.of(bad))).size());
    }

    @SuppressWarnings("unchecked")
    @Test
    void anActionTheCatalogAlwaysConfirmsNeedsAConfirmation() throws Exception {
        Map<String, Object> t = VerifierTest.firstAllow();
        Map<String, Object> file = (Map<String, Object>) t.get("file"), vector = (Map<String, Object>) t.get("vector");
        Map<String, Object> chain = (Map<String, Object>) vector.get("chain");
        String inv = (String) vector.get("invocation");
        String action = (String) Json.parseObject(new String(Base64.getUrlDecoder().decode(inv.split("\\.")[1]), StandardCharsets.UTF_8)).get("action");

        // The root names no catalog: the flag still applies, since it belongs to the action at this service.
        Decision d = Verifier.verifyAuthorization(chain, inv, VerifierTest.options(file, vector).catalogs(List.of(loaded(catalog(List.of(entry("a", action, true)))))));
        assertEquals("CONFIRMATION_REQUIRED", d.code());
        assertTrue(d.reason().contains("always needs a confirmation"), d.reason());
        // A pattern covers the actions below it.
        String parent = action.contains(".") ? action.substring(0, action.indexOf('.')) + ".*" : "*";
        assertEquals("CONFIRMATION_REQUIRED", Verifier.verifyAuthorization(chain, inv,
            VerifierTest.options(file, vector).catalogs(List.of(loaded(catalog(List.of(entry("a", parent, true))))))).code());
        // Without the flag, or for another action, nothing changes.
        assertEquals("ALLOW", Verifier.verifyAuthorization(chain, inv,
            VerifierTest.options(file, vector).catalogs(List.of(loaded(catalog(List.of(entry("a", action, false), entry("b", "accounts.close", true))))))).decision());
    }
}
