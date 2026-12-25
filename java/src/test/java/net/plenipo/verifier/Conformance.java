package net.plenipo.verifier;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import net.plenipo.Json;

/**
 * The Java side of conformance/implementations/plenipo-java.mjs: reads one request per line on standard input,
 * {@code {"vector": ..., "file": ...}}, verifies it as the notes of the vector file say, and writes one line with
 * {@code {"decision", "code"?, "at"?}}, or for a sequence vector one such object per step.
 */
public final class Conformance {
    private Conformance() {}

    @SuppressWarnings("unchecked")
    static Map<String, Object> verify(Map<String, Object> vector, Map<String, Object> file) throws Exception {
        Map<String, Object> v = (Map<String, Object>) vector.get("verifier");
        long now = ((Number) v.get("now")).longValue();
        List<Catalogs.Loaded> catalogs = new ArrayList<>();
        List<Map<String, Object>> issuers = (List<Map<String, Object>>) file.getOrDefault("catalogIssuers", List.of());
        for (Object token : (List<Object>) v.getOrDefault("catalogs", List.of())) catalogs.add(Catalogs.load((String) token, issuers, now));
        VerifyOptions o = new VerifyOptions()
            .trustedIssuers((List<Map<String, Object>>) file.get("trustedIssuers"))
            .audience((String) v.get("audience"))
            .now(now)
            .nonces(new InMemoryNonceStore())
            .ledger(new InMemorySpendingLedger())
            .catalogs(catalogs)
            .requireCatalog(Boolean.TRUE.equals(v.get("requireCatalog")));
        if (v.get("expected") instanceof Map) o.expected(Expected.fromJson((Map<?, ?>) v.get("expected")));
        Decision d = Verifier.verifyAuthorization((Map<String, Object>) vector.get("chain"), (String) vector.get("invocation"), o);
        return result(d);
    }

    static Map<String, Object> result(Decision d) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("decision", d.decision());
        if (d.code() != null) out.put("code", d.code());
        if (d.at() != null) out.put("at", (long) d.at());
        return out;
    }

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line;
        while ((line = in.readLine()) != null) {
            if (line.isBlank()) continue;
            Map<String, Object> req = Json.parseObject(line);
            Object result;
            try {
                Map<String, Object> vector = (Map<String, Object>) req.get("vector");
                result = vector != null && vector.get("steps") instanceof List
                    ? Sequences.verify((Map<String, Object>) req.get("vector"), (Map<String, Object>) req.get("file"))
                    : verify((Map<String, Object>) req.get("vector"), (Map<String, Object>) req.get("file"));
            } catch (Exception e) {
                result = Map.of("error", String.valueOf(e));
            }
            out.println(Json.write(result));
        }
    }
}
