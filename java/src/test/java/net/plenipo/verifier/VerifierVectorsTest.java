package net.plenipo.verifier;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import net.plenipo.Json;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** The single-step test vectors of profile 0.2 and of the 0.3 draft, verified as the notes of each file say. */
class VerifierVectorsTest {
    static final Path REPO = Path.of(System.getProperty("plenipo.repo", "..")).toAbsolutePath().normalize();

    static Map<String, Object> file(String name) throws Exception {
        return Json.parseObject(Files.readString(REPO.resolve("test-vectors").resolve(name), StandardCharsets.UTF_8));
    }

    @SuppressWarnings("unchecked")
    static Stream<Arguments> vectors() throws Exception {
        List<Arguments> out = new ArrayList<>();
        for (String name : List.of("plenipo-0.2.json", "plenipo-0.3.json")) {
            Map<String, Object> f = file(name);
            for (Object v : (List<Object>) f.get("vectors")) out.add(Arguments.of(name + " " + ((Map<?, ?>) v).get("id"), f, v));
        }
        return out.stream();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("vectors")
    void vector(String id, Map<String, Object> file, Map<String, Object> vector) throws Exception {
        Map<String, Object> result = Conformance.verify(vector, file);
        Map<?, ?> expect = (Map<?, ?>) vector.get("expect");
        assertEquals(expect.get("decision"), result.get("decision"), id + ": " + result);
        if (expect.containsKey("code")) assertEquals(expect.get("code"), result.get("code"), id + ": " + result);
        if (expect.containsKey("at")) assertEquals(expect.get("at"), result.get("at"), id + ": " + result);
    }
}
