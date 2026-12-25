package net.plenipo.verifier;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** The sequence vectors of test-vectors/plenipo-0.3-sequences.json, one result per step. */
class SequenceVectorsTest {
    @SuppressWarnings("unchecked")
    static Stream<Arguments> vectors() throws Exception {
        Map<String, Object> f = VerifierVectorsTest.file("plenipo-0.3-sequences.json");
        List<Arguments> out = new ArrayList<>();
        for (Object v : (List<Object>) f.get("vectors")) out.add(Arguments.of(((Map<?, ?>) v).get("id"), f, v));
        return out.stream();
    }

    @SuppressWarnings("unchecked")
    @ParameterizedTest(name = "{0}")
    @MethodSource("vectors")
    void sequence(String id, Map<String, Object> file, Map<String, Object> vector) {
        List<Map<String, Object>> results = Sequences.verify(vector, file);
        List<Object> steps = (List<Object>) vector.get("steps");
        assertEquals(steps.size(), results.size());
        for (int i = 0; i < steps.size(); i++) {
            Map<?, ?> expect = (Map<?, ?>) ((Map<?, ?>) steps.get(i)).get("expect");
            Map<String, Object> got = results.get(i);
            String where = id + " step " + i + ": " + got;
            assertEquals(expect.get("decision"), got.get("decision"), where);
            if (expect.containsKey("code")) assertEquals(expect.get("code"), got.get("code"), where);
            if (expect.containsKey("at")) assertEquals(expect.get("at"), got.get("at"), where);
        }
    }
}
