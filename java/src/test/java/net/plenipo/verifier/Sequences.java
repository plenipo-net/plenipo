package net.plenipo.verifier;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Sequence vectors (test-vectors/plenipo-0.3-sequences.json): the steps of a vector against the same stores, read as the
 * notes of the file say, the way conformance/implementations/sequences.mjs reads them for the TypeScript library.
 */
final class Sequences {
    private Sequences() {}

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> verify(Map<String, Object> vector, Map<String, Object> file) {
        long[] clock = {0};
        Map<String, Object> v = (Map<String, Object>) vector.get("verifier");
        NonceStore nonces = new InMemoryNonceStore();
        SpendingLedger ledger = new InMemorySpendingLedger();
        IdempotencyStore idempotency = Boolean.TRUE.equals(v.get("idempotency")) ? new InMemoryIdempotencyStore(300, 86400, () -> clock[0]) : null;
        IdempotencyStore duplicates = Boolean.TRUE.equals(v.get("duplicates")) ? new InMemoryIdempotencyStore(300, 86400, () -> clock[0]) : null;
        List<Map<String, Object>> results = new ArrayList<>();
        for (Object s : (List<Object>) vector.get("steps")) {
            Map<String, Object> step = (Map<String, Object>) s;
            clock[0] = ((Number) step.get("now")).longValue();
            Map<String, Object> lists = (Map<String, Object>) (step.containsKey("statusLists") ? step.get("statusLists") : vector.getOrDefault("statusLists", Map.of()));
            VerifyOptions o = new VerifyOptions()
                .trustedIssuers((List<Map<String, Object>>) file.get("trustedIssuers"))
                .audience((String) v.get("audience"))
                .now(clock[0])
                .nonces(nonces)
                .ledger(ledger)
                .statusFetcher(uri -> {
                    if (!lists.containsKey(uri)) throw new IllegalStateException("status list " + uri + " is not in the vector");
                    return (String) lists.get(uri);
                });
            if (file.get("statusIssuers") != null) o.mandateStatusIssuers((List<Map<String, Object>>) file.get("statusIssuers"));
            if (idempotency != null) o.idempotency(idempotency);
            if (duplicates != null) o.duplicates(duplicates);
            if (step.get("expected") instanceof Map) o.expected(Expected.fromJson((Map<?, ?>) step.get("expected")));
            if (step.get("confirmation") instanceof Map) o.confirmation((Map<String, Object>) step.get("confirmation"));
            Map<String, Object> chain = (Map<String, Object>) (step.containsKey("chain") ? step.get("chain") : vector.get("chain"));
            Decision d = Verifier.verifyAuthorization(chain, (String) step.get("invocation"), o);
            if (d.allowed()) settle(d, (String) step.getOrDefault("outcome", "executed"), ledger, idempotency, duplicates);
            results.add(Conformance.result(d));
        }
        return results;
    }

    /** Ends an allowed step as the gateway does for a response with that outcome. */
    static void settle(Decision d, String outcome, SpendingLedger ledger, IdempotencyStore idempotency, IdempotencyStore duplicates) {
        for (String r : new String[] {d.reservation(), d.operationReservation()}) {
            if (r == null) continue;
            if (outcome.equals("executed")) ledger.commit(r);
            else if (outcome.equals("not_executed")) ledger.release(r);
        }
        if (d.idempotency() != null && idempotency != null) idempotency.finish(d.idempotency().key(), d.idempotency().attempt(), outcome, null);
        if (d.duplicate() != null && duplicates != null) duplicates.finish(d.duplicate().key(), d.duplicate().attempt(), outcome, null);
    }
}
