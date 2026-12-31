package net.plenipo.verifier;

import java.util.List;
import java.util.Map;

/**
 * What the verifier decided. On ALLOW, the caller settles {@code reservation} and {@code operationReservation} on the
 * ledger (commit when the action ran, release when it certainly did not) and ends the idempotency and duplicate attempts
 * the same way. On DENY, {@code code} is one of the codes of docs/spec.md section 6 and {@code at} the depth of the
 * mandate that failed, when it applies.
 */
public record Decision(
    String decision,
    String code,
    String reason,
    Integer at,
    String detail,
    Map<String, Object> invocation,
    List<Map<String, Object>> mandates,
    Map<String, Object> principal,
    String pidIssuer,
    String reservation,
    String operationReservation,
    Attempt idempotency,
    Attempt duplicate,
    Map<String, Object> payeeAccount,
    /** The attempt holding the similar-payment record, when the service keeps that store; ended like {@code duplicate}. */
    Attempt similar) {

    /** An attempt holding an idempotency key or a duplicate record. */
    public record Attempt(String key, String attempt) {}

    public boolean allowed() {
        return "ALLOW".equals(decision);
    }

    static Decision deny(Deny d, Map<String, Object> invocation) {
        return new Decision("DENY", d.code, d.getMessage(), d.at, d.detail, invocation, null, null, null, null, null, null, null, null, null);
    }
}
