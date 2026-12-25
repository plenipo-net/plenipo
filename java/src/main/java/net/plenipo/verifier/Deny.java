package net.plenipo.verifier;

/** A refusal with its code, internal to the verifier: it becomes a DENY decision. */
class Deny extends Exception {
    private static final long serialVersionUID = 1L;
    final String code;
    final Integer at;
    final String detail;

    Deny(String code, String message) {
        this(code, message, null, null);
    }

    Deny(String code, String message, Integer at) {
        this(code, message, at, null);
    }

    Deny(String code, String message, Integer at, String detail) {
        super(message);
        this.code = code;
        this.at = at;
        this.detail = detail;
    }
}
