package net.plenipo;

/** Why a receipt is refused: {@link #code()} is MALFORMED, SIGNATURE_INVALID or UNTRUSTED. */
public final class ReceiptException extends Exception {
    private static final long serialVersionUID = 1L;
    private final String code;

    public ReceiptException(String code, String message) {
        super(message);
        this.code = code;
    }

    public String code() {
        return code;
    }
}
