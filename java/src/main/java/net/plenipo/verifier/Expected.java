package net.plenipo.verifier;

import java.util.Map;

/**
 * What the relying party is about to do, compared with the invocation (docs/spec.md section 6, step 6). A member left
 * unset is not compared. {@code counterparty(null)} declares a call without counterparty, {@code amount(null)} a call
 * that moves no money; {@code account} is the IBAN the service pays, for mandates that list payee accounts.
 */
public final class Expected {
    static final Object UNSET = new Object();

    /** An empty Expected. */
    public Expected() {}

    Object action = UNSET;
    Object counterparty = UNSET;
    Object amount = UNSET;
    Object args = UNSET;
    Object account = UNSET;

    public Expected action(String v) { action = v; return this; }
    public Expected counterparty(String v) { counterparty = v; return this; }
    public Expected amount(Map<String, Object> v) { amount = v; return this; }
    public Expected args(Object v) { args = v; return this; }
    public Expected account(String v) { account = v; return this; }

    /** From the JSON form the test vectors use: an absent member is unset, a null member is declared absent. */
    public static Expected fromJson(Map<?, ?> m) {
        Expected e = new Expected();
        if (m.containsKey("action")) e.action = m.get("action");
        if (m.containsKey("counterparty")) e.counterparty = m.get("counterparty");
        if (m.containsKey("amount")) e.amount = m.get("amount");
        if (m.containsKey("args")) e.args = m.get("args");
        if (m.containsKey("account")) e.account = m.get("account");
        return e;
    }
}
