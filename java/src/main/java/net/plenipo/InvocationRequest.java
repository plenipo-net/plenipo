package net.plenipo;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * What the agent is about to do, before it signs it: see {@link Plenipo#invoke}.
 *
 * <pre>{@code
 * InvocationRequest.of("https://bank.example/psd2", "payments.transfer")
 *     .counterparty("acquaviva.example")
 *     .amount(1234, "EUR")
 *     .args(payment)
 *     .idempotencyKey(idem);
 * }</pre>
 */
public final class InvocationRequest {
    final String aud;
    final String action;
    String counterparty;
    Map<String, Object> amount;
    Object args;
    String nonce;
    String idempotencyKey;
    Map<String, Object> confirmation;
    Long now;

    private InvocationRequest(String aud, String action) {
        this.aud = aud;
        this.action = action;
    }

    /** {@code aud} is the relying party: its URL or its MCP server name. */
    public static InvocationRequest of(String aud, String action) {
        return new InvocationRequest(aud, action);
    }

    /** The counterparty host, for an action that has one. */
    public InvocationRequest counterparty(String v) { this.counterparty = v; return this; }

    /** The amount in minor units. */
    public InvocationRequest amount(long value, String currency) {
        Map<String, Object> a = new LinkedHashMap<>();
        a.put("value", value);
        a.put("currency", currency);
        this.amount = a;
        return this;
    }

    /** The amount as {@code { value, currency }}. */
    public InvocationRequest amount(Map<String, Object> v) { this.amount = v; return this; }

    /** The tool or API arguments, bound through args_hash: the call must carry these arguments. */
    public InvocationRequest args(Object v) { this.args = v; return this; }

    /** The nonce the relying party issued; a random one otherwise. */
    public InvocationRequest nonce(String v) { this.nonce = v; return this; }

    /** The same key for every retry of one intention; needs {@link #args}. Send it only to a service that keeps such keys. */
    public InvocationRequest idempotencyKey(String v) { this.idempotencyKey = v; return this; }

    /** The wallet confirmation ({@code transaction_data}, {@code presentation}) above {@code limits.confirm_above}. */
    public InvocationRequest confirmation(Map<String, Object> v) { this.confirmation = v; return this; }

    /** The signing time, seconds since the epoch; now by default. */
    public InvocationRequest now(long v) { this.now = v; return this; }
}
