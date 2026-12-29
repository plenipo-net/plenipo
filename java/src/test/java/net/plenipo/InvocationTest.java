package net.plenipo;

import static net.plenipo.T.NOW;
import static net.plenipo.T.list;
import static net.plenipo.T.obj;
import static net.plenipo.T.with;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/** Invocations (docs/spec.md section 5) and their bindings (sections 7 and 8): what the agent signs and sends. */
class InvocationTest {
    static final String AUD = "https://bank.example/psd2";
    static final Map<String, Object> PAY = obj("payee", "acquaviva.example", "amount_cents", 1234, "reference", "water");

    static Chain chainFor(Map<String, Object> jwk, String purpose) {
        Mandates.Builder b = Mandates.builder(jwk, List.of("payments.transfer", "accounts.read"))
            .counterparties(List.of("acquaviva.example")).limits(obj("currency", "EUR", "per_operation", 15000))
            .nbf(NOW).exp(NOW + 3600).maxDepth(1);
        if (purpose != null) b.purpose(purpose);
        String td = Encoding.b64url(Encoding.canonicalize(obj("type", "plenipo_mandate", "credential_ids", list("pid"), "mandate", b.build())));
        return new Chain(obj("transaction_data", td, "presentation", "not-checked"));
    }

    static Stream<Supplier<Signer>> signers() {
        return Stream.of(AgentKey::generate, T::kms);
    }

    @ParameterizedTest
    @MethodSource("signers")
    void payloadInTheOrderOfCreateInvocation(Supplier<Signer> make) {
        Signer key = make.get();
        Chain chain = chainFor(key.publicJwk(), null);
        String idem = Plenipo.newIdempotencyKey();
        Invocation inv = Plenipo.invoke(key, chain, InvocationRequest.of(AUD, "payments.transfer").counterparty("acquaviva.example")
            .amount(1234, "EUR").args(PAY).nonce("n-1").idempotencyKey(idem).now(NOW));
        DecodedJwt d = Keys.decodeJwt(inv.token());
        assertEquals(obj("alg", "ES256", "typ", Plenipo.INVOCATION_TYP), d.header());
        assertEquals(List.of("mandate", "action", "counterparty", "amount", "aud", "nonce", "iat", "args_hash", "chain_hash", "idem"),
            List.copyOf(d.payload().keySet()));
        assertEquals(Json.parse(Json.write(obj("mandate", chain.leaf().get("id"), "action", "payments.transfer", "counterparty", "acquaviva.example",
            "amount", obj("value", 1234, "currency", "EUR"), "aud", AUD, "nonce", "n-1", "iat", NOW,
            "args_hash", Encoding.sha256(Encoding.canonicalize(PAY)), "chain_hash", chain.hash(), "idem", idem))), d.payload());
        T.verifyEs256(inv.token(), key.publicJwk());
    }

    @Test
    void optionalMembersAreLeftOut() {
        AgentKey key = AgentKey.generate();
        Map<String, Object> p = Keys.decodeJwt(Plenipo.invoke(key, chainFor(key.publicJwk(), null), InvocationRequest.of(AUD, "accounts.read")).token()).payload();
        assertEquals(Set.of("mandate", "action", "aud", "nonce", "iat", "chain_hash"), p.keySet());
        assertEquals(36, ((String) p.get("nonce")).length());
    }

    @Test
    void emptyCounterpartyIsRefused() {
        AgentKey key = AgentKey.generate();
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> Plenipo.invoke(key, chainFor(key.publicJwk(), null), InvocationRequest.of(AUD, "payments.create").counterparty("")));
        assertTrue(e.getMessage().contains("non-empty string"));
    }

    @Test
    void amountTheVerifierWouldRefuseIsNotSigned() {
        AgentKey key = AgentKey.generate();
        Chain chain = chainFor(key.publicJwk(), null);
        for (Map<String, Object> amount : List.<Map<String, Object>>of(
                obj("value", 1000, "currency", "EUR", "unit", "major"),
                obj("value", 50.5, "currency", "EUR"),
                obj("value", -1, "currency", "EUR"),
                obj("value", 1000, "currency", "eur"),
                obj("value", 1000))) {
            assertThrows(IllegalArgumentException.class,
                () -> Plenipo.invoke(key, chain, InvocationRequest.of(AUD, "payments.create").counterparty("acquaviva.example").amount(amount)),
                amount.toString());
        }
    }

    @Test
    void amountWithAnUnknownMemberIsMalformed() {
        Map<String, Object> p = obj("mandate", "m", "action", "payments.create", "aud", AUD, "nonce", "n", "iat", 1,
            "amount", obj("value", 1000, "currency", "EUR", "scale", 2));
        assertTrue(Scope.validateInvocationPayload(p).contains("amount has an unknown member scale"));
        assertTrue(Scope.validateInvocationPayload(obj("mandate", "m", "action", "payments.create", "aud", AUD, "nonce", "n", "iat", 1,
            "amount", obj("value", 1000, "currency", "EUR"))).isEmpty());
    }

    @Test
    void argsHash() {
        assertEquals(Encoding.sha256("{}"), Plenipo.argsHash(null));
        assertEquals(Encoding.sha256("{}"), Plenipo.argsHash(obj()));
        assertEquals(Encoding.sha256("{\"a\":[1,\"€\"],\"b\":1}"), Plenipo.argsHash(obj("b", 1, "a", list(1, "€"))));
    }

    @Test
    void idempotencyKey() {
        Set<String> keys = new HashSet<>();
        for (int i = 0; i < 100; i++) keys.add(Plenipo.newIdempotencyKey());
        assertEquals(100, keys.size());
        for (String k : keys) assertTrue(Plenipo.IDEMPOTENCY_KEY_RE.matcher(k).matches() && k.length() == 32);
    }

    @Test
    void badIdempotencyKeyIsRefused() {
        AgentKey key = AgentKey.generate();
        Chain chain = chainFor(key.publicJwk(), null);
        Map<InvocationRequest, String> cases = Map.of(
            InvocationRequest.of(AUD, "payments.transfer").idempotencyKey("x".repeat(32)), "requires args",
            InvocationRequest.of(AUD, "payments.transfer").idempotencyKey("short").args(obj()), "16 to 128",
            InvocationRequest.of(AUD, "payments.transfer").idempotencyKey("with spaces in it!").args(obj()), "16 to 128",
            InvocationRequest.of(AUD, "payments.transfer").idempotencyKey("x".repeat(129)).args(obj()), "16 to 128",
            InvocationRequest.of(AUD, "payments.transfer").idempotencyKey("x".repeat(20) + "\n").args(obj()), "16 to 128");
        cases.forEach((r, why) -> {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Plenipo.invoke(key, chain, r));
            assertTrue(e.getMessage().contains(why), e.getMessage());
        });
    }

    @Test
    void onlyTheLeafAgentSigns() {
        AgentKey key = AgentKey.generate(), other = AgentKey.generate();
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> Plenipo.invoke(other, chainFor(key.publicJwk(), null), InvocationRequest.of(AUD, "accounts.read")));
        assertTrue(e.getMessage().contains("leaf mandate"));
    }

    @Test
    void httpHeaders() {
        AgentKey key = AgentKey.generate();
        Chain chain = chainFor(key.publicJwk(), "Bollette di casa, €");
        Invocation inv = Plenipo.invoke(key, chain, InvocationRequest.of(AUD, "accounts.read"));
        Map<String, String> h = inv.httpHeaders();
        assertEquals(Set.of("Plenipo-Chain", "Plenipo-Invocation"), h.keySet());
        assertEquals(inv.token(), h.get("Plenipo-Invocation"));
        assertFalse(h.get("Plenipo-Chain").contains("="));
        assertEquals(Json.parse(Json.write(chain.toJson())), Json.parse(new String(Encoding.b64urlDecode(h.get("Plenipo-Chain")), StandardCharsets.UTF_8)));
        Map<String, Object> confirmation = obj("transaction_data", "td", "presentation", "p", "other", "dropped");
        h = Plenipo.invoke(key, chain, InvocationRequest.of(AUD, "accounts.read").confirmation(confirmation)).httpHeaders();
        assertEquals(obj("transaction_data", "td", "presentation", "p"),
            Json.parse(new String(Encoding.b64urlDecode(h.get("Plenipo-Confirmation")), StandardCharsets.UTF_8)));
    }

    @Test
    void mcpMeta() {
        AgentKey key = AgentKey.generate();
        Chain chain = chainFor(key.publicJwk(), null);
        Invocation inv = Plenipo.invoke(key, chain, InvocationRequest.of("bank-mcp", "accounts.read"));
        assertEquals(obj(Plenipo.META_KEY, obj("chain", chain.toJson(), "invocation", inv.token())), inv.mcpMeta());
        Map<String, Object> c = obj("transaction_data", "td", "presentation", "p", "other", "dropped");
        Map<?, ?> meta = (Map<?, ?>) Plenipo.invoke(key, chain, InvocationRequest.of("bank-mcp", "accounts.read").confirmation(c)).mcpMeta().get(Plenipo.META_KEY);
        assertEquals(obj("transaction_data", "td", "presentation", "p"), meta.get("confirmation"));
    }

    @Test
    void agent() {
        AgentKey key = AgentKey.generate(), sub = AgentKey.generate();
        Chain chain = chainFor(key.publicJwk(), null);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> new Agent(sub, chain));
        assertTrue(e.getMessage().contains("another agent key"));
        Agent agent = new Agent(key, chain);
        assertEquals(chain.leaf(), agent.mandate());
        Map<String, Object> p = Keys.decodeJwt(agent.invoke(InvocationRequest.of(AUD, "accounts.read").nonce("n").now(NOW)).token()).payload();
        assertEquals(chain.leaf().get("id"), p.get("mandate"));
        assertEquals(chain.hash(), p.get("chain_hash"));
        Map<String, Object> child = Mandates.builder(sub.publicJwk(), List.of("accounts.read")).counterparties(List.of("acquaviva.example"))
            .limits(obj("currency", "EUR", "per_operation", 0)).nbf(NOW).exp(NOW + 3600).build();
        Agent subAgent = new Agent(sub, agent.delegate(child, NOW, Scope.DEFAULT_MAX_LIFETIME));
        assertEquals(Json.parse(Json.write(child)), subAgent.mandate());
        assertEquals(1, subAgent.chain().delegations().size());
        e = assertThrows(IllegalArgumentException.class, () -> agent.delegate(with(child, "actions", list("payments.transfer", "cards.block"))));
        assertTrue(e.getMessage().contains("widens"));
    }
}
