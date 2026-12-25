package net.plenipo;

import static net.plenipo.T.NOW;
import static net.plenipo.T.list;
import static net.plenipo.T.obj;
import static net.plenipo.T.with;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** Delegation (docs/spec.md section 4): what the agent signs, and everything it refuses to sign. */
class DelegationTest {
    /** A chain whose root carries the mandate as transaction data. The presentation is not checked here. */
    static Chain rootChain(Map<String, Object> jwk, int maxDepth) {
        Map<String, Object> m = Mandates.builder(jwk, List.of("payments.transfer", "accounts.read"))
            .counterparties(List.of("acquaviva.example", "*.lumen.example"))
            .limits(obj("currency", "EUR", "per_operation", 15000, "total", 30000))
            .nbf(NOW).exp(NOW + 86400).maxDepth(maxDepth).build();
        String td = Encoding.b64url(Encoding.canonicalize(obj("type", "plenipo_mandate", "credential_ids", list("pid"), "mandate", m)));
        return new Chain(obj("transaction_data", td, "presentation", "not-checked"));
    }

    static Mandates.Builder childOf(Map<String, Object> parent, Map<String, Object> jwk) {
        return Mandates.builder(jwk, List.of("accounts.read")).counterparties(List.of("acquaviva.example"))
            .limits(obj("currency", "EUR", "per_operation", 1000, "total", 2000))
            .nbf(((Number) parent.get("nbf")).longValue()).exp(((Number) parent.get("exp")).longValue());
    }

    static Stream<Supplier<Signer>> signers() {
        return Stream.of(AgentKey::generate, T::kms);
    }

    @ParameterizedTest
    @MethodSource("signers")
    void signedByTheLeafAgent(Supplier<Signer> make) {
        Signer a = make.get();
        AgentKey b = AgentKey.generate();
        Chain chain = rootChain(a.publicJwk(), 2);
        Map<String, Object> child = childOf(chain.leaf(), b.publicJwk()).build();
        Chain sub = Plenipo.delegate(a, chain, child, NOW, Scope.DEFAULT_MAX_LIFETIME);
        assertEquals(1, sub.delegations().size());
        assertEquals(Json.parse(Json.write(child)), sub.leaf());
        assertNotEquals(chain.hash(), sub.hash());
        DecodedJwt d = Keys.decodeJwt(sub.delegations().get(0));
        assertEquals(obj("alg", "ES256", "typ", "plenipo-delegation+jwt"), d.header());
        assertEquals(Json.parse(Json.write(obj("mandate", child, "parent_id", chain.leaf().get("id"),
            "parent_hash", Encoding.mandateHash(chain.leaf()), "iat", NOW))), d.payload());
        T.verifyEs256(sub.delegations().get(0), a.publicJwk());
    }

    @Test
    void secondHop() {
        AgentKey a = AgentKey.generate(), b = AgentKey.generate(), c = AgentKey.generate();
        Chain chain = rootChain(a.publicJwk(), 2);
        Chain sub = Plenipo.delegate(a, chain, childOf(chain.leaf(), b.publicJwk())
            .maxDepth(1).build());
        Chain subsub = Plenipo.delegate(b, sub, childOf(sub.leaf(), c.publicJwk()).build());
        assertEquals(Encoding.mandateHash(sub.leaf()), Keys.decodeJwt(subsub.delegations().get(1)).payload().get("parent_hash"));
        T.verifyEs256(subsub.delegations().get(1), b.publicJwk());
    }

    static Stream<Arguments> widening() {
        return Stream.<Arguments>of(
            Arguments.of((Consumer<Mandates.Builder>) x -> x.counterparties(List.of("telenord.example")), "counterparty telenord.example is not covered"),
            Arguments.of((Consumer<Mandates.Builder>) x -> x.limits(obj("currency", "EUR", "per_operation", 20000, "total", 2000)), "limits.per_operation 20000 exceeds"),
            Arguments.of((Consumer<Mandates.Builder>) x -> x.limits(obj("currency", "EUR", "per_operation", 1000)), "parent sets limits.total"),
            Arguments.of((Consumer<Mandates.Builder>) x -> x.limits(obj("currency", "USD", "per_operation", 1000, "total", 2000)), "currency USD differs"),
            Arguments.of((Consumer<Mandates.Builder>) x -> x.maxDepth(2), "child max_depth 2 exceeds 1"));
    }

    @ParameterizedTest
    @MethodSource("widening")
    void wideningIsRefused(Consumer<Mandates.Builder> change, String message) {
        AgentKey a = AgentKey.generate(), b = AgentKey.generate();
        Chain chain = rootChain(a.publicJwk(), 2);
        Mandates.Builder child = childOf(chain.leaf(), b.publicJwk());
        change.accept(child);
        Map<String, Object> m = child.build();
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Plenipo.delegate(a, chain, m));
        assertTrue(e.getMessage().contains(message), e.getMessage());
    }

    @Test
    void moreWideningIsRefused() {
        AgentKey a = AgentKey.generate(), b = AgentKey.generate();
        Chain chain = rootChain(a.publicJwk(), 2);
        Map<String, Object> base = childOf(chain.leaf(), b.publicJwk()).build();
        Map<String, Map<String, Object>> cases = Map.of(
            "action payments.* is not covered", with(base, "actions", list("payments.*")),
            "parent restricts counterparties", with(base, "counterparties", null),
            "child expires after parent", with(base, "exp", ((Number) chain.leaf().get("exp")).longValue() + 1));
        cases.forEach((message, child) -> {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Plenipo.delegate(a, chain, child));
            assertTrue(e.getMessage().contains(message), e.getMessage());
        });
    }

    @Test
    void wildcardCounterpartyNarrows() {
        AgentKey a = AgentKey.generate(), b = AgentKey.generate();
        Chain chain = rootChain(a.publicJwk(), 2);
        Plenipo.delegate(a, chain, childOf(chain.leaf(), b.publicJwk()).counterparties(List.of("billing.lumen.example")).build());
    }

    @Test
    void signerMustBeTheLeafAgent() {
        AgentKey a = AgentKey.generate(), b = AgentKey.generate();
        Chain chain = rootChain(a.publicJwk(), 2);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> Plenipo.delegate(b, chain, childOf(chain.leaf(), b.publicJwk()).build()));
        assertTrue(e.getMessage().contains("not the agent named in the leaf"));
    }

    @Test
    void noHopLeft() {
        AgentKey a = AgentKey.generate(), b = AgentKey.generate();
        Chain chain = rootChain(a.publicJwk(), 0);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> Plenipo.delegate(a, chain, childOf(chain.leaf(), b.publicJwk()).build()));
        assertTrue(e.getMessage().contains("does not allow sub-delegation"));
    }

    @Test
    void atMostFiveDelegations() {
        AgentKey a = AgentKey.generate();
        Chain chain = rootChain(a.publicJwk(), 5);
        for (int depth = 4; depth >= 0; depth--) {
            chain = Plenipo.delegate(a, chain, childOf(chain.leaf(), a.publicJwk()).maxDepth(depth).id("hop-" + depth + "-" + NOW).build());
        }
        assertEquals(5, chain.delegations().size());
        Chain full = chain;
        assertThrows(IllegalArgumentException.class, () -> Plenipo.delegate(a, full, childOf(full.leaf(), a.publicJwk()).build()));
    }

    @Test
    void sixthDelegationRefusedEvenWithDepthLeft() {
        AgentKey a = AgentKey.generate();
        Chain chain = rootChain(a.publicJwk(), 5);
        Map<String, Object> leaf = chain.leaf();
        String fake = Keys.signJwt(a, obj("alg", "ES256", "typ", "plenipo-delegation+jwt"),
            obj("mandate", leaf, "parent_id", leaf.get("id"), "parent_hash", Encoding.mandateHash(leaf), "iat", NOW));
        Chain five = new Chain(chain.root(), new ArrayList<>(Collections.nCopies(5, fake)));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> Plenipo.delegate(a, five, childOf(leaf, a.publicJwk()).maxDepth(4).build()));
        assertTrue(e.getMessage().contains("at most 5 delegations"));
    }

    @Test
    void malformedChildIsRefused() {
        AgentKey a = AgentKey.generate(), b = AgentKey.generate();
        Chain chain = rootChain(a.publicJwk(), 2);
        Map<String, Consumer<Mandates.Builder>> cases = Map.of(
            "purpose must not start or end with spaces", x -> x.purpose(" leading space"),
            "counterparties must be a non-empty array", x -> x.counterparties(List.of()));
        cases.forEach((message, change) -> {
            Mandates.Builder child = childOf(chain.leaf(), b.publicJwk());
            change.accept(child);
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, child::build);
            assertTrue(e.getMessage().contains(message), e.getMessage());
        });
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
            () -> Mandates.builder(b.publicJwk(), List.of("Payments.Transfer")).build());
        assertTrue(e.getMessage().contains("invalid action"));
    }

    @Test
    void unknownMemberPrivateKeyAndLoneSurrogateAreRefused() {
        AgentKey a = AgentKey.generate(), b = AgentKey.generate();
        Chain chain = rootChain(a.publicJwk(), 2);
        Map<String, Object> child = childOf(chain.leaf(), b.publicJwk()).build();
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Plenipo.delegate(a, chain, with(child, "daily_cap", 100)));
        assertTrue(e.getMessage().contains("unknown member daily_cap"));
        Map<String, Object> jwk = with(b.publicJwk(), "d", "secret");
        e = assertThrows(IllegalArgumentException.class, () -> Plenipo.delegate(a, chain, with(child, "agent", obj("jwk", jwk))));
        assertTrue(e.getMessage().contains("private key"));
        assertThrows(IllegalArgumentException.class, () -> Plenipo.delegate(a, chain, with(child, "purpose", "Pay \ud83d"), NOW, Scope.DEFAULT_MAX_LIFETIME));
    }

    @Test
    void catalogMemberIsValidatedAndStaysOnTheRoot() {
        Map<String, Object> ref = obj("uri", "https://bank.example/catalog", "hash", "A".repeat(43), "profile", "retail");
        Map<String, Object> base = obj("v", "0.1", "id", "mandate-catalog-1",
            "agent", obj("jwk", obj("kty", "EC", "crv", "P-256", "x", "x", "y", "y")), "actions", list("payments.sepa"), "nbf", 1, "exp", 100);
        assertEquals(List.of(), Scope.validateMandate(with(base, "catalog", ref)));
        assertTrue(Scope.validateMandate(with(base, "catalog", with(ref, "hash", "x"))).contains("catalog.hash must be the base64url SHA-256 of the signed catalog"));
        assertTrue(Scope.validateMandate(with(base, "catalog", with(ref, "uri", "http://bank.example/catalog")))
            .contains("catalog.uri must be an https URI without fragment or credentials"));
        assertTrue(Scope.validateMandate(with(base, "catalog", with(ref, "extra", 1))).contains("unknown member catalog.extra"));
        AgentKey a = AgentKey.generate();
        Chain chain = rootChain(a.publicJwk(), 2);
        Map<String, Object> child = with(childOf(chain.leaf(), a.publicJwk()).build(), "catalog", ref);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Plenipo.delegate(a, chain, child));
        assertTrue(e.getMessage().contains("may not name a catalog"));
    }
}
