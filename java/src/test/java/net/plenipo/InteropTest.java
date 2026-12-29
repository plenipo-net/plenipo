package net.plenipo;

import static net.plenipo.T.NOW;
import static net.plenipo.T.list;
import static net.plenipo.T.obj;
import static net.plenipo.T.with;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Against the TypeScript library of this repository, through the bridge the Python tests use
 * (python/tests/interop/ts.mjs): the same rules, the same hashes, and what Java signs accepted by its verifier.
 * Needs Node 22 and {@code npm ci && npm run build} at the repository root (or PLENIPO_TS pointing at another
 * built checkout); skipped otherwise.
 */
class InteropTest {
    static final Path TS = Path.of(Objects.requireNonNullElse(System.getenv("PLENIPO_TS"), T.REPO.toString()));
    static final Path BRIDGE = T.REPO.resolve("python/tests/interop/ts.mjs");
    static final String AUD = "https://bank.example";
    static final String PAYEE = "acquaviva.example";

    @BeforeAll
    static void needsTypeScript() {
        assumeTrue(Files.exists(TS.resolve("dist/index.js")), "TypeScript library not built");
        assumeTrue(node() != null, "no Node");
    }

    static String node() {
        for (String dir : Objects.requireNonNullElse(System.getenv("PATH"), "").split(java.io.File.pathSeparator)) {
            if (Files.isExecutable(Path.of(dir, "node"))) return Path.of(dir, "node").toString();
        }
        return null;
    }

    static Object bridge(String mode, Object input) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(node(), BRIDGE.toString(), mode);
        pb.environment().put("PLENIPO_TS", TS.toString());
        Process p = pb.start();
        try (OutputStream in = p.getOutputStream()) {
            in.write(Json.write(input).getBytes(StandardCharsets.UTF_8));
        }
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        Thread drain = new Thread(() -> {
            try (InputStream e = p.getErrorStream()) {
                e.transferTo(err);
            } catch (Exception ignored) {
                // the exit code reports the failure
            }
        });
        drain.start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int code = p.waitFor();
        drain.join();
        assertEquals(0, code, err.toString(StandardCharsets.UTF_8));
        return Json.parse(out);
    }

    static Map<String, Object> privateJwk(AgentKey key) {
        return with(key.publicJwk(), "d", Encoding.b64url(Keys.fixed(key.privateKey().getS())));
    }

    static final Map<String, Object> JWK = AgentKey.generate().publicJwk();
    static final Map<String, Object> GOOD = obj("v", "0.1", "id", "m-0000001", "agent", obj("jwk", JWK), "actions", list("payments.transfer"),
        "nbf", NOW, "exp", NOW + 3600);
    static final String HASH = "A".repeat(43);

    /** The corpus of python/tests/test_interop.py, then the cases added with the Java package. */
    static List<Object> mandates() {
        List<Object> m = new ArrayList<>(List.of(
            GOOD,
            with(GOOD, "counterparties", list("*.example", "acquaviva.example"), "limits", obj("currency", "EUR", "per_operation", 100, "total", 500,
                "max_operations", 3, "confirm_above", 50), "delegation", obj("max_depth", 2), "purpose", "Pay the bills",
                "status", obj("status_list", obj("uri", "https://platform.example/status", "idx", 7))),
            with(GOOD, "accounts", list(obj("iban", "IT60X0542811101000000123456", "name", "AcquaViva S.p.A."))),
            with(GOOD, "v", "0.2"),
            with(GOOD, "id", "short"),
            with(GOOD, "agent", obj("jwk", with(JWK, "d", "x"))),
            with(GOOD, "agent", obj()),
            with(GOOD, "actions", list()),
            with(GOOD, "actions", list("Pay", "a.*.b", "*")),
            with(GOOD, "counterparties", list()),
            with(GOOD, "counterparties", list("bad host", "*.ok.example")),
            with(GOOD, "accounts", list(obj("iban", "IT60 X054 2811 1010 0000 0123 456", "name", "x"))),
            with(GOOD, "accounts", list(obj("iban", "IT61X0542811101000000123456", "name", "x"))),
            with(GOOD, "accounts", list(obj("iban", "IT60X0542811101000000123456", "name", " x"), obj("iban", "IT60X0542811101000000123456", "name", "y"))),
            with(GOOD, "accounts", list()),
            with(GOOD, "limits", obj("currency", "eur", "per_operation", -1, "max_operations", 0)),
            with(GOOD, "limits", obj("currency", "EUR", "per_day", 100, "per_week", 300, "per_month", 900)),
            with(GOOD, "limits", obj("currency", "EUR", "per_month", -1, "per_day", 1.5, "per_year", 5)),
            with(GOOD, "limits", obj("currency", "EUR")),
            with(GOOD, "limits", obj("currency", "EUR", "total", 1.5)),
            with(GOOD, "exp", NOW),
            with(GOOD, "exp", NOW + 91 * 86400),
            with(GOOD, "nbf", "now"),
            with(GOOD, "delegation", obj("max_depth", 6)),
            with(GOOD, "purpose", "two  spaces"),
            with(GOOD, "purpose", "line\nbreak"),
            with(GOOD, "purpose", "zero\u200bwidth"),
            with(GOOD, "purpose", "x".repeat(501)),
            with(GOOD, "purpose", "\ud83d\ude00".repeat(251)),
            with(GOOD, "status", obj("status_list", obj("uri", "http://platform.example/status", "idx", 1))),
            with(GOOD, "daily_cap", 5, "limits", obj("currency", "EUR", "total", 1, "daily", 2)),
            with(GOOD, "purpose", "Bollette di casa: luce, acqua e telefono, €")));
        // A line break at the end of a value: a JavaScript pattern without the m flag refuses it.
        m.addAll(List.of(
            with(GOOD, "actions", list("payments.transfer\n")),
            with(GOOD, "counterparties", list("acquaviva.example\n")),
            with(GOOD, "limits", obj("currency", "EUR\n", "total", 1)),
            with(GOOD, "accounts", list(obj("iban", "IT60X0542811101000000123456\n", "name", "x"))),
            with(GOOD, "catalog", obj("uri", "https://cat.example/", "hash", HASH + "\n", "profile", "retail\n"))));
        // Catalog URIs: only the form the WHATWG parser writes back is accepted.
        for (String uri : List.of("https://cat.example", "https://cat.example/", "https://Cat.example/x", "https://cat.example:443/x",
                "https://cat.example:8443/x", "https://cat.example/a b", "https://u@cat.example/", "https://cat.example/x#f",
                "https://cat.example/%7e", "https://cat.example/~", "https://cat.example/x?q=1", "https://cat.example/./x",
                "https://cat.example/a/../b", "https://xn--caf-dma.example/", "https://caf\u00e9.example/", "HTTPS://cat.example/",
                "https://cat.example/x?q=a b", "https://cat_1.example/", "https://192.168.0.1/", "https://192.168.000.1/",
                "https://cat.example/{x}", "http://cat.example/")) {
            m.add(with(GOOD, "catalog", obj("uri", uri, "hash", HASH, "profile", "retail")));
        }
        for (String uri : List.of("https://s.example", "https://u@s.example/x", "https://s.example:8443/x", "HTTPS://s.example/x",
                "https://S.example/x#a", "https://s.example:99999/x", "ftp://s.example/x")) {
            m.add(with(GOOD, "status", obj("status_list", obj("uri", uri, "idx", 1))));
        }
        // Values of the wrong type in error messages, as `shown` in src/scope.ts writes them.
        m.addAll(List.of(
            with(GOOD, "v", null),
            with(GOOD, "v", list("0.1")),
            with(GOOD, "v", 0.1),
            with(GOOD, "actions", list(5, null, true, obj("a", 1), list("x"), 1.5)),
            with(GOOD, "counterparties", list(7, false))));
        // An integral number written with a fraction is an integer for JavaScript.
        m.add(with(GOOD, "nbf", (double) NOW, "limits", obj("currency", "EUR", "total", 100.0)));
        return m;
    }

    static final Map<String, Object> PARENT = mandatesAt(1);
    static final Map<String, Object> MONTHLY = with(GOOD, "limits", obj("currency", "EUR", "per_month", 900));

    @SuppressWarnings("unchecked")
    static Map<String, Object> mandatesAt(int i) {
        return (Map<String, Object>) mandates().get(i);
    }

    @SuppressWarnings("unchecked")
    static List<Object> pairs() {
        Map<String, Object> accounts = mandatesAt(2);
        Map<String, Object> withoutCounterparties = with(PARENT, "counterparties", null);
        return List.of(
            list(PARENT, with(PARENT, "id", "c-0000001", "delegation", obj("max_depth", 1))),
            list(PARENT, with(PARENT, "actions", list("payments.*"))),
            list(PARENT, with(PARENT, "counterparties", list("sub.acquaviva.example", "*.x.example"))),
            list(PARENT, withoutCounterparties),
            list(PARENT, with(PARENT, "limits", obj("currency", "USD", "per_operation", 200))),
            list(PARENT, with(PARENT, "nbf", NOW - 1, "exp", NOW + 7200, "delegation", obj("max_depth", 2))),
            list(accounts, with(accounts, "accounts", list(obj("iban", "IT60X0542811101000000123456", "name", "Other")))),
            list(accounts, with(accounts, "accounts", list(obj("iban", "DE89370400440532013000", "name", "x")))),
            list(accounts, GOOD),
            list(MONTHLY, with(MONTHLY, "limits", obj("currency", "EUR", "per_month", 900, "per_day", 10))),
            list(MONTHLY, with(MONTHLY, "limits", obj("currency", "EUR", "per_month", 901))),
            list(MONTHLY, with(MONTHLY, "limits", obj("currency", "EUR", "per_day", 1))),
            list(MONTHLY, with(MONTHLY, "limits", obj("per_month", 900))));
    }

    static final List<Object> ARGS = list(null, obj(), list(), obj("payee", PAYEE, "amount_cents", 1234, "note", "€ \ud83d\ude00 \n"),
        obj("b", list(1.5, 1e21, -0.0, true, null), "a", obj("z", 1, "é", 2, "\ud83d\ude00", 3)), "text", 0,
        list(Math.pow(2, 60), 1e20, 0.1 + 0.2, 5e-324, 123456789.125, -1e-7));

    @SuppressWarnings("unchecked")
    @Test
    void sameRulesAndHashesAsTypeScript() throws Exception {
        List<Object> mandates = mandates();
        List<Object> chains = list(
            obj("root", obj("transaction_data", "td", "presentation", "p"), "delegations", list()),
            obj("root", obj("transaction_data", "td", "presentation", "p", "mandate", GOOD, "presentations", list("a", "b")), "delegations", list("x.y.z")));
        Map<String, Object> ts = (Map<String, Object>) bridge("crosscheck", obj("mandates", mandates, "pairs", pairs(), "chains", chains, "args", ARGS));
        List<Object> validate = new ArrayList<>(), hashes = new ArrayList<>(), attenuation = new ArrayList<>(), chainHash = new ArrayList<>(), args = new ArrayList<>();
        for (Object m : mandates) {
            validate.add(Scope.validateMandate(m));
            hashes.add(Encoding.mandateHash((Map<String, Object>) m));
        }
        for (Object p : pairs()) attenuation.add(Scope.attenuationViolations((Map<String, Object>) ((List<?>) p).get(0), (Map<String, Object>) ((List<?>) p).get(1)));
        for (Object c : chains) chainHash.add(Chain.fromJson((Map<String, Object>) c).hash());
        for (Object a : ARGS) args.add(Plenipo.argsHash(a));
        List<?> tsValidate = (List<?>) ts.get("validate");
        for (int i = 0; i < mandates.size(); i++) assertEquals(tsValidate.get(i), validate.get(i), "mandate " + i + ": " + Json.write(mandates.get(i)));
        assertEquals(ts.get("mandateHash"), hashes);
        assertEquals(ts.get("attenuation"), attenuation);
        assertEquals(ts.get("chainHash"), chainHash);
        assertEquals(ts.get("argsHash"), args);
        assertEquals(5 + 14, validate.stream().filter(e -> ((List<?>) e).isEmpty()).count(), "the corpus has good mandates as well as bad ones");
    }

    static final List<Object> AMOUNTS = list(obj("value", 1000, "currency", "EUR"), obj("value", 1000.0, "currency", "EUR"), obj("value", 0, "currency", "JPY"),
        obj("value", (1L << 53) - 1, "currency", "KWD"), obj("value", (double) (1L << 53), "currency", "EUR"), obj("value", -1, "currency", "EUR"),
        obj("value", 50.5, "currency", "EUR"), obj("value", "1000", "currency", "EUR"), obj("value", true, "currency", "EUR"),
        obj("value", null, "currency", "EUR"), obj("value", 1000, "currency", "eur"), obj("value", 1000, "currency", "EURO"),
        obj("value", 1000), obj("currency", "EUR"), obj(), obj("value", 1000, "currency", "EUR", "unit", "major"),
        obj("value", 1000, "currency", "EUR", "scale", 2, "unit", "minor"));

    @SuppressWarnings("unchecked")
    @Test
    void sameAmountRuleAsTypeScript() throws Exception {
        Map<String, Object> ts = (Map<String, Object>) bridge("crosscheck", obj("mandates", list(), "pairs", list(), "chains", list(), "amounts", AMOUNTS));
        List<Object> mine = new ArrayList<>();
        for (Object a : AMOUNTS) mine.add(Scope.amountProblems((Map<?, ?>) a));
        assertEquals(ts.get("amounts"), mine);
        assertEquals(4, mine.stream().filter(e -> ((List<?>) e).isEmpty()).count());
    }

    @SuppressWarnings("unchecked")
    @Test
    void loneSurrogateAsTypeScript() throws Exception {
        Map<String, Object> m = with(GOOD, "purpose", "Pay \ud83d");
        Map<String, Object> ts = (Map<String, Object>) bridge("crosscheck", obj("mandates", list(m), "pairs", list(), "chains", list()));
        assertEquals(List.of(), Scope.validateMandate(m));
        assertEquals(List.of(List.of()), ts.get("validate"));
        assertEquals(list((Object) null), ts.get("mandateHash"));
        assertThrows(IllegalArgumentException.class, () -> Encoding.mandateHash(m));
    }

    // A root approved by the TypeScript test wallet, for an agent key held in Java.

    record Approved(Signer key, Chain chain, Object trusted, Map<String, Object> confirmation) {}

    @SuppressWarnings("unchecked")
    static Approved approve(Signer key, Map<String, Object> mandate, Map<String, Object> confirm) throws Exception {
        Map<String, Object> in = obj("agentJwk", key.publicJwk(), "mandate", mandate);
        if (confirm != null) in.put("confirm", confirm);
        Map<String, Object> out = (Map<String, Object>) bridge("root", in);
        return new Approved(key, Chain.fromJson((Map<String, Object>) out.get("chain")), out.get("trusted"), (Map<String, Object>) out.get("confirmation"));
    }

    static Approved approved(Signer key) throws Exception {
        return approve(key, obj("actions", list("payments.transfer", "accounts.read"), "counterparties", list(PAYEE, "lumen-energia.example"),
            "limits", obj("currency", "EUR", "per_operation", 15000, "total", 30000), "ttlSeconds", 86400, "maxDepth", 2), null);
    }

    static Map<String, Object> childOf(Map<String, Object> parent, Map<String, Object> jwk, Integer maxDepth) {
        Mandates.Builder b = Mandates.builder(jwk, List.of("accounts.read")).counterparties(List.of(PAYEE))
            .limits(obj("currency", "EUR", "per_operation", 0, "total", 0))
            .nbf(((Number) parent.get("nbf")).longValue()).exp(((Number) parent.get("exp")).longValue());
        if (maxDepth != null) b.maxDepth(maxDepth);
        return b.build();
    }

    static Map<String, Object> eur(long cents) {
        return obj("value", cents, "currency", "EUR");
    }

    static Map<String, Object> bill(long cents, String ref) {
        return obj("payee", PAYEE, "amount_cents", cents, "reference", ref);
    }

    static Invocation pay(Agent agent, long cents, String idem, Object args, String aud, Map<String, Object> confirmation) {
        InvocationRequest r = InvocationRequest.of(aud, "payments.transfer").counterparty(PAYEE).amount(cents, "EUR")
            .args(args == null ? bill(cents, "water") : args).idempotencyKey(idem);
        if (confirmation != null) r.confirmation(confirmation);
        return agent.invoke(r);
    }

    static Invocation pay(Agent agent, long cents) {
        return pay(agent, cents, null, null, AUD, null);
    }

    static Map<String, Object> http(Invocation inv, Map<String, Object> expected) {
        Map<String, Object> c = obj("headers", inv.httpHeaders());
        if (expected != null) c.put("expected", expected);
        return c;
    }

    static Object verify(Approved a, boolean idempotency, Object... calls) throws Exception {
        return bridge("verify", obj("trusted", a.trusted(), "aud", AUD, "idempotency", idempotency, "calls", list(calls)));
    }

    static Map<String, Object> allow() {
        return obj("decision", "ALLOW");
    }

    static Map<String, Object> deny(String code) {
        return obj("decision", "DENY", "code", code);
    }

    static Map<String, Object> deny(String code, long at) {
        return obj("decision", "DENY", "code", code, "at", at);
    }

    @SuppressWarnings("unchecked")
    Object act(Approved a, Chain chain, AgentKey key) throws Exception {
        return bridge("act", obj("trusted", a.trusted(), "chain", chain.toJson(), "privateJwk", privateJwk(key), "mandateId", chain.leaf().get("id"),
            "aud", AUD, "action", "accounts.read", "counterparty", PAYEE, "amount", eur(0)));
    }

    @Test
    void delegationsSignedInJavaAreAccepted() throws Exception {
        for (Signer signer : List.of(AgentKey.generate(), T.kms())) {
            Approved a = approved(signer);
            AgentKey sub = AgentKey.generate();
            Chain chain = Plenipo.delegate(signer, a.chain(), childOf(a.chain().leaf(), sub.publicJwk(), null));
            assertEquals(allow(), act(a, chain, sub));
            Agent subAgent = new Agent(sub, chain);
            assertEquals(list(allow(), deny("ACTION_NOT_PERMITTED", 1)), verify(a, false,
                http(subAgent.invoke(InvocationRequest.of(AUD, "accounts.read").counterparty(PAYEE).amount(0, "EUR")), null),
                http(pay(subAgent, 100), null)));
        }
    }

    @Test
    void twoHopsAndAForgedDelegation() throws Exception {
        AgentKey key = AgentKey.generate(), b = AgentKey.generate(), c = AgentKey.generate();
        Approved a = approved(key);
        Chain sub = Plenipo.delegate(key, a.chain(), childOf(a.chain().leaf(), b.publicJwk(), 1));
        Chain subsub = Plenipo.delegate(b, sub, childOf(sub.leaf(), c.publicJwk(), null));
        assertEquals(allow(), act(a, subsub, c));
        AgentKey stranger = AgentKey.generate();
        Map<String, Object> parent = a.chain().leaf();
        String forged = Keys.signJwt(stranger, obj("alg", "ES256", "typ", Plenipo.DELEGATION_TYP),
            obj("mandate", childOf(parent, c.publicJwk(), null), "parent_id", parent.get("id"), "parent_hash", Encoding.mandateHash(parent), "iat", NOW));
        @SuppressWarnings("unchecked")
        Map<String, Object> d = (Map<String, Object>) act(a, a.chain().extend(forged), c);
        assertEquals("DELEGATION_SIGNATURE_INVALID", d.get("code"));
    }

    @Test
    void invocationsSignedInJavaOverHttp() throws Exception {
        for (Signer signer : List.of(AgentKey.generate(), T.kms())) {
            Approved a = approved(signer);
            Agent agent = new Agent(signer, a.chain());
            Invocation read = agent.invoke(InvocationRequest.of(AUD, "accounts.read").args(obj()));
            Map<String, Object> noMoney = obj("action", "accounts.read", "counterparty", null, "amount", null, "args", obj());
            assertEquals(list(allow(), deny("REPLAY"), allow(), deny("LIMIT_PER_OPERATION", 0), deny("COUNTERPARTY_NOT_PERMITTED", 0),
                    deny("AUDIENCE_MISMATCH"), deny("INVOCATION_MISMATCH")),
                verify(a, false,
                    http(read, noMoney),
                    http(read, noMoney),
                    http(pay(agent, 1234), obj("action", "payments.transfer", "counterparty", PAYEE, "amount", eur(1234), "args", bill(1234, "water"))),
                    http(pay(agent, 18000), null),
                    http(agent.invoke(InvocationRequest.of(AUD, "payments.transfer").counterparty("evil.example").amount(100, "EUR")), null),
                    http(pay(agent, 100, null, null, "https://other-bank.example", null), null),
                    http(pay(agent, 100), obj("args", bill(100, "a different reference")))));
        }
    }

    @Test
    void idempotencyKeys() throws Exception {
        Approved a = approved(AgentKey.generate());
        Agent agent = new Agent(a.key(), a.chain());
        String idem = Plenipo.newIdempotencyKey();
        assertEquals(list(allow(), deny("ALREADY_EXECUTED"), deny("IDEMPOTENCY_CONFLICT"), allow()), verify(a, true,
            http(pay(agent, 500, idem, null, AUD, null), null),
            http(pay(agent, 500, idem, null, AUD, null), null),
            http(pay(agent, 700, idem, bill(700, "water"), AUD, null), null),
            http(pay(agent, 500, Plenipo.newIdempotencyKey(), null, AUD, null), null)));
    }

    @Test
    void walletConfirmationAboveTheThreshold() throws Exception {
        Approved a = approve(AgentKey.generate(), obj("actions", list("payments.transfer"), "counterparties", list(PAYEE),
            "limits", obj("currency", "EUR", "per_operation", 15000, "confirm_above", 5000), "ttlSeconds", 3600),
            obj("action", "payments.transfer", "counterparty", PAYEE, "amount", eur(8000)));
        Agent agent = new Agent(a.key(), a.chain());
        assertEquals(list(deny("CONFIRMATION_REQUIRED"), allow(), allow()), verify(a, false,
            http(pay(agent, 8000), null),
            http(pay(agent, 8000, null, null, AUD, a.confirmation()), null),
            http(pay(agent, 4000), null)));
    }

    @SuppressWarnings("unchecked")
    @Test
    void mcpBindingWithGuardTool() throws Exception {
        Approved a = approved(AgentKey.generate());
        Agent agent = new Agent(a.key(), a.chain());
        String idem = Plenipo.newIdempotencyKey();
        List<Object> calls = list(
            obj("args", bill(1234, "water"), "meta", pay(agent, 1234, idem, null, "bank-mcp", null).mcpMeta()),
            obj("args", bill(1234, "water"), "meta", pay(agent, 1234, idem, null, "bank-mcp", null).mcpMeta()),
            obj("args", bill(18000, "water"), "meta", pay(agent, 18000, Plenipo.newIdempotencyKey(), null, "bank-mcp", null).mcpMeta()),
            obj("args", bill(999, "water"), "meta", pay(agent, 100, Plenipo.newIdempotencyKey(), bill(999, "water"), "bank-mcp", null).mcpMeta()));
        Map<String, Object> r = (Map<String, Object>) bridge("mcp", obj("trusted", a.trusted(), "aud", "bank-mcp",
            "tool", obj("action", "payments.transfer", "money", true), "calls", calls));
        List<Map<String, Object>> results = (List<Map<String, Object>>) r.get("results");
        assertEquals(1L, r.get("executed"));
        String first = (String) ((Map<?, ?>) ((List<?>) results.get(0).get("content")).get(0)).get("text");
        String retry = (String) ((Map<?, ?>) ((List<?>) results.get(1).get("content")).get(0)).get("text");
        assertEquals("done 1", first);
        assertEquals("done 1", retry);
        assertEquals(Boolean.TRUE, ((Map<?, ?>) results.get(1).get("_meta")).get("plenipo/replay"));
        assertEquals("LIMIT_PER_OPERATION", ((Map<?, ?>) ((Map<?, ?>) results.get(2).get("structuredContent")).get("plenipo")).get("code"));
        assertEquals("INVOCATION_MISMATCH", ((Map<?, ?>) ((Map<?, ?>) results.get(3).get("structuredContent")).get("plenipo")).get("code"));
        assertNull(results.get(0).get("isError"));
    }
}
