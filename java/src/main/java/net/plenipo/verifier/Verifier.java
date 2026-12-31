package net.plenipo.verifier;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import net.plenipo.Chain;
import net.plenipo.DecodedJwt;
import net.plenipo.Encoding;
import net.plenipo.Plenipo;
import net.plenipo.Scope;

/**
 * The verifier of a relying party (docs/spec.md section 6): decides whether the agent at the end of a mandate chain may
 * make this call. The checks, their order and their codes are those of verifyAuthorization in the TypeScript library,
 * which stays the reference; both are held to the same test vectors by the conformance runner.
 *
 * <p>Not yet in this version: PID providers trusted through an X.509 chain (only by explicit key), certificate
 * revocation, strict mode, status list caching, TS12 e-mandate roots, mandates on behalf of a legal person and Delegate
 * SD-JWT links. A root or a chain that needs one of them is refused.
 */
public final class Verifier {
    /** The ledger unit in which {@code limits.max_operations} counts payments, so it never meets a spending total. */
    public static final String OPERATIONS_UNIT = "XXX";
    /** Longest validity of a wallet confirmation (section 6.2). */
    public static final long MAX_CONFIRMATION_SECONDS = 600;
    private static final List<String> JWS_DELEGATION_MEMBERS = List.of("mandate", "parent_id", "parent_hash", "iat");

    private Verifier() {}

    /**
     * Verifies a chain ({@code { root, delegations }}) and an invocation, and decides. Never throws for an authorisation
     * failure: it returns DENY with a code, and INTERNAL for an unexpected error.
     */
    public static Decision verifyAuthorization(Map<String, Object> chain, String invocation, VerifyOptions o) {
        try {
            return run(chain, invocation, o);
        } catch (Deny d) {
            return Decision.deny(d, d instanceof DenyAfterInvocation ? ((DenyAfterInvocation) d).invocation : null);
        } catch (RuntimeException e) {
            return new Decision("DENY", "INTERNAL", "the request could not be processed", null, String.valueOf(e), null, null, null, null, null, null, null, null, null, null);
        }
    }

    /** A refusal after the invocation was verified, which carries its payload. */
    private static final class DenyAfterInvocation extends Deny {
        private static final long serialVersionUID = 1L;
        final transient Map<String, Object> invocation;

        DenyAfterInvocation(Deny d, Map<String, Object> invocation) {
            super(d.code, d.getMessage(), d.at, d.detail);
            this.invocation = invocation;
        }
    }

    @SuppressWarnings("unchecked")
    private static Decision run(Map<String, Object> chain, String invocation, VerifyOptions o) throws Deny {
        if (o == null || o.nonces == null) throw new Deny("CONFIGURATION", "a nonce store is required to prevent replay");
        if (o.requireIdempotency && o.idempotency == null) throw new Deny("CONFIGURATION", "requireIdempotency needs an idempotency store");
        long now = o.now != null ? o.now : Instant.now().getEpochSecond();
        long skew = o.skewSeconds;
        Long retention = o.nonces.retentionSeconds();
        if (retention != null && retention < o.maxInvocationAgeSeconds + skew) throw new Deny("CONFIGURATION", "the nonce store forgets nonces before invocations expire");

        if (chain == null || !(chain.get("delegations") instanceof List)) throw new Deny("MALFORMED", "chain must have root and delegations");
        List<Object> delegations = (List<Object>) chain.get("delegations");
        if (delegations.size() > Scope.MAX_DEPTH) throw new Deny("MALFORMED", "chain longer than " + Scope.MAX_DEPTH + " delegations");
        if (invocation == null) throw new Deny("MALFORMED", "invocation must be a compact JWS");

        // 1. Root
        Root.Result root;
        try {
            root = Root.verify(chain.get("root"), o, now, o.checkPidStatus);
        } catch (Deny d) {
            throw new Deny(d.code, d.getMessage(), 0, d.detail);
        }
        if (o.acceptedRootAudiences != null && !o.acceptedRootAudiences.contains(root.kbAud())) {
            throw new Deny("ROOT_INVALID", "the root was obtained by a platform this service does not accept", 0);
        }
        List<String> rootProblems = Scope.validateMandate(root.mandate(), o.maxLifetimeSeconds);
        if (!rootProblems.isEmpty()) {
            String code = rootProblems.stream().anyMatch(p -> p.contains("lifetime")) ? "LIFETIME_POLICY" : "MALFORMED";
            throw new Deny(code, "root mandate: " + String.join("; ", rootProblems), 0);
        }
        if (root.pidExp() != null && num(root.mandate().get("exp")) > root.pidExp()) {
            throw new Deny("LIFETIME_POLICY", "root mandate outlives the PID that authorised it", 0);
        }
        for (String claim : o.requiredPrincipalClaims) {
            if (root.principal().get(claim) == null) throw new Deny("ROOT_INVALID", "the wallet did not disclose " + claim, 0);
        }
        Object ref = root.mandate().get("catalog");
        if (ref instanceof Map) {
            Map<?, ?> r = (Map<?, ?>) ref;
            Catalogs.Loaded held = null;
            for (Catalogs.Loaded c : o.catalogs) if (c.uri().equals(r.get("uri")) && c.hash().equals(r.get("hash"))) held = c;
            if (held == null) throw new Deny("CATALOG_UNKNOWN", "the root mandate names a catalog version this service does not hold (" + r.get("uri") + ")", 0);
            Object exp = held.payload().get("exp");
            if (exp != null && now >= num(exp)) throw new Deny("CATALOG_UNKNOWN", "catalog version " + held.version() + " of " + r.get("uri") + " has expired", 0);
            String profile = (String) r.get("profile");
            if (Catalogs.findProfile(held, profile) == null) throw new Deny("CATALOG_UNKNOWN", "catalog " + r.get("uri") + " has no profile " + profile, 0);
            List<String> outside = Catalogs.profileViolations(root.mandate(), held, profile);
            if (!outside.isEmpty()) throw new Deny("PROFILE_EXCEEDED", "the root mandate goes beyond profile " + profile + ": " + String.join("; ", outside), 0);
        } else if (o.requireCatalog) {
            throw new Deny("CATALOG_UNKNOWN", "this service accepts only mandates built under one of its catalog profiles", 0);
        }
        List<Map<String, Object>> mandates = new ArrayList<>();
        mandates.add(root.mandate());

        // 2. Delegations
        for (int i = 0; i < delegations.size(); i++) {
            int depth = i + 1;
            Map<String, Object> parent = mandates.get(i);
            Object token = delegations.get(i);
            if (!(token instanceof String) || ((String) token).contains("~")) {
                throw new Deny("MALFORMED", "delegation " + depth + " is a Delegate SD-JWT, which this verifier does not accept", depth);
            }
            Map<String, Object> payload = verifyJws((String) token, ((Map<?, ?>) parent.get("agent")).get("jwk"), Plenipo.DELEGATION_TYP);
            if (payload == null) throw new Deny("DELEGATION_SIGNATURE_INVALID", "delegation " + depth + " is not signed by the parent agent", depth);
            List<String> extra = new ArrayList<>();
            for (String k : payload.keySet()) if (!JWS_DELEGATION_MEMBERS.contains(k)) extra.add(k);
            if (!extra.isEmpty()) throw new Deny("MALFORMED", "delegation " + depth + ": unknown member " + String.join(", ", extra), depth);
            if (!Objects.equals(payload.get("parent_id"), parent.get("id")) || !Objects.equals(payload.get("parent_hash"), Encoding.mandateHash(parent))) {
                throw new Deny("DELEGATION_PARENT_MISMATCH", "delegation " + depth + " does not refer to its parent mandate", depth);
            }
            Object childObj = payload.get("mandate");
            if (childObj instanceof Map && ((Map<?, ?>) childObj).containsKey("principal")) {
                throw new Deny("ATTENUATION_VIOLATION", "delegation " + depth + " may not set a principal", depth);
            }
            if (childObj instanceof Map && ((Map<?, ?>) childObj).containsKey("catalog")) {
                throw new Deny("ATTENUATION_VIOLATION", "delegation " + depth + " may not name a catalog", depth);
            }
            List<String> problems = Scope.validateMandate(childObj, o.maxLifetimeSeconds);
            if (!problems.isEmpty()) throw new Deny("MALFORMED", "mandate " + depth + ": " + String.join("; ", problems), depth);
            Map<String, Object> child = (Map<String, Object>) childObj;
            if (Scope.maxDepth(parent) < 1) throw new Deny("DELEGATION_NOT_ALLOWED", "mandate " + (depth - 1) + " does not allow sub-delegation", depth);
            List<String> violations = Scope.attenuationViolations(parent, child);
            if (!violations.isEmpty()) throw new Deny("ATTENUATION_VIOLATION", "delegation " + depth + ": " + String.join("; ", violations), depth);
            mandates.add(child);
        }

        // 3. Time: skew on nbf, never on exp.
        for (int i = 0; i < mandates.size(); i++) {
            if (now + skew < num(mandates.get(i).get("nbf"))) throw new Deny("NOT_YET_VALID", "mandate " + i + " is not valid yet", i);
            if (now >= num(mandates.get(i).get("exp"))) throw new Deny("EXPIRED", "mandate " + i + " has expired", i);
        }

        // 4. Local revocation; status lists come after the invocation and scope checks.
        for (int i = 0; i < mandates.size(); i++) {
            Map<String, Object> m = mandates.get(i);
            if (o.revocation != null && o.revocation.isRevoked((String) m.get("id"))) throw new Deny("REVOKED", "mandate " + i + " (" + m.get("id") + ") has been revoked", i);
            if (m.get("status") != null && o.mandateStatusIssuers.isEmpty()) {
                throw new Deny("CONFIGURATION", "mandate " + i + " has a status list and mandateStatusIssuers is not configured", i);
            }
        }

        // 5. Invocation: signature, strict shape, binding to this relying party and call.
        Map<String, Object> leaf = mandates.get(mandates.size() - 1);
        Map<String, Object> inv = verifyJws(invocation, ((Map<?, ?>) leaf.get("agent")).get("jwk"), Plenipo.INVOCATION_TYP);
        if (inv == null) throw new Deny("INVOCATION_SIGNATURE_INVALID", "invocation is not signed by the leaf agent");
        List<String> shape = Scope.validateInvocationPayload(inv);
        if (!shape.isEmpty()) throw new Deny("MALFORMED", "invocation: " + String.join("; ", shape));
        if (!Objects.equals(inv.get("mandate"), leaf.get("id"))) throw new Deny("INVOCATION_MANDATE_MISMATCH", "invocation refers to a different mandate");
        String chainHash;
        try {
            chainHash = Chain.fromJson(chain).hash();
        } catch (IllegalArgumentException e) {
            throw new Deny("INVOCATION_MANDATE_MISMATCH", "invocation was not signed for this mandate chain");
        }
        if (!(inv.get("chain_hash") instanceof String) || !inv.get("chain_hash").equals(chainHash)) {
            throw new Deny("INVOCATION_MANDATE_MISMATCH", "invocation was not signed for this mandate chain");
        }
        if (!Objects.equals(inv.get("aud"), o.audience)) throw new Deny("AUDIENCE_MISMATCH", "invocation is for " + inv.get("aud") + ", not " + o.audience);
        long iat = num(inv.get("iat"));
        if (iat > now + skew || now - iat > o.maxInvocationAgeSeconds) throw new Deny("INVOCATION_STALE", "invocation is too old or from the future");
        try {
            return afterInvocation(o, now, skew, root, mandates, leaf, inv);
        } catch (Deny d) {
            throw new DenyAfterInvocation(d, inv);
        }
    }

    @SuppressWarnings("unchecked")
    private static Decision afterInvocation(VerifyOptions o, long now, long skew, Root.Result root, List<Map<String, Object>> mandates,
                                            Map<String, Object> leaf, Map<String, Object> inv) throws Deny {
        Expected ex = o.expected;
        Object invCounterparty = inv.get("counterparty");
        Map<String, Object> invAmount = (Map<String, Object>) inv.get("amount");
        if (ex != null) {
            if (ex.action != Expected.UNSET && !Objects.equals(inv.get("action"), ex.action)) {
                throw new Deny("INVOCATION_MISMATCH", "invocation is for " + inv.get("action") + ", the call performs " + ex.action);
            }
            if (ex.counterparty == null) {
                if (inv.containsKey("counterparty")) throw new Deny("INVOCATION_MISMATCH", "invocation declares a counterparty the call does not have");
            } else if (ex.counterparty != Expected.UNSET && !Objects.equals(invCounterparty, ex.counterparty)) {
                throw new Deny("INVOCATION_MISMATCH", "invocation counterparty does not match the call");
            }
            if (ex.amount == null) {
                if (inv.containsKey("amount")) throw new Deny("INVOCATION_MISMATCH", "invocation declares an amount the call does not move");
            } else if (ex.amount != Expected.UNSET) {
                Map<?, ?> ea = (Map<?, ?>) ex.amount;
                if (invAmount == null || !sameNumber(invAmount.get("value"), ea.get("value")) || !Objects.equals(invAmount.get("currency"), ea.get("currency"))) {
                    throw new Deny("INVOCATION_MISMATCH", "invocation amount does not match the call");
                }
            }
            if (ex.args != Expected.UNSET && !Objects.equals(inv.get("args_hash"), Plenipo.argsHash(ex.args))) {
                throw new Deny("INVOCATION_MISMATCH", "invocation does not match the call arguments");
            }
        }

        // 6. Scope on every mandate of the chain.
        boolean noMoney = ex != null && ex.amount == null;
        boolean noCounterparty = ex != null && ex.counterparty == null && noMoney;
        boolean needsLedger = false;
        String action = (String) inv.get("action");
        for (int i = 0; i < mandates.size(); i++) {
            Map<String, Object> m = mandates.get(i);
            if (!Scope.anyActionCovers((List<?>) m.get("actions"), action)) throw new Deny("ACTION_NOT_PERMITTED", "action " + action + " is outside mandate " + i, i);
            if (m.get("counterparties") != null && !noCounterparty) {
                if (ex != null && ex.counterparty == null) {
                    throw new Deny("COUNTERPARTY_NOT_PERMITTED", "mandate " + i + " restricts counterparties and the call may move money without one", i);
                }
                if (!(invCounterparty instanceof String) || ((String) invCounterparty).isEmpty()
                        || !Scope.counterpartyAllowed((List<?>) m.get("counterparties"), (String) invCounterparty)) {
                    throw new Deny("COUNTERPARTY_NOT_PERMITTED", "counterparty " + invCounterparty + " is outside mandate " + i, i);
                }
            }
            Map<String, Object> limits = (Map<String, Object>) m.get("limits");
            if (limits != null && !noMoney) {
                if (invAmount == null) throw new Deny("LIMIT_PER_OPERATION", "mandate " + i + " has spending limits and the invocation declares no amount", i);
                if (!Objects.equals(invAmount.get("currency"), limits.get("currency"))) {
                    throw new Deny("CURRENCY_MISMATCH", "invocation currency " + invAmount.get("currency") + " differs from mandate " + i, i);
                }
                if (limits.get("per_operation") != null && num(invAmount.get("value")) > num(limits.get("per_operation"))) {
                    throw new Deny("LIMIT_PER_OPERATION", "amount " + invAmount.get("value") + " exceeds " + limits.get("per_operation") + " on mandate " + i, i);
                }
                if (limits.get("total") != null || Scope.PERIOD_LIMITS.stream().anyMatch(k -> limits.get(k) != null)) needsLedger = true;
            }
        }
        if (needsLedger && o.ledger == null) throw new Deny("CONFIGURATION", "the chain has a total or a limit per period and no ledger is configured");
        boolean countsOperations = !noMoney && mandates.stream().anyMatch(m -> m.get("limits") instanceof Map && ((Map<?, ?>) m.get("limits")).get("max_operations") != null);
        if (countsOperations && o.ledger == null) throw new Deny("CONFIGURATION", "the chain counts payments and no ledger is configured");

        // 6b. Payee accounts.
        Map<String, Object> payeeAccount = null;
        if (!noMoney && mandates.stream().anyMatch(m -> m.get("accounts") != null)) {
            String iban = ex != null && ex.account instanceof String ? Scope.normalizeIban(ex.account) : null;
            if (iban == null) throw new Deny("COUNTERPARTY_NOT_PERMITTED", "a mandate restricts payee accounts and the service did not name a valid account it pays");
            for (int i = 0; i < mandates.size(); i++) {
                List<?> listed = (List<?>) mandates.get(i).get("accounts");
                if (listed == null) continue;
                Map<String, Object> found = null;
                for (Object a : listed) if (iban.equals(((Map<?, ?>) a).get("iban"))) found = (Map<String, Object>) a;
                if (found == null) throw new Deny("COUNTERPARTY_NOT_PERMITTED", "the account the service pays is outside mandate " + i, i);
                payeeAccount = found;
            }
        }

        // 6c. Wallet confirmation above the lowest confirm_above of the chain.
        Long confirmAbove = null;
        for (Map<String, Object> m : mandates) {
            Map<?, ?> l = (Map<?, ?>) m.get("limits");
            if (l != null && l.get("confirm_above") != null && (confirmAbove == null || num(l.get("confirm_above")) < confirmAbove)) confirmAbove = num(l.get("confirm_above"));
        }
        String confirmationKey = null;
        boolean aboveThreshold = !noMoney && confirmAbove != null && invAmount != null && num(invAmount.get("value")) > confirmAbove;
        // An action a held catalog marks confirm: "always" needs a confirmation on every call, under any root.
        boolean alwaysConfirm = Catalogs.alwaysConfirmed(o.catalogs, inv.get("action"));
        if (aboveThreshold || alwaysConfirm) {
            Long r = o.nonces.retentionSeconds();
            if (r != null && r < MAX_CONFIRMATION_SECONDS + skew) throw new Deny("CONFIGURATION", "the nonce store forgets used confirmations before they expire");
            if (o.confirmation == null) {
                throw new Deny("CONFIRMATION_REQUIRED", aboveThreshold
                    ? "amount " + invAmount.get("value") + " is above the confirmation threshold " + confirmAbove
                        + " (minor units of " + invAmount.get("currency") + "): it needs a confirmation from the wallet"
                    : "action " + inv.get("action") + " always needs a confirmation from the wallet at this service");
            }
            boolean payment = !noMoney && invAmount != null;
            Map<String, Object> account = payeeAccount;
            if (!payment && ex != null && ex.account instanceof String) {
                String iban = Scope.normalizeIban(ex.account);
                if (iban == null) throw new Deny("CONFIGURATION", "the service named an account that is not a valid IBAN");
                account = Map.of("iban", iban);
            }
            confirmationKey = verifyConfirmation(o.confirmation, o, now, root, leaf, inv, payment, account);
        }

        boolean movesMoney = !noMoney && ((ex != null && ex.amount != Expected.UNSET) || invAmount != null);
        if (o.requireIdempotency && movesMoney && !inv.containsKey("idem")) {
            throw new Deny("IDEMPOTENCY_REQUIRED", "this service requires an idempotency key on calls that move money");
        }

        // 8. Status lists: the PID, then every mandate that has one.
        if (root.pidStatus() != null) {
            Map<?, ?> sl = (Map<?, ?>) root.pidStatus().get("status_list");
            String origin = StatusLists.httpsOrigin(root.pidIssuer());
            int status;
            try {
                status = StatusLists.check((String) sl.get("uri"), num(sl.get("idx")), root.pidIssuer(), o.trustedIssuers,
                    origin == null ? List.of() : List.of(origin), o.statusFetcher, now);
            } catch (StatusLists.Unavailable e) {
                throw new Deny("STATUS_UNAVAILABLE", "PID status could not be verified", 0, e.getMessage());
            } catch (StatusLists.Untrusted e) {
                throw new Deny("STATUS_UNTRUSTED", "PID status could not be verified", 0, e.getMessage());
            }
            if (status != 0) throw new Deny("PID_REVOKED", "PID status is " + (status == 2 ? "suspended" : "revoked"), 0);
        }
        for (int i = 0; i < mandates.size(); i++) {
            Map<?, ?> st = (Map<?, ?>) mandates.get(i).get("status");
            if (st == null) continue;
            Map<?, ?> sl = (Map<?, ?>) st.get("status_list");
            String uri = (String) sl.get("uri");
            List<String> origins = o.mandateStatusOrigins;
            if (origins == null) {
                origins = new ArrayList<>();
                for (Map<String, Object> t : o.mandateStatusIssuers) {
                    String og = t.get("iss") instanceof String ? StatusLists.httpsOrigin((String) t.get("iss")) : null;
                    if (og != null) origins.add(og);
                }
            }
            String signer = StatusLists.httpsOrigin(uri);
            int status;
            try {
                status = StatusLists.check(uri, num(sl.get("idx")), signer == null ? "" : signer, o.mandateStatusIssuers, origins, o.statusFetcher, now);
            } catch (StatusLists.Unavailable e) {
                throw new Deny("STATUS_UNAVAILABLE", "status of mandate " + i + " could not be verified", i, e.getMessage());
            } catch (StatusLists.Untrusted e) {
                throw new Deny("STATUS_UNTRUSTED", "status of mandate " + i + " could not be verified", i, e.getMessage());
            }
            if (status != 0) throw new Deny("REVOKED", "mandate " + i + " is " + (status == 2 ? "suspended" : "revoked") + " in its status list", i);
        }

        // 9. Idempotency: after every check that can refuse the call, before the reservation.
        boolean[] nonceConsumed = {false};
        String nonce = (String) inv.get("nonce");
        Runnable0 consumeNonce = () -> {
            if (!o.nonces.consume(nonce)) throw new Deny("REPLAY", "invocation nonce was already used or was not issued");
            nonceConsumed[0] = true;
        };
        Decision.Attempt idem = null;
        if (inv.containsKey("idem")) {
            if (o.idempotency == null) throw new Deny("CONFIGURATION", "the invocation carries an idempotency key and this service keeps no idempotency store");
            idem = claimIdempotencyKey(o.idempotency, idempotencyScope(o.audience, (String) inv.get("chain_hash"), (String) inv.get("idem")),
                requestFingerprint(inv), o.ledger, consumeNonce);
        }

        String reservation = null, operationReservation = null;
        Decision.Attempt dup = null, sim = null;
        try {
            if (o.duplicates != null && movesMoney) {
                String fp = requestFingerprint(inv);
                dup = claimDuplicate(o.duplicates, duplicateScope(Encoding.mandateHash(mandates.get(0)), fp), fp, o.ledger, consumeNonce);
            }
            // 9c. Similar payments: same payee, account and amount within the window, any arguments, ask the person.
            if (o.similarPayments != null && movesMoney && invAmount != null) {
                String account = payeeAccount != null ? (String) payeeAccount.get("iban") : ex != null && ex.account instanceof String ? Scope.normalizeIban(ex.account) : null;
                String key = similarPaymentScope(Encoding.mandateHash(mandates.get(0)), (String) inv.get("action"), (String) inv.get("counterparty"), account, invAmount);
                sim = claimSimilar(o.similarPayments, key, o.ledger);
                if (sim == null && confirmationKey == null) {
                    Long r = o.nonces.retentionSeconds();
                    if (r != null && r < MAX_CONFIRMATION_SECONDS + skew) throw new Deny("CONFIGURATION", "the nonce store forgets used confirmations before they expire");
                    if (o.confirmation == null) {
                        throw new Deny("CONFIRMATION_REQUIRED", "a payment to the same payee and account for the same amount ran under this mandate within the window: it needs a confirmation from the wallet");
                    }
                    confirmationKey = verifyConfirmation(o.confirmation, o, now, root, leaf, inv, true, payeeAccount);
                }
            }
            // 10. One atomic reservation against every total and every limit per period of the chain.
            if (needsLedger && invAmount != null) {
                List<LedgerEntry> totals = new ArrayList<>();
                List<LedgerEntry> periods = new ArrayList<>();
                for (Map<String, Object> m : mandates) {
                    Map<?, ?> l = (Map<?, ?>) m.get("limits");
                    totals.add(new LedgerEntry(Encoding.mandateHash(m), l != null && l.get("total") != null ? num(l.get("total")) : null));
                    if (l == null) continue;
                    for (String k : Scope.PERIOD_LIMITS) if (l.get(k) != null) periods.add(new LedgerEntry(Scope.periodLedgerKey(m, k, now), num(l.get(k))));
                }
                List<LedgerEntry> all = new ArrayList<>(totals);
                all.addAll(periods);
                String currency = (String) invAmount.get("currency");
                long value = num(invAmount.get("value"));
                String r = o.ledger.reserve(all, currency, value);
                if (r == null) {
                    if (!periods.isEmpty()) {
                        boolean overTotal = false;
                        for (LedgerEntry t : totals) if (t.total() != null && o.ledger.spent(t.key(), currency) + value > t.total()) overTotal = true;
                        if (!overTotal) throw new Deny("LIMIT_PERIOD", "amount " + value + " would exceed a limit per day, week or month in the chain");
                    }
                    throw new Deny("LIMIT_TOTAL", "amount " + value + " would exceed a total limit in the chain");
                }
                reservation = r;
                if (idem != null) o.idempotency.attach(idem.key(), idem.attempt(), r);
                if (dup != null) o.duplicates.attach(dup.key(), dup.attempt(), r);
                if (sim != null) o.similarPayments.attach(sim.key(), sim.attempt(), r);
            }
            // 10b. One operation against every count of payments, in a unit of its own.
            if (countsOperations) {
                List<LedgerEntry> entries = new ArrayList<>();
                for (Map<String, Object> m : mandates) {
                    Map<?, ?> l = (Map<?, ?>) m.get("limits");
                    entries.add(new LedgerEntry(Encoding.mandateHash(m) + "#operations", l != null && l.get("max_operations") != null ? num(l.get("max_operations")) : null));
                }
                String r = o.ledger.reserve(entries, OPERATIONS_UNIT, 1);
                if (r == null) throw new Deny("LIMIT_OPERATIONS", "the call would exceed the number of payments a mandate in the chain allows");
                operationReservation = r;
                if (reservation == null) {
                    if (idem != null) o.idempotency.attach(idem.key(), idem.attempt(), r);
                    if (dup != null) o.duplicates.attach(dup.key(), dup.attempt(), r);
                    if (sim != null) o.similarPayments.attach(sim.key(), sim.attempt(), r);
                }
            }
            // 11. Replay, last; then the confirmation is spent.
            if (!nonceConsumed[0]) consumeNonce.run();
            if (confirmationKey != null && !o.nonces.consume(confirmationKey)) throw new Deny("CONFIRMATION_INVALID", "this confirmation was already used");
        } catch (Deny | RuntimeException e) {
            if (reservation != null) safely(o.ledger::release, reservation);
            if (operationReservation != null) safely(o.ledger::release, operationReservation);
            if (idem != null) {
                Decision.Attempt a = idem;
                safely(x -> o.idempotency.finish(a.key(), a.attempt(), "not_executed", null), "");
            }
            if (dup != null) {
                Decision.Attempt a = dup;
                safely(x -> o.duplicates.finish(a.key(), a.attempt(), "not_executed", null), "");
            }
            if (sim != null) {
                Decision.Attempt a = sim;
                safely(x -> o.similarPayments.finish(a.key(), a.attempt(), "not_executed", null), "");
            }
            throw e;
        }
        return new Decision("ALLOW", null, null, null, null, inv, mandates, root.principal(), root.pidIssuer(), reservation, operationReservation, idem, dup, payeeAccount, sim);
    }

    private interface Runnable0 {
        void run() throws Deny;
    }

    private interface Action {
        void accept(String s);
    }

    private static void safely(Action a, String s) {
        try {
            a.accept(s);
        } catch (RuntimeException ignored) {
            // best effort: the original failure is what the caller must see
        }
    }

    private static Decision.Attempt claimIdempotencyKey(IdempotencyStore store, String key, String fingerprint, SpendingLedger ledger, Runnable0 consumeNonce) throws Deny {
        for (int round = 0; round < 3; round++) {
            IdempotencyStore.Claim c = store.claim(key, fingerprint);
            if (c.claimed()) return new Decision.Attempt(key, c.attempt());
            IdempotencyStore.Held r = c.held();
            if (!r.fingerprint().equals(fingerprint)) {
                consumeNonce.run();
                throw new Deny("IDEMPOTENCY_CONFLICT", "the idempotency key was already used for a different request");
            }
            if (r.state().equals("executed")) {
                consumeNonce.run();
                throw new Deny("ALREADY_EXECUTED", "an earlier attempt with this idempotency key already executed");
            }
            if (r.state().equals("in_progress")) {
                consumeNonce.run();
                throw new Deny("IDEMPOTENCY_IN_PROGRESS", "an attempt with this idempotency key is still running");
            }
            if (r.reservation() != null && ledger != null) {
                String state = ledger.reservationState(r.reservation());
                if ("committed".equals(state)) {
                    store.resolve(key, "executed", r.attempt());
                    continue;
                }
                if ("released".equals(state)) {
                    store.resolve(key, "not_executed", r.attempt());
                    continue;
                }
            }
            consumeNonce.run();
            throw new Deny("IDEMPOTENCY_UNRESOLVED", "the outcome of an earlier attempt with this idempotency key is not known yet");
        }
        consumeNonce.run();
        throw new Deny("IDEMPOTENCY_IN_PROGRESS", "an attempt with this idempotency key is still running");
    }

    private static Decision.Attempt claimDuplicate(IdempotencyStore store, String key, String fingerprint, SpendingLedger ledger, Runnable0 consumeNonce) throws Deny {
        for (int round = 0; round < 3; round++) {
            IdempotencyStore.Claim c = store.claim(key, fingerprint);
            if (c.claimed()) return new Decision.Attempt(key, c.attempt());
            IdempotencyStore.Held r = c.held();
            if (r.state().equals("unknown") && r.reservation() != null && ledger != null) {
                String state = ledger.reservationState(r.reservation());
                if ("released".equals(state)) {
                    store.resolve(key, "not_executed", r.attempt());
                    continue;
                }
                if ("committed".equals(state)) store.resolve(key, "executed", r.attempt());
            }
            String when = r.state().equals("in_progress") ? "is running now" : r.state().equals("executed") ? "already ran" : "may already have run";
            consumeNonce.run();
            throw new Deny("DUPLICATE_SUSPECTED", "an identical payment under this mandate " + when);
        }
        consumeNonce.run();
        throw new Deny("DUPLICATE_SUSPECTED", "an identical payment under this mandate is running now");
    }

    /**
     * Claims the similar-payment record for this attempt, or returns null when a payment like it ran, is running
     * or may have run. An attempt of unknown outcome whose reservation was released did not run, and is freed.
     */
    private static Decision.Attempt claimSimilar(IdempotencyStore store, String key, SpendingLedger ledger) {
        for (int round = 0; round < 3; round++) {
            IdempotencyStore.Claim c = store.claim(key, key);
            if (c.claimed()) return new Decision.Attempt(key, c.attempt());
            IdempotencyStore.Held r = c.held();
            if (r.state().equals("unknown") && r.reservation() != null && ledger != null) {
                String state = ledger.reservationState(r.reservation());
                if ("released".equals(state)) {
                    store.resolve(key, "not_executed", r.attempt());
                    continue;
                }
                if ("committed".equals(state)) store.resolve(key, "executed", r.attempt());
            }
            return null;
        }
        return null;
    }

    /** The record of a payment for similar-payment detection: payee, account and amount, without the arguments. */
    public static String similarPaymentScope(String rootMandateHash, String action, String counterparty, String account, Map<?, ?> amount) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("typ", "plenipo-similar");
        m.put("root", rootMandateHash);
        m.put("action", action);
        if (counterparty != null) m.put("counterparty", counterparty);
        if (account != null) m.put("account", account);
        Map<String, Object> a = new LinkedHashMap<>();
        a.put("value", amount.get("value"));
        a.put("currency", amount.get("currency"));
        m.put("amount", a);
        return Encoding.sha256(Encoding.canonicalize(m));
    }

    /** The scope of an idempotency key (section 5.1). */
    public static String idempotencyScope(String audience, String chainHash, String idem) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("typ", "plenipo-idempotency");
        m.put("aud", audience);
        m.put("chain", chainHash);
        m.put("idem", idem);
        return Encoding.sha256(Encoding.canonicalize(m));
    }

    /** The record of a payment for duplicate detection (section 6.1). */
    public static String duplicateScope(String rootMandateHash, String fingerprint) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("typ", "plenipo-duplicate");
        m.put("root", rootMandateHash);
        m.put("fp", fingerprint);
        return Encoding.sha256(Encoding.canonicalize(m));
    }

    /** The fingerprint of an invocation: its action, counterparty, amount and args_hash. */
    public static String requestFingerprint(Map<String, Object> inv) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("action", inv.get("action"));
        if (inv.containsKey("counterparty")) m.put("counterparty", inv.get("counterparty"));
        if (inv.containsKey("amount")) {
            Map<?, ?> a = (Map<?, ?>) inv.get("amount");
            Map<String, Object> am = new LinkedHashMap<>();
            am.put("value", a.get("value"));
            am.put("currency", a.get("currency"));
            m.put("amount", am);
        }
        if (inv.containsKey("args_hash")) m.put("args_hash", inv.get("args_hash"));
        return Encoding.sha256(Encoding.canonicalize(m));
    }

    /** Verifies a wallet confirmation (section 6.2) and returns the nonce-store key that spends it. */
    @SuppressWarnings("unchecked")
    private static String verifyConfirmation(Map<String, Object> c, VerifyOptions o, long now, Root.Result root, Map<String, Object> leaf,
                                             Map<String, Object> inv, boolean payment, Map<String, Object> account) throws Deny {
        if (c.containsKey("presentations") || c.containsKey("mandate")) throw new Deny("CONFIRMATION_INVALID", "the confirmation is not a plain wallet approval");
        Root.Result r;
        try {
            r = Root.verify(c, o, now, false);
        } catch (Deny d) {
            throw new Deny("CONFIRMATION_INVALID", "the confirmation does not verify", null, d.getMessage());
        }
        if (o.acceptedRootAudiences != null && !o.acceptedRootAudiences.contains(r.kbAud())) {
            throw new Deny("CONFIRMATION_INVALID", "the confirmation was obtained by a platform this service does not accept");
        }
        Map<String, Object> m = r.mandate();
        if (!Scope.validateMandate(m, o.maxLifetimeSeconds).isEmpty()) throw new Deny("CONFIRMATION_INVALID", "the confirmation is not a valid mandate");
        if (!r.pidIssuer().equals(root.pidIssuer())) throw new Deny("CONFIRMATION_INVALID", "the confirmation comes from another PID provider");
        if (root.principal().isEmpty()) throw new Deny("CONFIRMATION_INVALID", "the confirmation was approved by another person");
        for (Map.Entry<String, Object> e : root.principal().entrySet()) {
            if (!r.principal().containsKey(e.getKey()) || !Encoding.canonicalize(r.principal().get(e.getKey())).equals(Encoding.canonicalize(e.getValue()))) {
                throw new Deny("CONFIRMATION_INVALID", "the confirmation was approved by another person");
            }
        }
        Object a = Jwks.thumbprint(((Map<?, ?>) m.get("agent")).get("jwk")), b = Jwks.thumbprint(((Map<?, ?>) leaf.get("agent")).get("jwk"));
        if (a == null || !a.equals(b)) throw new Deny("CONFIRMATION_INVALID", "the confirmation is for another agent");
        Map<?, ?> l = (Map<?, ?>) m.get("limits");
        List<?> actions = (List<?>) m.get("actions"), cps = (List<?>) m.get("counterparties");
        Map<?, ?> amount = (Map<?, ?>) inv.get("amount");
        Object cp = inv.get("counterparty");
        boolean sameCounterparty = cp == null ? cps == null : cps != null && cps.size() == 1 && cps.get(0).equals(cp);
        boolean sameAmount = payment
            ? l != null && amount != null && Objects.equals(l.get("currency"), amount.get("currency"))
                && sameNumber(l.get("per_operation"), amount.get("value")) && sameNumber(l.get("total"), amount.get("value"))
                && sameNumber(l.get("max_operations"), 1L)
                && Scope.PERIOD_LIMITS.stream().noneMatch(l::containsKey)
            : l == null;
        boolean same = actions.size() == 1 && actions.get(0).equals(inv.get("action"))
            && (payment ? cp != null && sameCounterparty : sameCounterparty)
            && sameAmount
            && Scope.maxDepth(m) == 0 && !m.containsKey("principal");
        if (!same) throw new Deny("CONFIRMATION_INVALID", payment ? "the confirmation is for another payment" : "the confirmation is for another call");
        List<?> accs = (List<?>) m.get("accounts");
        if (account != null) {
            // A payment names the approved account with its holder; a call that moves no money names only the IBAN.
            if (accs == null || accs.size() != 1 || !Objects.equals(((Map<?, ?>) accs.get(0)).get("iban"), account.get("iban"))
                    || (payment && !Objects.equals(((Map<?, ?>) accs.get(0)).get("name"), account.get("name")))) {
                throw new Deny("CONFIRMATION_INVALID", "the confirmation is for another account");
            }
        } else if (!payment && accs != null) {
            throw new Deny("CONFIRMATION_INVALID", "the confirmation names an account the service does not name");
        }
        if (num(m.get("exp")) - num(m.get("nbf")) > MAX_CONFIRMATION_SECONDS) throw new Deny("CONFIRMATION_INVALID", "the confirmation lasts more than " + MAX_CONFIRMATION_SECONDS + " seconds");
        if (now + o.skewSeconds < num(m.get("nbf")) || now >= num(m.get("exp"))) throw new Deny("CONFIRMATION_INVALID", "the confirmation is not valid now");
        return "plenipo-confirmation:" + Encoding.mandateHash(m);
    }

    /** The payload of a compact JWS with this {@code typ}, signed ES256 by {@code jwk}; null when it does not verify. */
    private static Map<String, Object> verifyJws(String token, Object jwk, String typ) {
        try {
            DecodedJwt d = SdJwtVc.decodeJwt(token);
            if (!"ES256".equals(d.header().get("alg")) || !typ.equals(d.header().get("typ")) || d.header().containsKey("crit")) return null;
            java.security.interfaces.ECPublicKey key = Jwks.publicKey(jwk);
            if (key == null || !SdJwtVc.signatureValid(token, key)) return null;
            return d.payload();
        } catch (SdJwtVc.Invalid | RuntimeException e) {
            return null;
        }
    }

    private static long num(Object x) {
        return Scope.decimal(x).longValue();
    }

    private static boolean sameNumber(Object a, Object b) {
        if (!(a instanceof Number) || !(b instanceof Number)) return false;
        BigDecimal x = Scope.decimal(a), y = Scope.decimal(b);
        return x.compareTo(y) == 0;
    }
}
