package net.plenipo.verifier;

import java.util.List;
import java.util.Map;

/**
 * How {@link Verifier#verifyAuthorization} decides, as VerifyOptions in the TypeScript library. {@link #audience} and
 * {@link #nonces} are required; PID providers are trusted by explicit key ({@link #trustedIssuers}).
 */
public final class VerifyOptions {
    List<Map<String, Object>> trustedIssuers = List.of();
    String audience;
    NonceStore nonces;
    Long now;
    long maxInvocationAgeSeconds = 120;
    long skewSeconds = 60;
    RevocationRegistry revocation;
    SpendingLedger ledger;
    long maxLifetimeSeconds = net.plenipo.Scope.DEFAULT_MAX_LIFETIME;
    List<String> acceptedPidVcts = List.of("urn:eudi:pid:1");
    List<String> requiredPrincipalClaims = List.of();
    List<String> acceptedRootAudiences;
    Expected expected;
    List<Catalogs.Loaded> catalogs = List.of();
    boolean requireCatalog;
    Map<String, Object> confirmation;
    IdempotencyStore idempotency;
    IdempotencyStore duplicates;
    IdempotencyStore similarPayments;
    boolean requireIdempotency;
    boolean checkPidStatus = true;
    boolean requirePidStatus = true;
    StatusLists.Fetcher statusFetcher;
    List<Map<String, Object>> mandateStatusIssuers = List.of();
    List<String> mandateStatusOrigins;

    /** An empty VerifyOptions. */
    public VerifyOptions() {}

    /** PID providers trusted by explicit key: {@code { iss, jwk, withoutStatusList? }}. */
    public VerifyOptions trustedIssuers(List<Map<String, Object>> v) { trustedIssuers = v; return this; }
    /** This relying party's identifier; must equal the invocation {@code aud}. */
    public VerifyOptions audience(String v) { audience = v; return this; }
    public VerifyOptions nonces(NonceStore v) { nonces = v; return this; }
    /** The verifier clock, seconds since the epoch; now by default. */
    public VerifyOptions now(long v) { now = v; return this; }
    public VerifyOptions maxInvocationAgeSeconds(long v) { maxInvocationAgeSeconds = v; return this; }
    /** Clock skew tolerated on {@code nbf} and invocation {@code iat}; never on {@code exp}. Default 60. */
    public VerifyOptions skewSeconds(long v) { skewSeconds = v; return this; }
    public VerifyOptions revocation(RevocationRegistry v) { revocation = v; return this; }
    /** Required when a mandate of the chain has a total, a limit per period or a count of payments. */
    public VerifyOptions ledger(SpendingLedger v) { ledger = v; return this; }
    /** Maximum mandate lifetime. Default 90 days. */
    public VerifyOptions maxLifetimeSeconds(long v) { maxLifetimeSeconds = v; return this; }
    public VerifyOptions acceptedPidVcts(List<String> v) { acceptedPidVcts = v; return this; }
    /** PID claims the wallet must have disclosed. */
    public VerifyOptions requiredPrincipalClaims(List<String> v) { requiredPrincipalClaims = v; return this; }
    /** Key binding {@code aud} values of the platforms whose roots are accepted; all when unset. */
    public VerifyOptions acceptedRootAudiences(List<String> v) { acceptedRootAudiences = v; return this; }
    public VerifyOptions expected(Expected v) { expected = v; return this; }
    /** Catalog versions this service holds, each loaded with {@link Catalogs#load}. */
    public VerifyOptions catalogs(List<Catalogs.Loaded> v) { catalogs = v; return this; }
    public VerifyOptions requireCatalog(boolean v) { requireCatalog = v; return this; }
    /** The wallet confirmation sent with a payment above {@code confirm_above}: {@code { transaction_data, presentation }}. */
    public VerifyOptions confirmation(Map<String, Object> v) { confirmation = v; return this; }
    public VerifyOptions idempotency(IdempotencyStore v) { idempotency = v; return this; }
    public VerifyOptions duplicates(IdempotencyStore v) { duplicates = v; return this; }
    /**
     * Records payments by root mandate, action, counterparty, account and amount, without the arguments, and asks
     * for a wallet confirmation of a payment like one held within the store's retention (CONFIRMATION_REQUIRED).
     */
    public VerifyOptions similarPayments(IdempotencyStore v) { similarPayments = v; return this; }
    public VerifyOptions requireIdempotency(boolean v) { requireIdempotency = v; return this; }
    /** Check the PID status list when the PID has one. Default true; false only for offline tests. */
    public VerifyOptions checkPidStatus(boolean v) { checkPidStatus = v; return this; }
    /** Refuse PIDs without a status list entry unless their provider is listed {@code withoutStatusList}. Default true. */
    public VerifyOptions requirePidStatus(boolean v) { requirePidStatus = v; return this; }
    /** Fetches status list tokens by URI. Required when a PID or a mandate has a status list entry. */
    public VerifyOptions statusFetcher(StatusLists.Fetcher v) { statusFetcher = v; return this; }
    /** Who may sign the status lists of mandates: {@code { iss, jwk }}, the signer named for the list origin. */
    public VerifyOptions mandateStatusIssuers(List<Map<String, Object>> v) { mandateStatusIssuers = v; return this; }
    /** Origins mandate status lists are fetched from; the origins of {@link #mandateStatusIssuers} when unset. */
    public VerifyOptions mandateStatusOrigins(List<String> v) { mandateStatusOrigins = v; return this; }
}
