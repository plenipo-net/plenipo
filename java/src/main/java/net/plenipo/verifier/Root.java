package net.plenipo.verifier;

import java.nio.charset.StandardCharsets;
import java.security.interfaces.ECPublicKey;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import net.plenipo.DecodedJwt;
import net.plenipo.Encoding;
import net.plenipo.Json;
import net.plenipo.Scope;

/**
 * The root of a chain (docs/spec.md section 3), as verifyRoot in src/root.ts checks it for PID providers trusted by
 * explicit key: transaction data decoded strictly, the PID presentation verified, protected claims in clear, the key
 * binding JWT over the hash of the transaction data, and the PID status entry required unless the provider issues PIDs
 * without one.
 */
final class Root {
    static final String TX_DATA_TYPE = "plenipo_mandate";
    static final String EMANDATE_TX_DATA_TYPE = "urn:eudi:sca:emandate:1";
    private static final Set<String> TECHNICAL_CLAIMS = Set.of("iss", "iat", "nbf", "exp", "vct", "vct#integrity", "cnf", "status", "sub", "_sd_alg");
    private static final Pattern B64URL = Pattern.compile("[A-Za-z0-9_-]+");

    /** A verified root. */
    record Result(Map<String, Object> mandate, Map<String, Object> principal, String pidIssuer, Long pidExp, long approvedAt,
                  Object kbAud, Map<String, Object> pidStatus, Map<String, Object> holderJwk) {}

    private Root() {}

    static Map<String, Object> decodeTransactionData(Object td) throws Deny {
        if (!(td instanceof String) || !B64URL.matcher((String) td).matches()) throw new Deny("MALFORMED", "transaction_data is not strict base64url");
        try {
            String json = new String(Encoding.b64urlDecode((String) td), StandardCharsets.UTF_8);
            Object parsed = Json.parse(json);
            if (!(parsed instanceof Map) || !Encoding.canonicalize(parsed).equals(json)) throw new IllegalArgumentException("not canonical");
            @SuppressWarnings("unchecked")
            Map<String, Object> m = (Map<String, Object>) parsed;
            return m;
        } catch (IllegalArgumentException e) {
            throw new Deny("MALFORMED", "transaction_data must be canonical JSON (RFC 8785) in base64url");
        }
    }

    /**
     * Verifies a root. With {@code checkStatus} false the PID status entry is neither required nor returned (a wallet
     * confirmation, whose person the chain already checked).
     */
    @SuppressWarnings("unchecked")
    static Result verify(Object rootObj, VerifyOptions o, long now, boolean checkStatus) throws Deny {
        if (!(rootObj instanceof Map)) throw new Deny("MALFORMED", "root needs transaction_data and presentation strings");
        Map<String, Object> root = (Map<String, Object>) rootObj;
        if (!(root.get("transaction_data") instanceof String) || !(root.get("presentation") instanceof String)) {
            throw new Deny("MALFORMED", "root needs transaction_data and presentation strings");
        }
        if (o.trustedIssuers == null || o.trustedIssuers.isEmpty()) throw new Deny("CONFIGURATION", "configure trustedIssuers");
        Object extra = root.get("presentations");
        if (extra != null) {
            if (!(extra instanceof Map)) throw new Deny("MALFORMED", "root presentations must be an object");
            for (Map.Entry<?, ?> e : ((Map<?, ?>) extra).entrySet()) {
                if (!e.getKey().equals("sca") && !e.getKey().equals("representation")) throw new Deny("MALFORMED", "root has an unexpected presentation");
                if (!(e.getValue() instanceof String)) throw new Deny("MALFORMED", "root presentations must be strings");
            }
        }
        String transactionData = (String) root.get("transaction_data");
        Map<String, Object> td = decodeTransactionData(transactionData);
        if (!(TX_DATA_TYPE.equals(td.get("type")) && td.get("mandate") != null)) {
            if (!EMANDATE_TX_DATA_TYPE.equals(td.get("type"))) throw new Deny("TX_DATA_MISMATCH", "transaction_data type must be " + TX_DATA_TYPE);
            throw new Deny("ROOT_POLICY", "this verifier does not accept e-mandate roots");
        }
        if (root.containsKey("mandate")) throw new Deny("MALFORMED", "root.mandate is only used with e-mandate transaction data");
        if (!(td.get("mandate") instanceof Map)) throw new Deny("MALFORMED", "root mandate: mandate is not an object");
        Map<String, Object> mandate = (Map<String, Object>) td.get("mandate");
        if (mandate.containsKey("principal")) throw new Deny("CONFIGURATION", "configure representation to accept mandates on behalf of a legal person");
        if (extra != null && !((Map<?, ?>) extra).isEmpty()) {
            throw new Deny("MALFORMED", "the root carries a " + ((Map<?, ?>) extra).keySet().iterator().next() + " presentation it does not need");
        }

        String presentation = (String) root.get("presentation");
        String[] parts = SdJwtVc.parts(presentation);
        Map<String, Object> header, signedClaims;
        try {
            DecodedJwt d = SdJwtVc.decodeJwt(parts[0]);
            header = d.header();
            signedClaims = d.payload();
        } catch (SdJwtVc.Invalid e) {
            throw new Deny("MALFORMED", "presentation is not an SD-JWT");
        }
        Object iss = signedClaims.get("iss");
        if (!(iss instanceof String) || ((String) iss).isEmpty()) throw new Deny("MALFORMED", "the PID has no iss");
        Map<String, Object> listed = null;
        for (Map<String, Object> t : o.trustedIssuers) if (iss.equals(t.get("iss"))) listed = t;
        if (listed == null) throw new Deny("PID_ISSUER_UNTRUSTED", "PID provider not trusted", null, iss + " is not trusted");
        ECPublicKey key = Jwks.publicKey(listed.get("jwk"));
        if (key == null) throw new Deny("PID_ISSUER_UNTRUSTED", "PID provider not trusted", null, "the trusted key is not a P-256 JWK");

        String kbSegment = parts[parts.length - 1];
        Object kbNonce = null;
        try {
            kbNonce = kbSegment.isEmpty() ? null : SdJwtVc.decodeJwt(kbSegment).payload().get("nonce");
        } catch (SdJwtVc.Invalid e) {
            kbNonce = null;
        }
        if (!(kbNonce instanceof String) || ((String) kbNonce).isEmpty()) throw new Deny("ROOT_INVALID", "presentation has no key binding JWT");

        SdJwtVc.Verified v;
        try {
            v = SdJwtVc.verify(presentation, key, now, o.skewSeconds);
        } catch (SdJwtVc.Invalid e) {
            throw new Deny("ROOT_INVALID", "PID presentation does not verify", null, e.getMessage());
        }
        List<String> disclosed;
        try {
            disclosed = SdJwtVc.disclosureNames(presentation);
        } catch (SdJwtVc.Invalid e) {
            throw new Deny("MALFORMED", "presentation has an unreadable disclosure");
        }
        List<String> protectedDisclosed = disclosed.stream().filter(SdJwtVc.PROTECTED_CLAIMS::contains).toList();
        if (!protectedDisclosed.isEmpty()) {
            throw new Deny("ROOT_INVALID", "the PID makes " + String.join(", ", protectedDisclosed) + " selectively disclosable, which SD-JWT VC forbids");
        }
        Map<String, Object> signed = v.signed();
        if (!(signed.get("exp") instanceof Number)) throw new Deny("ROOT_INVALID", "the PID has no exp");
        Map<String, Object> payload = v.payload();
        if (!o.acceptedPidVcts.contains(String.valueOf(payload.get("vct")))) {
            throw new Deny("ROOT_INVALID", "credential type " + payload.get("vct") + " is not an accepted PID type");
        }
        Map<String, Object> pidStatus = null;
        if (checkStatus) {
            if (signed.containsKey("status")) {
                if (!Scope.isStatusReference(signed.get("status"))) throw new Deny("ROOT_INVALID", "PID status reference is malformed");
                pidStatus = (Map<String, Object>) signed.get("status");
            } else if (o.requirePidStatus && !Boolean.TRUE.equals(listed.get("withoutStatusList"))) {
                throw new Deny("ROOT_INVALID", "the PID has no status list entry, so its revocation cannot be checked");
            }
        }
        Map<String, Object> kb = v.kb();
        Object alg = kb.containsKey("transaction_data_hashes_alg") ? kb.get("transaction_data_hashes_alg") : "sha-256";
        if (!"sha-256".equals(alg)) throw new Deny("TX_DATA_MISMATCH", "unsupported transaction_data_hashes_alg " + alg);
        Object hashes = kb.get("transaction_data_hashes");
        if (hashes == null) {
            throw new Deny("TX_DATA_MISMATCH", "the wallet returned no transaction_data_hashes: it did not show or approve the mandate (it may not support transaction data)");
        }
        if (!(hashes instanceof List) || !((List<?>) hashes).contains(Encoding.sha256(transactionData))) {
            throw new Deny("TX_DATA_MISMATCH", "the wallet did not approve this mandate");
        }
        Map<String, Object> principal = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : payload.entrySet()) if (!TECHNICAL_CLAIMS.contains(e.getKey())) principal.put(e.getKey(), e.getValue());
        Object cnf = payload.get("cnf");
        Map<String, Object> holder = cnf instanceof Map && ((Map<?, ?>) cnf).get("jwk") instanceof Map ? (Map<String, Object>) ((Map<?, ?>) cnf).get("jwk") : null;
        return new Result(mandate, principal, (String) iss, ((Number) signed.get("exp")).longValue(), ((Number) kb.get("iat")).longValue(),
            kb.get("aud"), pidStatus, holder);
    }
}
