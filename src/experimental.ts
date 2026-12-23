/**
 * Experimental formats. They work and are tested, but they follow drafts that are still moving:
 * - decision receipts (plenipo-receipt+jwt, plenipo-outcome+jwt), a Plenipo format to be agreed with those who
 *   run payments;
 * - Delegate SD-JWT links (draft-ietf-oauth-delegate-sd-jwt-00, an OAuth working group draft);
 * - TS12 e-mandate roots (urn:eudi:sca:emandate:1, EUDI technical specification still in draft);
 * - mandates on behalf of a legal person (urn:plenipo:representation:1, a Plenipo-defined attestation
 *   pending a European representation attestation or the EUDI Business Wallet).
 * Their API may change in any minor release. Verifiers accept them only when configured to:
 * `delegationFormats: ['jws', 'sd-jwt']`, `emandate`, `representation` in `VerifyOptions`.
 */
// Decision receipts
export {
  createDecisionReceipt,
  createOutcomeReceipt,
  createReceiptIssuer,
  createServiceDenyReceipt,
  isReceiptIssuer,
  verifyDecisionReceipt,
  verifyOutcomeReceipt,
  receiptable,
  receiptPrincipal,
  ReceiptError,
  ReceiptRateLimiter,
  RECEIPT_TYP,
  OUTCOME_RECEIPT_TYP,
  RECEIPT_VERSION,
  RECEIPT_VERSIONS,
  SERVICE_DENY_CODES,
  MAX_RECEIPT_LENGTH,
  type CreateReceiptOptions,
  type ReceiptIssuer,
  type ReceiptIssuerOptions,
  type DecisionReceipt,
  type Disclosure,
  type OutcomePayload,
  type ReceiptPayload,
  type ServiceDenyCode,
  type TrustedVerifier,
  type VerifiedReceipt,
  type VerifyReceiptOptions,
} from './receipt.js';
export { withReceiptHeaders, RECEIPT_HEADER, RECEIPT_DISCLOSURES_HEADER, OUTCOME_RECEIPT_HEADER } from './http/gateway.js';
export { RECEIPT_META_KEY } from './mcp.js';

// Delegate SD-JWT
export { delegateMandateSdJwt } from './mandate.js';
export {
  parseDelegation,
  createDelegateTransactionData,
  DELEGATE_SDJWT_TYP,
  DELEGATE_TX_DATA_TYPE,
  PLENIPO_MANDATE_CLAIM,
  MAX_DELEGATION_LENGTH,
  type DelegationFormat,
  type ParsedDelegation,
  type DelegateTransactionData,
  type DelegateTransactionDataInput,
} from './delegate-sdjwt.js';

// TS12 e-mandates and legal persons
export {
  checkAttestationCertificates,
  checkAttestationStatus,
  SCA_QUERY_ID,
  type DeferredCertificateCheck,
  type DeferredStatus,
  type EmandateVerifyOptions,
} from './root.js';
export {
  currencyMinorDigits,
  NON_DECIMAL_CURRENCY_EXPONENTS,
  decodeCanonical,
  describeMandate,
  emandateViolations,
  encodeEmandateTransactionData,
  mandateToEmandate,
  parseDateTime,
  toMajorUnits,
  toMinorUnits,
  type EmandateCheckOptions,
  type EmandateMappingOptions,
  type EmandatePayee,
  type EmandatePayload,
  type EmandatePaymentPayload,
  type EmandateTransactionData,
  type EmandateViolation,
} from './ts12.js';
export {
  checkRepresentation,
  createLegalMandate,
  legalPrincipalProblems,
  representationClaimsProblems,
  representationQuery,
  rolePowerViolations,
  RepresentationError,
  REPRESENTATION_QUERY_ID,
  type RepresentationClaims,
  type RepresentationVerifyOptions,
  type VerifiedRepresentation,
} from './legal.js';
export {
  verifyAttestationPresentation,
  disclosedProtectedClaims,
  PresentationError,
  PROTECTED_CLAIMS,
  type VerifiedPresentation,
} from './presentation.js';

// IT-Wallet profiles it-wallet-1 (specification 1.4.7) and it-wallet-2 (1.5.0, EUDIW path);
// not yet run against an Italian wallet
export {
  IT_WALLET_PROFILE,
  IT_WALLET_EUDIW_PROFILE,
  IT_WALLET_PID_VCT,
  IT_WALLET_PID_VCT_TRANSITIONAL,
  IT_WALLET_EUDIW_SCHEME,
  IT_WALLET_CLIENT_ID_PREFIXES,
  IT_WALLET_DEFAULT_CLAIMS,
  IT_WALLET_REGISTRAR_DATASET_MEMBERS,
  IT_WALLET_PRINCIPAL_ID_CLAIMS,
  itWalletRequestOptions,
  itWalletVerifyDefaults,
  itWalletRequestProblems,
  itWalletIdentityMatch,
  type ItWalletProfile,
  type ItWalletRequestInput,
  type ItWalletIdentityMatch,
  type TrustedAuthority,
  type VerifierInfo,
} from './itwallet.js';
