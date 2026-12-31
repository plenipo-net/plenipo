export * from './types.js';
export {
  createMandate,
  createPaymentConfirmation,
  createCallConfirmation,
  delegateMandate,
  encodeMandateTransactionData,
  nowSeconds,
  MAX_CONFIRMATION_SECONDS,
  type MandateInput,
  type PaymentConfirmationInput,
  type CallConfirmationInput,
} from './mandate.js';
export { createInvocation, argsHash, type InvocationInput } from './invocation.js';
export {
  InMemoryIdempotencyStore,
  idempotencyScope,
  duplicateScope,
  similarPaymentScope,
  requestFingerprint,
  newIdempotencyKey,
  IDEMPOTENCY_KEY_RE,
  DEFAULT_MAX_REPLAY_BYTES,
  MAX_STORED_RESULT_BYTES,
  type IdempotencyStore,
  type IdempotencyStoreOptions,
  type IdempotencyRecord,
  type IdempotencyClaim,
  type IdempotencyState,
  type AttemptOutcome,
} from './idempotency.js';
export { verifyAuthorization, peekInvocation, DEFAULT_STRICT_STATUS_AGE_SECONDS, OPERATIONS_UNIT, type VerifyOptions, type StrictOptions } from './verify.js';
export { verifyRoot, RootError, type RootResult } from './root.js';
export { generateAgentKey, type AgentKey } from './keys.js';
export {
  productionConfigProblems,
  assertProductionConfig,
  type ProductionCheckOptions,
  type ProductionProblem,
} from './production.js';
export {
  actionCovers,
  hostCovers,
  attenuationViolations,
  normalizeIban,
  MAX_ACCOUNTS,
  validateMandate,
  allowsDelegation,
  DEFAULT_MAX_LIFETIME,
  type PolicyOptions,
} from './scope.js';
export {
  InMemoryNonceStore,
  InMemoryRevocationRegistry,
  InMemorySpendCheckpoints,
  InMemorySpendingLedger,
  type NonceStore,
  type RevocationRegistry,
  type SpendCheckpoints,
  type SpendingLedger,
  type ReservationMeta,
  type OpenReservation,
} from './registry.js';
export {
  revocationReport,
  type MandateRevocationReport,
  type MandateRevocationEntry,
  type MandateRevocationReportOptions,
} from './revocation-report.js';
export { canonicalize, mandateHash, sha256 } from './encoding.js';
export { resolveSigningKey, verifyX5c, TrustError, type TrustConfig, type ResolvedKey } from './trust.js';
export {
  checkStatus,
  StatusUnavailableError,
  defaultStatusFetcher,
  mirroredStatusFetcher,
  MAX_STATUS_SOURCES,
  StatusListCache,
  StatusListPublisher,
  DEFAULT_STATUS_TTL_SECONDS,
  STATUS_INVALID,
  STATUS_SUSPENDED,
  STATUS_VALID,
  type StatusFetcher,
  type MirroredStatusFetcherOptions,
  type StatusReference,
} from './status.js';
export {
  createMandateRequest,
  handleMandateResponse,
  handleDcApiMandateResponse,
  authorizationRequestUrl,
  x509HashClientId,
  signMandateRequestObject,
  SELF_ISSUED_AUDIENCE,
  DEFAULT_CLAIM_PURPOSES,
  PID_QUERY_ID,
  type ClaimDisclosure,
  type MandateRequest,
  type DcApiTransport,
  type MandateRequestCommonOptions,
  type MandateRequestOptions,
  type ResponseUriTransport,
  type TrustedAuthority,
  type VerifierInfo,
  type MandateRequestSession,
  type MandateResponseOptions,
  type MandateResponseResult,
} from './openid4vp.js';
export {
  DC_API_PROTOCOL,
  DC_API_RESPONSE_MODE,
  dcApiAudience,
  dcApiOriginProblems,
  type DcApiAnswer,
  type DigitalCredentialRequest,
} from './dcapi.js';
export { checkPidStatus, decodeMandateTransactionData, type RootOptions } from './root.js';
export { httpsOrigin, isStatusReference } from './status.js';

export type { DelegationFormat } from './delegate-sdjwt.js';

// stores
export * from './stores/index.js';

// service
export { urlFromRawTarget, pathProblem, TargetError } from './http/target.js';
export {
  DENY_PROBLEMS,
  GATEWAY_PROBLEMS,
  PROBLEM_TYPE_BASE,
  PROBLEM_CONTENT_TYPE,
  problemForDecision,
  problemSpecForDecision,
  problemFromSpec,
  problemResponse,
  isDenyCode,
  type ProblemDetails,
  type ProblemSpec,
  type ProblemKind,
  type GatewayProblemCode,
  type ProblemResponseOptions,
} from './http/errors.js';
export {
  CHAIN_HEADER,
  INVOCATION_HEADER,
  CONFIRMATION_HEADER,
  asConfirmation,
  DEFAULT_MAX_CHAIN_HEADER_BYTES,
  DEFAULT_MAX_INVOCATION_HEADER_BYTES,
  authorizationHeaders,
  encodeChainHeader,
  parseAuthorizationHeaders,
  asMandateChain,
  type HeaderLimits,
  type ParsedAuthorization,
} from './http/transport.js';
export {
  createGateway,
  defaultRequestArgs,
  jsonMediaType,
  hasDuplicateJsonKeys,
  outcomeFromHeader,
  OUTCOME_HEADER,
  REPLAY_HEADER,
  MAX_REPLAY_BODY_BYTES,
  DEFAULT_MAX_BODY_BYTES,
  type SettlementOutcome,
  type Gateway,
  type GatewayOptions,
  type GatewayRoute,
  type GatewayEvent,
  type GatewayRequestInfo,
  type RouteContext,
  type Downstream,
  type PolicyHook,
  type AuthorizeResult,
  type SettleInput,
  type ReplayResponse,
  type AllowDecision,
  type DenyDecision,
} from './http/gateway.js';
export {
  toNodeListener,
  expressMiddleware,
  plenipoRoute,
  toFetchRequest,
  writeFetchResponse,
  type NodeAdapterOptions,
  type ExpressLikeRequest,
  type ExpressLikeNext,
  type ExpressLikeMiddleware,
  type PlenipoRequestContext,
} from './http/node.js';
export {
  createStatusService,
  ManagedStatusList,
  InMemoryStatusListStore,
  publisherSource,
  STATUS_LIST_CONTENT_TYPE,
  type StatusService,
  type StatusServiceOptions,
  type StatusListSource,
  type StatusListStore,
  type StatusListState,
  type StatusValue,
  type StatusOperation,
  type SetStatusResult,
  type AdminOperation,
  type AdminAuthorizer,
  type ManagedStatusListOptions,
} from './http/status-service.js';
export {
  AuditLog,
  InMemoryAuditStore,
  JsonlFileAuditStore,
  verifyAuditLog,
  auditRecordHash,
  sanitizeForAudit,
  AUDIT_GENESIS,
  AUDIT_RECORD_VERSION,
  AUDIT_SIGNATURE_TYP,
  type AuditRecord,
  type AuditEntry,
  type AuditEvent,
  type AuditStore,
  type AuditRedaction,
  type AuditSigner,
  type AuditLogOptions,
  type DecisionAuditInput,
  type AuditVerifyOptions,
  type AuditVerifyResult,
} from './audit.js';
export {
  toOpaInput,
  toCedarRequest,
  CEDAR_NAMESPACE,
  POLICY_INPUT_VERSION,
  DEFAULT_POLICY_PRINCIPAL_CLAIMS,
  type OpaInput,
  type CedarRequest,
  type CedarEntity,
  type CedarUid,
  type MandateLimitsView,
  type PolicyExportOptions,
} from './policy-export.js';
export {
  principalIdentity,
  isLegalPersonPrincipal,
  isLegalPersonDecision,
  PrincipalIdentityError,
  DEFAULT_PRINCIPAL_ID_CLAIMS,
  type PrincipalIdentity,
  type PrincipalIdBasis,
  type PersonIdentity,
  type PrincipalIdentityOptions,
} from './principal.js';

export { amountProblems, MAX_PURPOSE_LENGTH, PERIOD_LIMITS, periodLedgerKey, periodOf, type PeriodLimit } from './scope.js';

// signer
export {
  signCompactJwt,
  externalSignerFromDer,
  ecdsaDerToJose,
  isExternalSigner,
  type ExternalSigner,
  type SigningKey,
  type JwsAlg,
} from './signer.js';

// trust
export { resolveSigningKeyAsync, checkChainRevocation } from './trust.js';
export {
  checkCertificateRevocation,
  httpRevocationFetcher,
  buildOcspRequest,
  RevocationCache,
  RevocationError,
  type CertificateRevocationOptions,
  type HttpRevocationFetcherOptions,
  type RevocationFetcher,
  type RevocationPolicy,
  type RevocationReport,
} from './x509-revocation.js';
export {
  loadTrustedList,
  listedServices,
  trustConfigFromLists,
  fetchTrustedList,
  TrustListError,
  LOTE_TYPE,
  LOTE_SERVICE_TYPE,
  type FetchTrustedListOptions,
  type ListedService,
  type ListedServicesOptions,
  type LoadTrustedListOptions,
  type TrustConfigFromListsOptions,
  type TrustedList,
  type TrustedListEntity,
  type TrustedListService,
} from './trustlist.js';

// chain review
export { chainHash } from './invocation.js';
export { decodeStatusList, readStatus, DEFAULT_MAX_STATUS_LIST_BYTES, type DecodedStatusList } from './status.js';
export type { CachedStatusInfo } from './x509-revocation.js';
export {
  signCatalog,
  loadCatalog,
  catalogReference,
  catalogProblems,
  catalogReferenceProblems,
  findProfile,
  profileViolations,
  authorizationDetails,
  CatalogError,
  CATALOG_TYP,
  MAX_CATALOG_LENGTH,
  type CatalogEntry,
  type CatalogIssuer,
  type CatalogLabel,
  type CatalogPayload,
  type CatalogProfile,
  type LoadedCatalog,
  type ProfileLimits,
} from './catalog.js';
