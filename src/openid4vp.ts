/**
 * OpenID for Verifiable Presentations 1.0: how an agent platform asks a person's wallet to approve a
 * mandate, and how it turns the wallet's answer into the root of a mandate chain.
 *
 * The request asks for the PID with a DCQL query and carries the mandate as transaction data. The wallet
 * shows the mandate, and on approval returns the PID with a key binding JWT over the transaction data.
 * Responses are encrypted to the platform by default (response_mode direct_post.jwt), as HAIP requires.
 */
import { signCompactJwt, type SigningKey } from './signer.js';
import { createHash, randomBytes, randomUUID, X509Certificate } from 'node:crypto';
import {
  compactDecrypt,
  exportJWK,
  generateKeyPair,
  type CryptoKey,
  type JWK,
} from 'jose';
import { REPRESENTATION_QUERY_ID, representationQuery } from './legal.js';
import { DC_API_PROTOCOL, DC_API_RESPONSE_MODE, dcApiAudience, dcApiOriginProblems, type DcApiAnswer, type DigitalCredentialRequest } from './dcapi.js';
import { encodeMandateTransactionData } from './mandate.js';
import type { NonceStore } from './registry.js';
import { checkChainRevocation, TrustError } from './trust.js';
import { checkAttestationCertificates, checkAttestationStatus, checkPidStatus, RootError, SCA_QUERY_ID, verifyRoot, type RootOptions, type RootResult } from './root.js';
import { encodeEmandateTransactionData, mandateToEmandate, type EmandatePayee } from './ts12.js';
import { EMANDATE_TX_DATA_TYPE, PID_VCT, type Mandate, type RootAuthorization } from './types.js';

export const PID_QUERY_ID = 'pid';
export const REQUEST_OBJECT_TYP = 'oauth-authz-req+jwt';

/**
 * Options for `createMandateRequest`: the options every request takes, and how the wallet answers, either to a
 * `responseUri` (QR code or link) or to the caller over the Digital Credentials API (`dcApi`). The type allows
 * exactly one of the two, so a QR code or link request without `responseUri` does not compile.
 */
export type MandateRequestOptions = MandateRequestCommonOptions & (ResponseUriTransport | DcApiTransport);

/** A QR code or link request: the wallet posts its response to `responseUri`. */
export interface ResponseUriTransport {
  /** Where the wallet posts its response. */
  responseUri: string;
  dcApi?: undefined;
}

/** A request over the W3C Digital Credentials API: the response goes back to the caller, so no `responseUri`. */
export interface DcApiTransport {
  /**
   * Request the mandate over the W3C Digital Credentials API instead of a QR code or link (see `dcapi.ts`).
   * `origins` are the web origins and Android app origins the request may be used from, taken from the
   * platform's configuration, never from the caller. Needs `signer`; plenipo_mandate only; the response is
   * always encrypted. The request then has `response_mode` `dc_api.jwt`, `expected_origins`, no `response_uri`
   * and no `state`, and `MandateRequest.digitalRequest` is what to pass to the API.
   *
   * `origin`, optional, is the one the caller asks for: it must be one of `origins`, and the request then lists
   * only it. Without it the request lists all of `origins`; the wallet still accepts only a caller among them.
   */
  dcApi: { origins: string[]; origin?: string };
  responseUri?: undefined;
}

/** The options of `createMandateRequest` that do not depend on how the wallet answers. */
export interface MandateRequestCommonOptions {
  mandate: Mandate;
  /** Client identifier with its prefix, e.g. `x509_san_dns:agents.example` or `redirect_uri:https://…`. */
  clientId: string;
  /** PID claims to request. Default given_name and family_name. */
  disclose?: string[];
  /** PID types to ask for in the DCQL query (`vct_values`). Default `['urn:eudi:pid:1']`. */
  pidVcts?: string[];
  /**
   * Why each requested claim is needed, by claim name: reported in `MandateRequest.disclosure`, so a relying
   * party can show that it asks only for what the mandate needs. Claims Plenipo itself relies on have a
   * default reason (`DEFAULT_CLAIM_PURPOSES`).
   */
  claimPurposes?: Record<string, string>;
  /** Refuse to build a request that asks for a claim with no stated purpose. Default false. */
  requireClaimPurposes?: boolean;
  /** Encrypt the wallet response to this platform. Default true. */
  encryptResponse?: boolean;
  /** Signs the request object. Required by most wallets for x509_san_dns client identifiers. */
  signer?: { key: SigningKey; x5c?: string[] };
  /**
   * `plenipo_mandate` (default): the wallet shows and signs the whole mandate. `emandate`: the wallet shows
   * a TS12 `urn:eudi:sca:emandate:1` summary whose reference_number binds the mandate by hash.
   */
  transactionDataType?: 'plenipo_mandate' | 'emandate';
  /** E-mandate settings, used with `transactionDataType: 'emandate'`. */
  emandate?: {
    /**
     * `sca` (default, as TS12 requires): bind the e-mandate to an SCA attestation from the payer's PSP,
     * requested next to the PID. `pid`: bind it to the PID, for wallets configured to accept that.
     */
    credential?: 'sca' | 'pid';
    /** Accepted SCA attestation types; required with `credential: 'sca'`. */
    scaVcts?: string[];
    /** SCA attestation claims to request, for relying parties that tie it to the PID by `scaIdentityClaims`. */
    scaIdentityClaims?: string[];
    /** Transaction data type; default `urn:eudi:sca:emandate:1`. Use the key the SCA attestation metadata lists. */
    type?: string;
    payee?: EmandatePayee;
    describe?: (mandate: Mandate) => string;
    /** Logo URLs the payee may show; the verifier must allow the same (`emandate.allowedPayeeLogos`). */
    allowedPayeeLogos?: string[];
  };
  /** Representation attestation request, used when the mandate has a legal person `principal`. */
  representation?: { vcts?: string[]; identityClaims?: string[] };
  /**
   * Authorities whose trust lists the requested credentials must chain to, added to every DCQL credential
   * query as `trusted_authorities` (OpenID4VP 1.0, section 6.1.1). The EUDIW path of the IT-Wallet
   * specification 1.5.0 requires `{ type: 'etsi_tl', values: [<trusted list URL>] }`.
   */
  trustedAuthorities?: TrustedAuthority[];
  /**
   * `verifier_info` for the request object (OpenID4VP 1.0, section 5.1): attestations about the verifier,
   * such as the registrar dataset and the registration certificate that ETSI TS 119 472-2 requires.
   * Plenipo carries them as given and does not check their content.
   */
  verifierInfo?: VerifierInfo[];
  /** `aud` of the signed request object. Default `https://self-issued.me/v2` (OpenID4VP 1.0, section 5.8). */
  requestAudience?: string;
  /**
   * How long the request can be answered, in seconds. Default 600, the default `maxAgeSeconds` of
   * `handleMandateResponse`. The signed request object carries it as `exp`, so a wallet that checks it
   * refuses an expired request before the person reads and approves it.
   */
  lifetimeSeconds?: number;
}

/** An entry of DCQL `trusted_authorities`. */
export interface TrustedAuthority {
  type: string;
  values: string[];
}

/** An entry of `verifier_info`: a format name and its data. */
export interface VerifierInfo {
  format: string;
  data: unknown;
  credential_ids?: string[];
}

export const SELF_ISSUED_AUDIENCE = 'https://self-issued.me/v2';

/** What the platform keeps between the request and the response. Contains a private key: keep it server-side. */
export interface MandateRequestSession {
  clientId: string;
  nonce: string;
  /**
   * Sent to the wallet and echoed back with direct_post. A DC API request carries none: there it only
   * identifies the session, as the key under which the response is consumed.
   */
  state: string;
  transactionData: string;
  mandateId: string;
  responseMode: 'direct_post' | 'direct_post.jwt' | typeof DC_API_RESPONSE_MODE;
  /** With `dc_api.jwt`: the origins the request listed; the key binding JWT must name one of them. */
  expectedOrigins?: string[];
  decryptionKey?: CryptoKey;
  createdAt: number;
  /** When the request expires (`createdAt` + `lifetimeSeconds`). Responses after it are refused. */
  expiresAt?: number;
  /** The mandate, for e-mandate requests: the transaction data only carries its hash. */
  mandate?: Mandate;
  /** DCQL query ids besides `pid` whose presentations the response must contain. */
  extraQueries?: string[];
}

/** One claim a request asks for, and why. */
export interface ClaimDisclosure {
  /** DCQL credential query id: `pid`, `sca` or `representation`. */
  credential: string;
  claim: string;
  /** Why the claim is needed; absent when nobody stated it. */
  purpose?: string;
}

/** Reasons for the claims Plenipo itself relies on. */
export const DEFAULT_CLAIM_PURPOSES: Readonly<Record<string, string>> = Object.freeze({
  given_name: 'Names the person who approves the mandate, in the decision and in the audit log.',
  family_name: 'Names the person who approves the mandate, in the decision and in the audit log.',
  personal_administrative_number:
    'Identifies the person stably across mandates (principal_id), so limits, revocations and audit records refer to the same person.',
});

export interface MandateRequest {
  /** Authorization request parameters, as JSON. */
  params: Record<string, unknown>;
  /** Every claim the request asks for, by credential, with its purpose: the data minimisation record. */
  disclosure: ClaimDisclosure[];
  /** Signed request object, when a signer was given: serve it at the request_uri until `expiresAt`. */
  requestObject?: string;
  /** When the request expires, in seconds since the epoch: show it to the person, stop serving the request object after it. */
  expiresAt: number;
  /** `aud` of the signed request object, kept so `signMandateRequestObject` can sign it again. */
  requestAudience: string;
  /**
   * With `dcApi`: the argument of `navigator.credentials.get({ digital })` or of Credential Manager, holding
   * `requestObject`. After `signMandateRequestObject`, put the returned request object in its place.
   */
  digitalRequest?: DigitalCredentialRequest;
  session: MandateRequestSession;
}

/** Builds the OpenID4VP authorization request for a mandate. */
export async function createMandateRequest(opts: MandateRequestOptions): Promise<MandateRequest> {
  // 32 bytes, 43 characters: the IT-Wallet specification 1.5.0 asks for at least 32 (RPR-93).
  const nonce = randomBytes(32).toString('base64url');
  const state = randomUUID();
  const lifetime = opts.lifetimeSeconds ?? 600;
  if (!Number.isSafeInteger(lifetime) || lifetime <= 0) throw new Error('lifetimeSeconds must be a positive integer');
  const createdAt = Math.floor(Date.now() / 1000);
  const expiresAt = createdAt + lifetime;
  const emandate = opts.transactionDataType === 'emandate';
  const dcApi = opts.dcApi;
  if (dcApi !== undefined) {
    const problems = dcApiOriginProblems(dcApi?.origins);
    if (problems.length) throw new Error(`invalid dcApi: ${problems.join('; ')}`);
    // The caller may pick an origin, but only from the configured list: never one of its own.
    if (dcApi.origin !== undefined && !dcApi.origins.includes(dcApi.origin)) {
      throw new Error('invalid dcApi: origin is not one of the configured origins');
    }
    // OpenID4VP 1.0, A.2: only a signed request names the verifier; an unsigned one has no client_id.
    if (!opts.signer) throw new Error('a Digital Credentials API request must be signed: give a signer');
    if (emandate) throw new Error('e-mandates are not requested over the Digital Credentials API');
    if (opts.encryptResponse === false) throw new Error('a Digital Credentials API response is always encrypted (dc_api.jwt)');
    if (opts.responseUri !== undefined) throw new Error('a Digital Credentials API response goes back to the caller: give no responseUri');
    // redirect_uri cannot sign a request; origin: is reserved for the wallet when a request is unsigned (A.2).
    if (/^(redirect_uri|origin):/.test(String(opts.clientId))) throw new Error('a Digital Credentials API request needs a client identifier that can sign it');
  } else if (typeof opts.responseUri !== 'string' || opts.responseUri.length === 0) {
    throw new Error('responseUri is required');
  }
  const em = opts.emandate ?? {};
  const bindTo = em.credential ?? SCA_QUERY_ID;
  if (emandate && bindTo === SCA_QUERY_ID && !em.scaVcts?.length) throw new Error('emandate.scaVcts is required to bind an e-mandate to an SCA attestation');
  const transactionData = emandate
    ? encodeEmandateTransactionData(mandateToEmandate(opts.mandate, { payee: em.payee, describe: em.describe, allowedPayeeLogos: em.allowedPayeeLogos }), {
        credentialId: bindTo,
        type: em.type ?? EMANDATE_TX_DATA_TYPE,
      })
    : encodeMandateTransactionData(opts.mandate, PID_QUERY_ID);
  checkClientId(opts.clientId, opts.signer);
  const pidVcts = opts.pidVcts ?? [PID_VCT];
  if (!Array.isArray(pidVcts) || pidVcts.length === 0 || pidVcts.some((v) => typeof v !== 'string' || v.length === 0)) {
    throw new Error('pidVcts must be a non-empty list of credential types');
  }
  const extraQueries: string[] = [];
  const purposes: Record<string, string> = { ...DEFAULT_CLAIM_PURPOSES, ...(opts.claimPurposes ?? {}) };
  const scaBindingPurpose = 'Ties the SCA attestation to the PID holder (scaIdentityClaims).';
  const representationBindingPurpose = 'Ties the representation attestation to the PID holder.';
  // Identity claims compared with another credential must be disclosed by the PID too.
  const pidClaims = new Set(opts.disclose ?? ['given_name', 'family_name']);
  const pidPurpose = new Map<string, string>();
  if (emandate && bindTo === SCA_QUERY_ID) for (const c of em.scaIdentityClaims ?? []) {
    pidClaims.add(c);
    pidPurpose.set(c, purposes[c] ?? scaBindingPurpose);
  }
  if (opts.mandate.principal) for (const c of opts.representation?.identityClaims ?? []) {
    pidClaims.add(c);
    if (!pidPurpose.has(c)) pidPurpose.set(c, purposes[c] ?? representationBindingPurpose);
  }
  const disclosure: ClaimDisclosure[] = [...pidClaims].map((claim) => {
    const purpose = Object.hasOwn(purposes, claim) ? purposes[claim] : pidPurpose.get(claim);
    return { credential: PID_QUERY_ID, claim, ...(purpose ? { purpose } : {}) };
  });
  for (const c of em.scaIdentityClaims ?? []) {
    if (emandate && bindTo === SCA_QUERY_ID) disclosure.push({ credential: SCA_QUERY_ID, claim: c, purpose: scaBindingPurpose });
  }
  if (opts.mandate.principal) {
    for (const c of opts.representation?.identityClaims ?? []) disclosure.push({ credential: REPRESENTATION_QUERY_ID, claim: c, purpose: representationBindingPurpose });
  }
  const trustedAuthorities = checkTrustedAuthorities(opts.trustedAuthorities);
  const verifierInfo = checkVerifierInfo(opts.verifierInfo);
  if (opts.requireClaimPurposes) {
    const missing = disclosure.filter((d) => !d.purpose).map((d) => d.claim);
    if (missing.length) throw new Error(`no purpose stated for the requested claims: ${missing.join(', ')}`);
  }
  const queries: Record<string, unknown>[] = [
    {
      id: PID_QUERY_ID,
      format: 'dc+sd-jwt',
      meta: { vct_values: [...pidVcts] },
      claims: [...pidClaims].map((c) => ({ path: [c] })),
    },
  ];
  if (emandate && bindTo === SCA_QUERY_ID) {
    extraQueries.push(SCA_QUERY_ID);
    queries.push({
      id: SCA_QUERY_ID,
      format: 'dc+sd-jwt',
      meta: { vct_values: em.scaVcts },
      ...(em.scaIdentityClaims?.length ? { claims: em.scaIdentityClaims.map((c) => ({ path: [c] })) } : {}),
    });
  }
  if (opts.mandate.principal) {
    extraQueries.push(REPRESENTATION_QUERY_ID);
    queries.push(representationQuery(opts.representation));
  }
  if (trustedAuthorities) for (const q of queries) q.trusted_authorities = trustedAuthorities.map((t) => ({ type: t.type, values: [...t.values] }));
  const encrypt = opts.encryptResponse ?? true;

  let decryptionKey: CryptoKey | undefined;
  let encJwk: JWK | undefined;
  if (encrypt) {
    const pair = await generateKeyPair('ECDH-ES', { crv: 'P-256', extractable: true });
    decryptionKey = pair.privateKey;
    const pub = await exportJWK(pair.publicKey);
    encJwk = { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y, use: 'enc', alg: 'ECDH-ES', kid: randomUUID() };
  }

  // With dcApi.origin the request is valid from that origin only; otherwise from any configured one.
  const expectedOrigins = dcApi ? (dcApi.origin !== undefined ? [dcApi.origin] : [...dcApi.origins]) : undefined;
  const responseMode: MandateRequestSession['responseMode'] = dcApi ? DC_API_RESPONSE_MODE : encrypt ? 'direct_post.jwt' : 'direct_post';
  const params: Record<string, unknown> = {
    response_type: 'vp_token',
    client_id: opts.clientId,
    response_mode: responseMode,
    // Over the DC API the response goes back to the caller, and the origin takes the place of state.
    ...(expectedOrigins ? { expected_origins: expectedOrigins } : { response_uri: opts.responseUri, state }),
    nonce,
    dcql_query: { credentials: queries },
    transaction_data: [transactionData],
    client_metadata: {
      vp_formats_supported: { 'dc+sd-jwt': { 'sd-jwt_alg_values': ['ES256'], 'kb-jwt_alg_values': ['ES256'] } },
      ...(encJwk
        ? {
            jwks: { keys: [encJwk] },
            encrypted_response_alg_values_supported: ['ECDH-ES'],
            // Both are accepted by handleMandateResponse; ETSI TS 119 472-2 asks verifiers to list both.
            encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'],
          }
        : {}),
    },
    ...(verifierInfo ? { verifier_info: verifierInfo } : {}),
  };
  const requestAudience = opts.requestAudience ?? SELF_ISSUED_AUDIENCE;
  if (typeof requestAudience !== 'string' || requestAudience.length === 0) throw new Error('requestAudience must be a non-empty string');

  let requestObject: string | undefined;
  if (opts.signer) {
    requestObject = await signRequestObject(params, opts.signer, { aud: requestAudience, iat: createdAt, exp: expiresAt });
  }

  return {
    params,
    disclosure,
    requestObject,
    expiresAt,
    requestAudience,
    ...(dcApi ? { digitalRequest: { requests: [{ protocol: DC_API_PROTOCOL, data: { request: requestObject! } }] } } : {}),
    session: {
      clientId: opts.clientId,
      nonce,
      state,
      transactionData,
      mandateId: opts.mandate.id,
      responseMode,
      ...(expectedOrigins ? { expectedOrigins: [...expectedOrigins] } : {}),
      decryptionKey,
      createdAt,
      expiresAt,
      ...(emandate ? { mandate: opts.mandate } : {}),
      ...(extraQueries.length ? { extraQueries } : {}),
    },
  };
}

async function signRequestObject(
  params: Record<string, unknown>,
  signer: { key: SigningKey; x5c?: string[] },
  claims: { aud: string; iat: number; exp: number; wallet_nonce?: string },
): Promise<string> {
  // iss is the client identifier with its prefix (RFC 9101; required by the IT-Wallet specification 1.5.0).
  return signCompactJwt(
    { ...params, iss: params.client_id, ...claims },
    { alg: 'ES256', typ: REQUEST_OBJECT_TYP, ...(signer.x5c ? { x5c: signer.x5c } : {}) },
    signer.key,
  );
}

/**
 * Signs the request object again with the `wallet_nonce` a wallet sent when it fetched the request with
 * `request_uri_method=post` (OpenID4VP 1.0, section 5.10). Everything else, nonce, state, expiry and the
 * response key, stays as in the original request, so the session does not change.
 */
export async function signMandateRequestObject(
  request: MandateRequest,
  signer: { key: SigningKey; x5c?: string[] },
  opts: { walletNonce?: string } = {},
): Promise<string> {
  checkClientId(String(request.params.client_id), signer);
  // wallet_nonce answers a POST to request_uri, which a Digital Credentials API request does not have.
  if (opts.walletNonce !== undefined && request.digitalRequest) throw new Error('wallet_nonce does not apply to a Digital Credentials API request');
  if (opts.walletNonce !== undefined && (typeof opts.walletNonce !== 'string' || opts.walletNonce.length === 0 || opts.walletNonce.length > 512)) {
    throw new Error('wallet_nonce must be a non-empty string of at most 512 characters');
  }
  return signRequestObject(request.params, signer, {
    aud: request.requestAudience,
    iat: request.session.createdAt,
    exp: request.expiresAt,
    ...(opts.walletNonce !== undefined ? { wallet_nonce: opts.walletNonce } : {}),
  });
}

function checkTrustedAuthorities(list: TrustedAuthority[] | undefined): TrustedAuthority[] | undefined {
  if (list === undefined) return undefined;
  if (!Array.isArray(list) || list.length === 0) throw new Error('trustedAuthorities must be a non-empty list');
  for (const t of list) {
    if (typeof t?.type !== 'string' || t.type.length === 0) throw new Error('every trusted authority needs a type');
    if (!Array.isArray(t.values) || t.values.length === 0 || t.values.some((v) => typeof v !== 'string' || v.length === 0)) {
      throw new Error('every trusted authority needs a non-empty list of values');
    }
  }
  return list;
}

function checkVerifierInfo(list: VerifierInfo[] | undefined): VerifierInfo[] | undefined {
  if (list === undefined) return undefined;
  if (!Array.isArray(list) || list.length === 0) throw new Error('verifierInfo must be a non-empty list');
  for (const v of list) {
    if (typeof v?.format !== 'string' || v.format.length === 0) throw new Error('every verifier_info entry needs a format');
    if (v.data === undefined || v.data === null) throw new Error('every verifier_info entry needs data');
  }
  return structuredClone(list);
}

/**
 * The `x509_hash` client identifier for a certificate (OpenID4VP 1.0, section 5.9.3): the base64url
 * SHA-256 of its DER encoding. Accepts an x5c entry (base64 DER) or a PEM certificate.
 */
export function x509HashClientId(certificate: string): string {
  return `x509_hash:${certificateHash(certificate)}`;
}

function certificateHash(certificate: string): string {
  const der = certificate.includes('-----BEGIN')
    ? new X509Certificate(certificate).raw
    : Buffer.from(certificate.replace(/\s+/g, ''), 'base64');
  if (der.length === 0) throw new Error('certificate is empty');
  // Parse it, so that a value that is not a certificate is refused rather than hashed.
  new X509Certificate(der);
  return createHash('sha256').update(der).digest('base64url');
}

/**
 * A request under an `x509_hash` client identifier must be signed with the key of the certificate it
 * names, carried first in x5c (OpenID4VP 1.0, section 5.9.3). Checked here so a platform cannot build a
 * request that every wallet would refuse.
 */
function checkClientId(clientId: string, signer: MandateRequestOptions['signer']): void {
  if (typeof clientId !== 'string' || clientId.length === 0) throw new Error('clientId is required');
  // OpenID4VP 1.0, A.2: the wallet uses origin: for unsigned DC API requests; a verifier may not claim it, or a
  // key binding audience origin:<origin> would match its client identifier on a QR code or link request.
  if (clientId.startsWith('origin:')) throw new Error('the origin: client identifier prefix is reserved for the wallet');
  if (!clientId.startsWith('x509_hash:')) return;
  const leaf = signer?.x5c?.[0];
  if (!leaf) throw new Error('an x509_hash client identifier needs a signer with the certificate in x5c');
  if (clientId !== x509HashClientId(leaf)) throw new Error('the x509_hash client identifier does not match the signing certificate');
}

/** The URL to put in a QR code or a link, for a request object served at `requestUri`. */
export function authorizationRequestUrl(clientId: string, requestUri: string, scheme = 'openid4vp://'): string {
  const q = new URLSearchParams({ client_id: clientId, request_uri: requestUri });
  return `${scheme}?${q.toString()}`;
}

export interface MandateResponseResult {
  root: RootAuthorization;
  verified: RootResult;
}

export interface MandateResponseOptions extends RootOptions {
  /**
   * Marks a request session as used. Required: without it the same wallet response could be redeemed
   * twice. `consume(state)` must return true only the first time; the in-memory nonce store works
   * within one process, a shared store is needed across instances. Use a store of its own, not the
   * invocation nonce store: the state is visible to anyone who sees the request.
   */
  sessions: NonceStore;
  /** How long a request stays valid, in seconds. Default 600. */
  maxAgeSeconds?: number;
}

/** Error codes a wallet may return (OpenID4VP 1.0 and OAuth 2.0); anything else is reported as unknown. */
const WALLET_ERRORS = new Set([
  'access_denied',
  'invalid_request',
  'invalid_client',
  'invalid_scope',
  'invalid_transaction_data',
  'vp_formats_not_supported',
  'invalid_request_uri_method',
  'wallet_unavailable',
  'server_error',
  'temporarily_unavailable',
]);

/**
 * Turns the wallet's POST body into a verified root. Decrypts when required, checks state before
 * anything else, verifies the PID and the key binding, binds the key binding to this request through
 * nonce and audience, and consumes the session so the response cannot be redeemed twice.
 * An error response does not consume the session: anyone who saw the request can post one.
 */
export async function handleMandateResponse(
  body: Record<string, unknown>,
  session: MandateRequestSession,
  opts: MandateResponseOptions,
): Promise<MandateResponseResult> {
  checkSessionUsable(session, opts);
  if (session.responseMode === DC_API_RESPONSE_MODE) {
    throw new RootError('ROOT_INVALID', 'this request was made over the Digital Credentials API: use handleDcApiMandateResponse');
  }

  let payload: Record<string, unknown> = body;
  if (session.responseMode === 'direct_post.jwt') {
    if (typeof body.response !== 'string' || !session.decryptionKey) {
      // A wallet may post its error unencrypted (the IO app does, for access_denied). Report the code it sent
      // when the state is this request's; the session stays usable, as for any error response.
      if (body.error !== undefined && body.state === session.state) throw walletError(body.error);
      throw new RootError('MALFORMED', 'an encrypted response was expected');
    }
    payload = await decryptResponse(body.response, session.decryptionKey);
  }
  if (typeof payload !== 'object' || payload === null) throw new RootError('MALFORMED', 'response is not an object');

  if (payload.state !== session.state) throw new RootError('ROOT_INVALID', 'state does not match the request');
  return finishMandateResponse(payload, session, opts, (aud) => {
    if (aud !== session.clientId) throw new RootError('ROOT_INVALID', 'key binding audience is not this client');
  });
}

/**
 * Turns what the Digital Credentials API returned to the caller, `{ protocol, data }`, into a verified root
 * (see `dcapi.ts`). The sibling of `handleMandateResponse` for sessions created with `dcApi`: the response
 * must be `openid4vp-v1-signed` and encrypted, it carries no state, and the key binding JWT must be bound to
 * `origin:<origin>` for one of the origins the request listed (OpenID4VP 1.0, A.4), never to the client
 * identifier. Everything else is checked as for a direct_post response, and the session is consumed the same way.
 */
export async function handleDcApiMandateResponse(
  answer: DcApiAnswer,
  session: MandateRequestSession,
  opts: MandateResponseOptions,
): Promise<MandateResponseResult> {
  checkSessionUsable(session, opts);
  if (session.responseMode !== DC_API_RESPONSE_MODE) {
    throw new RootError('ROOT_INVALID', 'this request was not made over the Digital Credentials API');
  }
  const origins = session.expectedOrigins;
  if (!Array.isArray(origins) || origins.length === 0) throw new RootError('CONFIGURATION', 'the session has no expected origins');
  if (typeof answer !== 'object' || answer === null || answer.protocol !== DC_API_PROTOCOL) {
    throw new RootError('MALFORMED', `the answer must use the ${DC_API_PROTOCOL} protocol`);
  }
  const data = answer.data;
  if (typeof data !== 'object' || data === null) throw new RootError('MALFORMED', 'the answer has no data');
  if (typeof data.response !== 'string' || !session.decryptionKey) {
    if (data.error !== undefined) throw walletError(data.error);
    throw new RootError('MALFORMED', 'an encrypted response was expected');
  }
  const payload = await decryptResponse(data.response, session.decryptionKey);
  if (typeof payload !== 'object' || payload === null) throw new RootError('MALFORMED', 'response is not an object');

  return finishMandateResponse(payload, session, opts, (aud) => {
    if (typeof aud !== 'string' || !origins.some((o) => aud === dcApiAudience(o))) {
      throw new RootError('ROOT_INVALID', 'key binding audience is not an expected origin');
    }
  });
}

/** Checks that run before a response is read: replay protection is configured, the request has not expired. */
function checkSessionUsable(session: MandateRequestSession, opts: MandateResponseOptions): void {
  if (!opts?.sessions) throw new RootError('CONFIGURATION', 'a session store is required to prevent replay');
  const sessionRetention = opts.sessions.retentionSeconds;
  if (typeof sessionRetention === 'number' && sessionRetention < (opts.maxAgeSeconds ?? 600)) {
    throw new RootError('CONFIGURATION', 'the session store forgets responses before requests expire');
  }
  if (opts.now - session.createdAt > (opts.maxAgeSeconds ?? 600) || (typeof session.expiresAt === 'number' && opts.now > session.expiresAt)) {
    throw new RootError('ROOT_INVALID', 'the request session has expired');
  }
}

/** Decrypts a response encrypted to this request's key (ECDH-ES, AES-GCM). */
async function decryptResponse(jwe: string, key: CryptoKey): Promise<Record<string, unknown>> {
  try {
    const { plaintext, protectedHeader } = await compactDecrypt(jwe, key, {
      keyManagementAlgorithms: ['ECDH-ES'],
      contentEncryptionAlgorithms: ['A128GCM', 'A256GCM'],
    });
    if (protectedHeader.alg !== 'ECDH-ES') throw new Error('unexpected alg');
    return JSON.parse(new TextDecoder().decode(plaintext));
  } catch (e) {
    throw new RootError('MALFORMED', 'response could not be decrypted', (e as Error).message);
  }
}

function walletError(error: unknown): RootError {
  const code = typeof error === 'string' && WALLET_ERRORS.has(error) ? error : 'unknown_error';
  return new RootError('ROOT_INVALID', `the wallet returned ${code}`);
}

/**
 * What both transports share once the response is known to answer this request: the wallet's error, the
 * presentations, the root, the binding to the request (mandate, nonce, and the audience through `checkAudience`),
 * the deferred network checks, and last the session, consumed so the response cannot be redeemed twice.
 */
async function finishMandateResponse(
  payload: Record<string, unknown>,
  session: MandateRequestSession,
  opts: MandateResponseOptions,
  checkAudience: (aud: unknown) => void,
): Promise<MandateResponseResult> {
  if (payload.error !== undefined) throw walletError(payload.error);

  const vp = payload.vp_token as Record<string, unknown> | undefined;
  const wanted = [PID_QUERY_ID, ...(session.extraQueries ?? [])];
  const presentations: Record<string, string> = {};
  if (!vp || typeof vp !== 'object' || Array.isArray(vp)) throw new RootError('MALFORMED', 'vp_token must be an object');
  for (const k of Object.keys(vp)) if (!wanted.includes(k)) throw new RootError('MALFORMED', 'vp_token contains an unrequested presentation');
  for (const id of wanted) {
    const list = vp[id];
    if (!Array.isArray(list) || list.length !== 1 || typeof list[0] !== 'string') {
      throw new RootError('MALFORMED', `vp_token must contain exactly one presentation for ${id}`);
    }
    presentations[id] = list[0];
  }

  const root: RootAuthorization = { transaction_data: session.transactionData, presentation: presentations[PID_QUERY_ID] };
  if (session.mandate) root.mandate = session.mandate;
  const extra = Object.fromEntries(Object.entries(presentations).filter(([k]) => k !== PID_QUERY_ID));
  if (Object.keys(extra).length) root.presentations = extra;
  // Everything that needs the network (certificate revocation, status lists) is deferred until the response
  // is known to answer this request: otherwise anyone who saw the request could make this service fetch.
  const verified = await verifyRoot(root, {
    ...opts,
    certificateRevocation: undefined,
    pidStatus: opts.pidStatus === 'skip' ? 'skip' : 'defer',
    attestationStatus: 'defer',
  });
  if (verified.scaResponseMode !== undefined && verified.scaResponseMode !== session.responseMode) {
    throw new RootError('ROOT_INVALID', 'the SCA key binding names another response mode');
  }
  if (verified.mandate.id !== session.mandateId) throw new RootError('TX_DATA_MISMATCH', 'the response is for another mandate');
  if (verified.keyBinding.nonce !== session.nonce) throw new RootError('ROOT_INVALID', 'key binding nonce does not match the request');
  // The key binding iat becomes approvedAt: one before the request existed would put a false approval time
  // in the root and in the audit log. The library already refuses one in the future.
  if (!Number.isFinite(verified.keyBinding.iat) || verified.keyBinding.iat < session.createdAt - (opts.skewSeconds ?? 60)) {
    throw new RootError('ROOT_INVALID', 'the key binding was signed before the request was made');
  }
  checkAudience(verified.keyBinding.aud);
  const revocation = opts.certificateRevocation;
  if (revocation && revocation.policy !== 'off' && verified.pidCertificateChain) {
    try {
      await checkChainRevocation(verified.pidCertificateChain, revocation, opts.now);
    } catch (e) {
      if (e instanceof TrustError) throw new RootError('PID_ISSUER_UNTRUSTED', 'PID provider not trusted', e.message);
      throw e;
    }
  }
  if (verified.pidStatus) {
    await checkPidStatus(verified.pidStatus, verified.pidIssuer, opts);
    delete verified.pidStatus;
  }
  for (const c of verified.deferredCertificates ?? []) await checkAttestationCertificates(c, opts.now);
  delete verified.deferredCertificates;
  for (const d of verified.deferredStatus ?? []) await checkAttestationStatus(d, opts);
  delete verified.deferredStatus;
  if (!(await opts.sessions.consume(`openid4vp:${session.state}`))) {
    throw new RootError('REPLAY', 'this request has already been answered');
  }
  return { root, verified };
}
