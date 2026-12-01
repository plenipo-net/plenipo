/**
 * IT-Wallet profiles (experimental): mandate requests shaped for the Italian IT-Wallet System.
 *
 * `it-wallet-1` follows the IT-Wallet technical specification 1.4.7 (September 2026), the version in use:
 * - remote flow on OpenID4VP 1.0 with a signed request object, a DCQL query and response_mode
 *   direct_post.jwt, the response encrypted with ECDH-ES on P-256 and AES-GCM;
 * - client identifier prefixes `openid_federation` and `x509_hash`; these profiles build `x509_hash`,
 *   `openid_federation` needs a federation entity and is not implemented yet;
 * - transaction_data as an optional request parameter, its hashes in `transaction_data_hashes` of the
 *   SD-JWT VC key binding JWT, which is how a `plenipo_mandate` is already bound;
 * - PID as SD-JWT VC of type `urn:eudi:pid:it:1`.
 *
 * `it-wallet-2` follows the EUDIW path of version 1.5.0 (pre-release, November 2026), the baseline for
 * notifying IT-Wallet as a European Digital Identity Wallet. On top of `it-wallet-1`, from the remote flow
 * of 1.5.0 and ETSI TS 119 472-2: `iss` equal to the client identifier, a nonce of at least 32
 * characters, A128GCM and A256GCM both listed, `verifier_info` with the registrar dataset and the
 * registration certificate (WRPRC), `trusted_authorities` of type `etsi_tl` in every DCQL query, and the
 * `eu-eaap://` invocation scheme. The signing certificate must be the access certificate (WRPAC), with its
 * chain up to and excluding the trust anchor.
 *
 * What is not known: whether an IT-Wallet app shows a `plenipo_mandate` to the person and signs it, or
 * refuses the request. Nothing in these profiles has run against an Italian wallet. Under 1.5.0 a PID is
 * issued only once the wallet is notified; until then national identification uses the IT-Wallet ID on the
 * `openid_federation` path, which these profiles do not cover.
 */
import { createHash } from 'node:crypto';
import { decodeJwt, decodeProtectedHeader } from 'jose';
import { X509Certificate } from 'node:crypto';
import { DEFAULT_CLAIM_PURPOSES, x509HashClientId, type MandateRequestOptions, type TrustedAuthority, type VerifierInfo } from './openid4vp.js';
import type { SigningKey } from './signer.js';
import type { Mandate } from './types.js';

export type { TrustedAuthority, VerifierInfo } from './openid4vp.js';

export const IT_WALLET_PROFILE = 'it-wallet-1';
/** Profile for the EUDIW path of the IT-Wallet specification 1.5.0. */
export const IT_WALLET_EUDIW_PROFILE = 'it-wallet-2';
export type ItWalletProfile = typeof IT_WALLET_PROFILE | typeof IT_WALLET_EUDIW_PROFILE;
/** PID type of the IT-Wallet specification (1.4.7 and 1.5.0). Not yet confirmed against an issued PID. */
export const IT_WALLET_PID_VCT = 'urn:eudi:pid:it:1';
/** PID type that 1.5.0 allows national implementations to use before full EUDIW operability. */
export const IT_WALLET_PID_VCT_TRANSITIONAL = 'urn:it-wallet:pid:1';
/** Invocation scheme of the EUDIW path when the wallet publishes no HTTPS authorization endpoint (1.5.0). */
export const IT_WALLET_EUDIW_SCHEME = 'eu-eaap://';
/** Client identifier prefixes the IT-Wallet specification allows for relying parties. */
export const IT_WALLET_CLIENT_ID_PREFIXES: readonly string[] = Object.freeze(['openid_federation', 'x509_hash']);
/** Claims asked by default: the names for the record and a stable identifier for the principal. */
export const IT_WALLET_DEFAULT_CLAIMS: readonly string[] = Object.freeze(['given_name', 'family_name', 'personal_administrative_number']);
/**
 * Claims for `principal_id` under these profiles, in order of preference: the IT-Wallet specification 1.5.0
 * makes `personal_administrative_number` or `tax_id_code` the primary identity matching key. Pass as
 * `idClaims` to `principalIdentity`, `AuditLog` or `toOpaInput`.
 */
export const IT_WALLET_PRINCIPAL_ID_CLAIMS: readonly string[] = Object.freeze(['personal_administrative_number', 'tax_id_code']);
/** Members the registrar dataset of `verifier_info` must carry on the EUDIW path (1.5.0). */
export const IT_WALLET_REGISTRAR_DATASET_MEMBERS: readonly string[] = Object.freeze([
  'identifier',
  'srvDescription',
  'registryURI',
  'intendedUseIdentifier',
  'purpose',
  'policyURI',
]);

export interface ItWalletRequestInput {
  /** `it-wallet-1` (specification 1.4.7, default) or `it-wallet-2` (1.5.0, EUDIW path). */
  profile?: ItWalletProfile;
  mandate: Mandate;
  /** Where the wallet posts its response. */
  responseUri: string;
  /** Signs the request object. The client identifier is the x509_hash of `x5c[0]`; under it-wallet-2 that is the WRPAC. */
  signer: { key: SigningKey; x5c: string[] };
  /** PID claims to request. Default `IT_WALLET_DEFAULT_CLAIMS`. Each needs a purpose. */
  disclose?: string[];
  /** Purposes for claims beyond those Plenipo relies on. */
  claimPurposes?: Record<string, string>;
  /** Accepted PID types. Default `[IT_WALLET_PID_VCT]`. */
  pidVcts?: string[];
  lifetimeSeconds?: number;
  /** it-wallet-2: the registrar dataset and the registration certificate (WRPRC), as `verifier_info`. */
  verifierInfo?: VerifierInfo[];
  /** it-wallet-2: the ETSI trusted lists the PID must chain to, as DCQL `trusted_authorities`. */
  trustedAuthorities?: TrustedAuthority[];
}

/**
 * Options for `createMandateRequest` under an IT-Wallet profile: x509_hash client identifier from the
 * signing certificate, encrypted response, the Italian PID type, and a stated purpose for every claim.
 * Under it-wallet-2 also `verifier_info` and `trusted_authorities`, which it refuses to leave out.
 */
export function itWalletRequestOptions(input: ItWalletRequestInput): MandateRequestOptions {
  const profile = input.profile ?? IT_WALLET_PROFILE;
  if (profile !== IT_WALLET_PROFILE && profile !== IT_WALLET_EUDIW_PROFILE) throw new Error(`unknown IT-Wallet profile ${String(profile)}`);
  const leaf = input.signer?.x5c?.[0];
  if (!leaf) throw new Error(`profile ${profile} needs a signer with its certificate in x5c`);
  if (profile === IT_WALLET_EUDIW_PROFILE) {
    const problems = verifierInfoProblems(input.verifierInfo);
    if (problems.length) throw new Error(`profile it-wallet-2 needs verifierInfo: ${problems.join('; ')}`);
    if (!input.trustedAuthorities?.some((t) => t?.type === 'etsi_tl' && Array.isArray(t.values) && t.values.length > 0)) {
      throw new Error('profile it-wallet-2 needs trustedAuthorities with an etsi_tl entry');
    }
  }
  return {
    mandate: input.mandate,
    clientId: x509HashClientId(leaf),
    responseUri: input.responseUri,
    signer: input.signer,
    encryptResponse: true,
    transactionDataType: 'plenipo_mandate',
    pidVcts: input.pidVcts ?? [IT_WALLET_PID_VCT],
    disclose: input.disclose ?? [...IT_WALLET_DEFAULT_CLAIMS],
    claimPurposes: { ...DEFAULT_CLAIM_PURPOSES, ...(input.claimPurposes ?? {}) },
    requireClaimPurposes: true,
    ...(input.lifetimeSeconds !== undefined ? { lifetimeSeconds: input.lifetimeSeconds } : {}),
    ...(profile === IT_WALLET_EUDIW_PROFILE ? { verifierInfo: input.verifierInfo, trustedAuthorities: input.trustedAuthorities } : {}),
  };
}

/** Verifier settings matching the profiles: accept the Italian PID type. */
export function itWalletVerifyDefaults(pidVcts: string[] = [IT_WALLET_PID_VCT]): { acceptedPidVcts: string[]; acceptedVcts: string[] } {
  return { acceptedPidVcts: [...pidVcts], acceptedVcts: [...pidVcts] };
}

function isMultiLangString(v: unknown): boolean {
  return (
    Array.isArray(v) &&
    v.length > 0 &&
    v.every((e) => typeof e === 'object' && e !== null && typeof (e as { lang?: unknown }).lang === 'string' && typeof (e as { value?: unknown }).value === 'string' && (e as { value: string }).value.length > 0)
  );
}

function verifierInfoProblems(list: unknown): string[] {
  if (!Array.isArray(list) || list.length === 0) return ['verifier_info is missing'];
  const problems: string[] = [];
  const dataset = list.filter((v) => v?.format === 'registrar_dataset');
  const cert = list.filter((v) => v?.format === 'registration_cert');
  if (dataset.length !== 1) problems.push('verifier_info needs exactly one registrar_dataset');
  else {
    const data = dataset[0].data;
    if (typeof data !== 'object' || data === null || Array.isArray(data)) problems.push('registrar_dataset data must be an object');
    else {
      for (const m of IT_WALLET_REGISTRAR_DATASET_MEMBERS) if ((data as Record<string, unknown>)[m] === undefined) problems.push(`registrar_dataset lacks ${m}`);
      for (const m of ['srvDescription', 'purpose']) {
        const v = (data as Record<string, unknown>)[m];
        if (v !== undefined && !isMultiLangString(v)) problems.push(`registrar_dataset ${m} must be a MultiLangString list`);
      }
    }
  }
  if (cert.length !== 1) problems.push('verifier_info needs exactly one registration_cert');
  else if (typeof cert[0].data !== 'string' || !/^[A-Za-z0-9_.~-]+$/.test(cert[0].data)) problems.push('registration_cert data must be the base64url WRPRC');
  if (list.some((v) => v && typeof v === 'object' && 'credential_ids' in v)) problems.push('verifier_info must not contain credential_ids');
  return problems;
}

function isSelfSigned(b64: string): boolean {
  try {
    const c = new X509Certificate(Buffer.from(b64, 'base64'));
    return c.subject === c.issuer && c.verify(c.publicKey);
  } catch {
    return false;
  }
}

/**
 * Checks built request parameters, and the signed request object, against the rules of the Italian remote
 * flow that the profile knows. Returns the problems found; empty means none of these rules is broken, not
 * that a wallet will accept the request.
 */
export function itWalletRequestProblems(
  params: Record<string, unknown>,
  requestObject?: string,
  opts: { profile?: ItWalletProfile } = {},
): string[] {
  const profile = opts.profile ?? IT_WALLET_PROFILE;
  const problems: string[] = [];
  const clientId = params.client_id;
  const prefix = typeof clientId === 'string' ? clientId.slice(0, Math.max(0, clientId.indexOf(':'))) : '';
  if (!IT_WALLET_CLIENT_ID_PREFIXES.includes(prefix)) problems.push(`client_id prefix must be one of ${IT_WALLET_CLIENT_ID_PREFIXES.join(', ')}`);
  if (params.response_mode !== 'direct_post.jwt') problems.push('response_mode must be direct_post.jwt');
  if (params.response_type !== 'vp_token') problems.push('response_type must be vp_token');
  const dcql = params.dcql_query as { credentials?: unknown } | undefined;
  const queries = dcql && Array.isArray(dcql.credentials) ? (dcql.credentials as Record<string, unknown>[]) : [];
  if (queries.length === 0) problems.push('a DCQL query is required');
  else if (queries.some((c) => c?.format !== 'dc+sd-jwt')) problems.push('every credential query must ask for dc+sd-jwt');
  const minNonce = profile === IT_WALLET_EUDIW_PROFILE ? 32 : 16;
  if (typeof params.nonce !== 'string' || params.nonce.length < minNonce) problems.push(`nonce must be a string of at least ${minNonce} characters`);
  if (!Array.isArray(params.transaction_data) || params.transaction_data.length === 0) problems.push('transaction_data is missing');
  else if (params.transaction_data.some((t) => typeof t !== 'string' || !/^[A-Za-z0-9_-]+$/.test(t))) problems.push('transaction_data entries must be base64url strings');
  const signed = typeof requestObject === 'string' && requestObject.split('.').length === 3;
  if (!signed) problems.push('the request object must be signed');
  if (profile !== IT_WALLET_EUDIW_PROFILE) return problems;

  if (prefix !== 'x509_hash') problems.push('the EUDIW path uses the x509_hash client identifier prefix');
  for (const p of verifierInfoProblems(params.verifier_info)) problems.push(p);
  if (queries.length && queries.some((q) => !Array.isArray(q?.trusted_authorities) || !(q.trusted_authorities as TrustedAuthority[]).some((t) => t?.type === 'etsi_tl' && Array.isArray(t.values) && t.values.length > 0))) {
    problems.push('every DCQL query needs trusted_authorities of type etsi_tl');
  }
  const cm = params.client_metadata as { jwks?: { keys?: Record<string, unknown>[] }; encrypted_response_enc_values_supported?: unknown } | undefined;
  const keys = cm?.jwks?.keys ?? [];
  if (keys.length === 0) problems.push('client_metadata.jwks must carry the response encryption key');
  if (keys.some((k) => typeof k.kid !== 'string' || typeof k.use !== 'string')) problems.push('every client_metadata key needs kid and use');
  if (new Set(keys.map((k) => k.kid)).size !== keys.length) problems.push('client_metadata key ids must be unique');
  const enc = Array.isArray(cm?.encrypted_response_enc_values_supported) ? cm!.encrypted_response_enc_values_supported : [];
  if (!['A128GCM', 'A256GCM'].every((e) => (enc as unknown[]).includes(e))) problems.push('client_metadata must list both A128GCM and A256GCM');
  if (signed) {
    try {
      const h = decodeProtectedHeader(requestObject!);
      const p = decodeJwt(requestObject!);
      if (h.alg !== 'ES256') problems.push('the request object must be signed with ES256');
      if (h.typ !== 'oauth-authz-req+jwt') problems.push('the request object typ must be oauth-authz-req+jwt');
      if (!Array.isArray(h.x5c) || h.x5c.length === 0) problems.push('the request object needs x5c with the WRPAC first');
      else {
        if (typeof clientId === 'string' && x509HashClientId(h.x5c[0]) !== clientId) problems.push('client_id is not the hash of the first x5c certificate');
        if (h.x5c.length > 1 && isSelfSigned(h.x5c[h.x5c.length - 1])) problems.push('x5c must not include the trust anchor');
      }
      if (p.iss !== clientId) problems.push('iss must equal the prefix-qualified client_id');
      if (p.client_id !== clientId) problems.push('the request object client_id differs from the request');
      if (typeof p.aud !== 'string' || p.aud.length === 0) problems.push('the request object needs aud');
      if (typeof p.iat !== 'number') problems.push('the request object needs iat');
      if (typeof p.exp !== 'number' || (typeof p.iat === 'number' && p.exp <= p.iat)) problems.push('the request object needs an exp after iat');
    } catch {
      problems.push('the request object cannot be decoded');
    }
  }
  return problems;
}

/** How a relying party ties the presented identity attributes to one natural person (1.5.0, identity matching). */
export interface ItWalletIdentityMatch {
  /** `unique_identifier`: a national identifier was presented. `attributes`: attribute-based binding. */
  method: 'unique_identifier' | 'attributes';
  /** The claim used, for `unique_identifier`. */
  claim?: 'personal_administrative_number' | 'tax_id_code';
  /** The matching key: the identifier itself, or a hash of the normalised minimum attribute set. */
  key: string;
}

function normalise(s: string): string {
  return s
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * The identity matching key of the IT-Wallet specification 1.5.0 for a PID or an IT-Wallet ID, from the
 * claims presented. With `personal_administrative_number` or `tax_id_code`, that identifier (in this order
 * of preference). Without one, attribute-based binding over `family_name`, `given_name`, the date of birth
 * (`birth_date` or `birthdate`, ISO 8601) and `place_of_birth`, after normalising case, whitespace and
 * diacritics. Returns null when that minimum set is incomplete: a subset of it must not be treated as a
 * match. Use the key to find a stored user record; a key that matches more than one record is not a match.
 */
export function itWalletIdentityMatch(claims: Record<string, unknown>): ItWalletIdentityMatch | null {
  for (const claim of ['personal_administrative_number', 'tax_id_code'] as const) {
    const v = claims[claim];
    if (typeof v === 'string' && v.trim().length > 0) return { method: 'unique_identifier', claim, key: v.trim() };
  }
  const given = claims.given_name;
  const family = claims.family_name;
  const birth = claims.birth_date ?? claims.birthdate;
  const place = claims.place_of_birth;
  if (typeof given !== 'string' || typeof family !== 'string' || !normalise(given) || !normalise(family)) return null;
  if (typeof birth !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(birth) || Number.isNaN(Date.parse(`${birth}T00:00:00Z`))) return null;
  if (typeof place !== 'object' || place === null || Array.isArray(place)) return null;
  const p: Record<string, string> = {};
  for (const m of ['country', 'region', 'locality']) {
    const v = (place as Record<string, unknown>)[m];
    if (typeof v === 'string' && normalise(v)) p[m] = normalise(v);
  }
  if (Object.keys(p).length === 0) return null;
  const canonical = JSON.stringify([normalise(family), normalise(given), birth, p.country ?? '', p.region ?? '', p.locality ?? '']);
  return { method: 'attributes', key: createHash('sha256').update(canonical).digest('base64url') };
}
