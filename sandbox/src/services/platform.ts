/**
 * Agent platform: where a person's AI agents live. It asks the person's wallet to approve mandates
 * over OpenID4VP, keeps the agents' keys, signs their invocations, creates sub-delegations, and
 * publishes the status list through which the person revokes or suspends a mandate.
 *
 * The platform is not trusted by the bank: it signs whatever its agents ask, and every limit is
 * enforced by the bank's verifier. That is the point of the demo.
 */
import { randomUUID } from 'node:crypto';
import { X509Certificate } from 'node:crypto';
import { exportJWK, generateKeyPair, importPKCS8, type CryptoKey, type JWK } from 'jose';
import QRCode from 'qrcode';
import {
  authorizationRequestUrl,
  createInvocation,
  createMandate,
  createPaymentConfirmation,
  createMandateRequest,
  MAX_CONFIRMATION_SECONDS,
  signCompactJwt,
  signMandateRequestObject,
  PID_VCT,
  x509HashClientId,
  delegateMandate,
  generateAgentKey,
  handleDcApiMandateResponse,
  handleMandateResponse,
  dcApiAudience,
  dcApiOriginProblems,
  IDEMPOTENCY_KEY_RE,
  InMemoryNonceStore,
  nowSeconds,
  RootError,
  sha256,
  StatusListPublisher,
  type AgentKey,
  type DcApiAnswer,
  type DigitalCredentialRequest,
  type MandateResponseOptions,
  type MandateResponseResult,
  type Amount,
  type RootAuthorization,
  type Mandate,
  type MandateChain,
  type MandateRequestSession,
  type StatusFetcher,
  type MandateSessionStore,
  type NonceStore,
  type StatusReference,
  type TrustConfig,
  type TrustedIssuer,
} from 'plenipo';
import { createTestCertificateAuthority } from 'plenipo/testing';
import { IT_WALLET_DEFAULT_CLAIMS, IT_WALLET_EUDIW_SCHEME, IT_WALLET_PID_VCT, type VerifierInfo } from 'plenipo/experimental';

type ItProfile = 'it-wallet-1' | 'it-wallet-2';
/** Stands in for the ETSI trusted list of PID providers that profile it-wallet-2 names in the DCQL query (simulated). */
/** Longest time a payment confirmation request stays open, in seconds (the confirmation itself lasts 10 minutes). */
const CONFIRMATION_REQUEST_SECONDS = 300;
const SANDBOX_TRUSTED_LIST = 'https://trusted-list.sandbox.plenipo.net/pid-providers';
import type { ClaimDisclosure } from 'plenipo';
import { counterpartyLabel, formatEuro, formatTime, payeeAccounts, periodLimits, PRESETS, scopeLine, type MandateSpec } from '../catalog.js';
import { EventLog, eventsHandler } from '../events.js';
import { escapeHtml, HttpError, listen, readFields, redirect, Router, scriptString, sendHtml, sendJson, sendText, type Request, type RunningServer } from '../http.js';
import { autoRefresh, page } from '../ui/layout.js';

export interface PlatformOptions {
  host: string;
  port: number;
  /** Base URL wallets use to reach request_uri and response_uri. */
  publicUrl?: string;
  /** https origin that signs and serves the mandate status list; its host is the client_id DNS name. */
  origin: string;
  /** CA certificates of the PID providers this platform accepts. */
  pidTrustAnchors: string[];
  /** Extra PID providers trusted by explicit key (level 2, e.g. a walt.id issuer). */
  pidTrustedIssuers?: TrustedIssuer[];
  /** Who may sign PID status lists served from another origin than the PID `iss` (e.g. the EU test issuer). */
  pidStatusTrust?: TrustConfig;
  statusFetcher: StatusFetcher;
  /** URL of the sandbox wallet, to offer a one-click link next to the QR code. */
  walletUrl?: string;
  /** Request object signer for x509_san_dns; generated under a test CA when absent. */
  requestSigner?: { key: CryptoKey; x5c: string[] };
  /**
   * The CA of `requestSigner`, published at /rp-ca.pem so a wallet can be built to trust it (the EUDI
   * reference wallet forks read it there). Ignored when the signer is generated: its own CA is published.
   */
  requestSignerAnchorPem?: string;
  /** Status list token `ttl` hint, in seconds. */
  statusTtlSeconds?: number;
  /** Ask for the response encrypted to the platform (direct_post.jwt). Default true. */
  encryptResponse?: boolean;
  /** The bank's host name, used by the mandate templates. */
  bankHost: string;
  stores?: PlatformStores;
}

export interface MandateRecord {
  id: string;
  mandate: Mandate;
  chain: MandateChain;
  agentId: string;
  parentId?: string;
  depth: number;
  status?: StatusReference;
  state: 'active' | 'revoked' | 'suspended';
  principal: Record<string, unknown>;
  createdAt: string;
}

interface RequestRecord {
  id: string;
  agentId: string;
  mandate: Mandate;
  emandate: boolean;
  /** The client identifier the request was made under: x509_san_dns, or x509_hash under the IT-Wallet profiles. */
  clientId: string;
  /** `it-wallet-1` (specification 1.4.7) or `it-wallet-2` (1.5.0, EUDIW path): IT-Wallet remote flow, simulated. */
  profile?: ItProfile;
  /** What `signMandateRequestObject` needs to sign the request again with a wallet_nonce. */
  signing: { requestAudience: string; createdAt: number };
  /** Every claim the request asks for, with its purpose. */
  disclosure: ClaimDisclosure[];
  requestObject: string;
  params: Record<string, unknown>;
  state: 'pending' | 'active' | 'refused' | 'failed';
  error?: string;
  /** Set for a payment confirmation (`limits.confirm_above`): the mandate whose payment it confirms. */
  confirms?: string;
  /** For an approved confirmation: what the agent presents with the payment. */
  root?: RootAuthorization;
  createdAt: string;
  /** When the wallet can no longer answer, in seconds since the epoch (the request object's `exp`). */
  expiresAt: number;
  /**
   * The same mandate asked over the Digital Credentials API, made when a page first asks for it. Its session is
   * kept under `dc-api:<id>`; whichever of the two answers first approves the request.
   */
  dcApi?: Promise<DigitalCredentialRequest>;
}

/** Where the session of a request made over the Digital Credentials API is kept. */
const dcApiSessionId = (id: string) => `dc-api:${id}`;

/** A pending request past its expiry reads as expired; the stored state never changes for it. */
function shownState(r: RequestRecord, now = nowSeconds()): RequestRecord['state'] | 'expired' {
  return r.state === 'pending' && now > r.expiresAt ? 'expired' : r.state;
}

function utcTime(seconds: number): string {
  return new Date(seconds * 1000).toISOString().slice(11, 16) + ' UTC';
}

interface AgentRecord {
  id: string;
  name: string;
  publicJwk: JWK;
  /** Absent for agents that hold their own key ("bring your own key"): the platform cannot sign for them. */
  key?: AgentKey;
}

/** Where the platform keeps OpenID4VP sessions: in memory by default, or a shared store (see stores.ts). */
export interface PlatformStores {
  /** Request sessions between createMandateRequest and the wallet's POST. */
  requestSessions: MandateSessionStore;
  /** Single use of a wallet response; must not be the invocation nonce store. */
  responseSessions: NonceStore;
}

/** In-memory MandateSessionStore for one process. */
export class InMemoryMandateSessionStore implements MandateSessionStore {
  private readonly map = new Map<string, { session: MandateRequestSession; until: number }>();
  readonly retentionSeconds = 900;
  async put(id: string, session: MandateRequestSession, ttlSeconds = this.retentionSeconds): Promise<void> {
    this.map.set(id, { session, until: Date.now() + ttlSeconds * 1000 });
  }
  async get(id: string): Promise<MandateRequestSession | undefined> {
    const e = this.map.get(id);
    if (!e || e.until < Date.now()) return undefined;
    return e.session;
  }
  async delete(id: string): Promise<void> {
    this.map.delete(id);
  }
}

/** A public EC P-256 JWK, as an agent that holds its own key sends it. Private members are refused. */
export function parseAgentJwk(x: unknown): JWK {
  if (typeof x !== 'object' || x === null || Array.isArray(x)) throw new HttpError(400, 'agent_jwk must be a JWK object');
  const j = x as Record<string, unknown>;
  if ('d' in j) throw new HttpError(400, 'agent_jwk must be a public key: never send the private key');
  const b64 = /^[A-Za-z0-9_-]{43}$/;
  if (j.kty !== 'EC' || j.crv !== 'P-256' || typeof j.x !== 'string' || typeof j.y !== 'string' || !b64.test(j.x) || !b64.test(j.y)) {
    throw new HttpError(400, 'agent_jwk must be an EC P-256 public key');
  }
  return { kty: 'EC', crv: 'P-256', x: j.x, y: j.y };
}

export interface PlatformService extends RunningServer {
  clientId: string;
  /** The x509_hash client identifier of the same certificate, used under profile it-wallet-1. */
  itClientId: string;
  publicUrl: string;
  /** Public key that signs the mandate status list: the bank configures it in mandateStatusTrust. */
  statusSigner: TrustedIssuer;
  /** Trust anchor for request objects: the wallet configures it as a trusted relying party CA. */
  rpAnchorPem?: string;
  /**
   * Key binding audiences of roots approved over the Digital Credentials API (`origin:<origin>`): a bank that
   * accepts roots only from this platform lists them next to `clientId`.
   */
  dcApiAudiences: string[];
  events: EventLog;
}

/** Builds a request object signer from PEM text (level 2: a certificate whose DNS SAN is the public host). */
export async function loadRequestSigner(keyPem: string, chainPem: string): Promise<{ key: CryptoKey; x5c: string[] }> {
  const key = await importPKCS8(keyPem, 'ES256');
  const pems = chainPem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  if (pems.length === 0) throw new Error('no certificate in the request signer chain');
  const x5c = pems.map((p) => Buffer.from(new X509Certificate(p).raw).toString('base64'));
  return { key, x5c };
}

const ACTION_RE = /^(\*|[a-z0-9_-]+(\.[a-z0-9_-]+)*(\.\*)?)$/;
const HOST_RE = /^(\*\.)?([a-z0-9-]+\.)*[a-z0-9-]+$/;

/** Validates a scope coming from an API caller; the library validates the mandate again on creation. */
export function parseSpec(body: Record<string, unknown>): MandateSpec {
  const arr = (v: unknown, re: RegExp, name: string): string[] | undefined => {
    if (v === undefined) return undefined;
    if (!Array.isArray(v) || v.length === 0 || v.length > 20 || !v.every((x) => typeof x === 'string' && re.test(x))) {
      throw new HttpError(400, `invalid ${name}`);
    }
    return v as string[];
  };
  const int = (v: unknown, name: string): number | undefined => {
    if (v === undefined) return undefined;
    if (!Number.isSafeInteger(v) || (v as number) < 0) throw new HttpError(400, `invalid ${name}`);
    return v as number;
  };
  const actions = arr(body.actions, ACTION_RE, 'actions');
  if (!actions) throw new HttpError(400, 'actions required');
  let limits: MandateSpec['limits'];
  if (body.limits !== undefined) {
    const l = body.limits as Record<string, unknown>;
    if (typeof l !== 'object' || l === null || typeof l.currency !== 'string' || !/^[A-Z]{3}$/.test(l.currency)) {
      throw new HttpError(400, 'invalid limits');
    }
    limits = {
      currency: l.currency,
      per_operation: int(l.per_operation, 'per_operation'),
      total: int(l.total, 'total'),
      per_day: int(l.per_day, 'per_day'),
      per_week: int(l.per_week, 'per_week'),
      per_month: int(l.per_month, 'per_month'),
      max_operations: int(l.max_operations, 'max_operations'),
      confirm_above: int(l.confirm_above, 'confirm_above'),
    };
    if (limits.per_operation === undefined) delete limits.per_operation;
    if (limits.total === undefined) delete limits.total;
    for (const k of ['per_day', 'per_week', 'per_month'] as const) if (limits[k] === undefined) delete limits[k];
    if (limits.max_operations === undefined) delete limits.max_operations;
    if (limits.confirm_above === undefined) delete limits.confirm_above;
  }
  const purpose = body.purpose === undefined ? undefined : String(body.purpose).slice(0, 300);
  const counterparties = arr(body.counterparties, HOST_RE, 'counterparties');
  let accounts: MandateSpec['accounts'];
  if (body.accounts !== undefined) {
    const a = body.accounts as unknown;
    if (!Array.isArray(a) || a.length === 0 || a.length > 20 || !a.every((x) => typeof x === 'object' && x !== null && typeof (x as Record<string, unknown>).iban === 'string' && typeof (x as Record<string, unknown>).name === 'string')) {
      throw new HttpError(400, 'invalid accounts');
    }
    accounts = a.map((x) => ({ iban: String((x as Record<string, unknown>).iban), name: String((x as Record<string, unknown>).name) }));
  } else if (body.payee_accounts === true) {
    // The accounts of the payees in the bank register, which the person then sees and approves in the wallet.
    if (!counterparties) throw new HttpError(400, 'payee_accounts needs counterparties');
    try {
      accounts = payeeAccounts(counterparties);
    } catch (e) {
      throw new HttpError(400, (e as Error).message);
    }
  }
  return {
    actions,
    counterparties,
    ...(accounts ? { accounts } : {}),
    limits,
    ttlSeconds: int(body.ttl_seconds, 'ttl_seconds'),
    maxDepth: int(body.max_depth, 'max_depth'),
    purpose,
  };
}

function parseAmount(v: unknown): Amount | undefined {
  if (v === undefined) return undefined;
  const a = v as Record<string, unknown>;
  if (typeof a !== 'object' || a === null || typeof a.currency !== 'string' || typeof a.value !== 'number') {
    throw new HttpError(400, 'invalid amount');
  }
  return { value: a.value, currency: a.currency };
}

/** Shown only where the browser offers the Digital Credentials API with signed OpenID4VP requests. */
const DC_API_BUTTON = `<div id="dc-api" hidden><p><button class="primary" type="button">Approve with a wallet on this device</button></p>
<p class="muted" style="font-size:13px">Through the browser's Digital Credentials API: the wallet checks that this request comes from this page.</p></div>
<p id="dc-api-msg" class="muted" aria-live="polite"></p>`;

/**
 * Reloads the page every 2 seconds while the request is pending, except while the wallet is open; shows the
 * Digital Credentials API button when the browser supports it, and posts the wallet's answer to the platform.
 */
function dcApiScript(id: string): string {
  const base = scriptString(`/requests/${encodeURIComponent(id)}`);
  return `<script>(function(){var busy=false,base=${base};
setInterval(function(){if(!busy)location.reload()},2000);
document.addEventListener('DOMContentLoaded',function(){
var box=document.getElementById('dc-api'),msg=document.getElementById('dc-api-msg');
if(!box||typeof DigitalCredential==='undefined'||!navigator.credentials)return;
if(typeof DigitalCredential.userAgentAllowsProtocol==='function'&&!DigitalCredential.userAgentAllowsProtocol('openid4vp-v1-signed'))return;
var button=box.querySelector('button'),others=document.getElementById('other-ways');box.hidden=false;
// While the wallet is open, only the progress shows: the button and the other ways come back if it fails.
function show(on){button.style.display=on?'':'none';if(others)others.style.display=on?'':'none'}
async function post(path,body){var r=await fetch(base+path,{method:'POST',headers:body?{'content-type':'application/json'}:{},body:body?JSON.stringify(body):undefined});
var j=await r.json().catch(function(){return{}});if(!r.ok)throw new Error(j.error||('HTTP '+r.status));return j}
button.onclick=async function(){busy=true;show(false);msg.textContent='Waiting for the wallet…';
try{var req=await post('/dc-api');
var c=await navigator.credentials.get({digital:req.digital,mediation:'required'});
msg.textContent='Checking the answer…';
await post('/dc-api/response',{protocol:c.protocol,data:c.data});msg.textContent='Approved.';location.reload()}
catch(e){msg.textContent='Not approved ('+((e&&e.message)||e)+'). You can try again or scan the QR code.';busy=false;show(true)}}})})()</script>`;
}

export async function startPlatform(opts: PlatformOptions): Promise<PlatformService> {
  const events = new EventLog('platform');
  const clientDns = new URL(opts.origin).hostname;
  const clientId = `x509_san_dns:${clientDns}`;
  // The Digital Credentials API binds a request to the origins of the pages that may use it: here only the
  // platform's own origin, from its configuration, never from the caller (#117). Off when it is not https.
  const dcApiOrigins = dcApiOriginProblems([opts.origin]).length === 0 ? [opts.origin] : [];
  // Profile it-wallet-1 identifies the platform by the hash of the same certificate (set once the signer is known).
  let itClientId = '';

  let signer = opts.requestSigner;
  let rpAnchorPem: string | undefined = opts.requestSigner ? opts.requestSignerAnchorPem : undefined;
  if (!signer) {
    const rpCa = await createTestCertificateAuthority('Sandbox Relying Party CA');
    // clientAuth EKU: walt.id checks the client-auth usage of x509_san_dns request object certificates.
    const leaf = await rpCa.issueLeaf(opts.origin, { eku: { usages: ['1.3.6.1.5.5.7.3.2'] } });
    signer = { key: leaf.privateKey as unknown as CryptoKey, x5c: leaf.x5c };
    rpAnchorPem = rpCa.anchorPem;
  }
  itClientId = x509HashClientId(signer.x5c![0]);

  const statusKeys = await generateKeyPair('ES256', { extractable: true });
  const statusJwk = await exportJWK(statusKeys.publicKey);
  const statusSigner: TrustedIssuer = { iss: opts.origin, jwk: { kty: statusJwk.kty, crv: statusJwk.crv, x: statusJwk.x, y: statusJwk.y } as JWK };
  const publisher = new StatusListPublisher({
    uri: `${opts.origin}/status/mandates`,
    signingKey: statusKeys.privateKey,
    iss: opts.origin,
    ttlSeconds: opts.statusTtlSeconds ?? 30,
    lifetimeSeconds: 3600,
  });

  const agents = new Map<string, AgentRecord>();
  const mandates = new Map<string, MandateRecord>();
  const requests = new Map<string, RequestRecord>();
  // A store of its own for OpenID4VP sessions: the state is visible to anyone who sees the request.
  const stores: PlatformStores = opts.stores ?? { requestSessions: new InMemoryMandateSessionStore(), responseSessions: new InMemoryNonceStore() };
  const router = new Router();
  const running = await listen(router, opts.host, opts.port);
  const publicUrl = (opts.publicUrl ?? running.url).replace(/\/$/, '');

  async function newAgent(name: string, ownJwk?: JWK): Promise<AgentRecord> {
    const id = `agent-${randomUUID().slice(0, 8)}`;
    const label = name.slice(0, 60) || 'Agent';
    let a: AgentRecord;
    if (ownJwk) a = { id, name: label, publicJwk: ownJwk };
    else {
      const key = await generateAgentKey();
      a = { id, name: label, publicJwk: key.publicJwk, key };
    }
    agents.set(a.id, a);
    return a;
  }

  /**
   * How long a confirmation request stays open: half of what is left of the confirmation (at most 5 minutes),
   * so a confirmation approved at the last moment still leaves as long again to make the payment.
   */
  function confirmationRequestSeconds(mandate: Mandate): number {
    const left = mandate.exp - Math.floor(Date.now() / 1000);
    return Math.max(60, Math.min(CONFIRMATION_REQUEST_SECONDS, Math.floor(left / 2)));
  }

  async function createRequest(
    agentName: string,
    spec: MandateSpec,
    o: { agentJwk?: JWK; emandate?: boolean; disclose?: string[]; profile?: ItProfile; confirmation?: { of: MandateRecord; mandate: Mandate } } = {},
  ): Promise<RequestRecord> {
    // A confirmation is asked for the agent that already holds the mandate: no new agent, no status entry.
    const agent = o.confirmation ? { id: o.confirmation.of.agentId, publicJwk: o.confirmation.mandate.agent.jwk } : await newAgent(agentName, o.agentJwk);
    const status = o.confirmation ? undefined : publisher.allocate();
    const mandate = o.confirmation?.mandate ?? createMandate({
      agentJwk: agent.publicJwk,
      actions: spec.actions,
      counterparties: spec.counterparties,
      ...(spec.accounts ? { accounts: spec.accounts } : {}),
      limits: spec.limits,
      ttlSeconds: spec.ttlSeconds ?? 7 * 24 * 3600,
      maxDepth: spec.maxDepth,
      purpose: spec.purpose,
      status,
    });
    const id = randomUUID();
    const it = o.profile === 'it-wallet-1' || o.profile === 'it-wallet-2';
    const it2 = o.profile === 'it-wallet-2';
    const req = await createMandateRequest({
      mandate,
      // A confirmation must still be valid when the person approves it: its request closes well before the
      // confirmation expires, leaving the agent time to make the payment.
      ...(o.confirmation ? { lifetimeSeconds: confirmationRequestSeconds(mandate) } : {}),
      clientId: it ? itClientId : clientId,
      responseUri: `${publicUrl}/response/${id}`,
      disclose: o.disclose ?? (it ? [...IT_WALLET_DEFAULT_CLAIMS, 'birthdate'] : ['given_name', 'family_name', 'birthdate']),
      claimPurposes: { birthdate: 'The bank matches the person to the account holder.' },
      // Profile it-wallet-1 (simulated): Italian PID type, encrypted response, a purpose for every claim.
      ...(it ? { pidVcts: [IT_WALLET_PID_VCT], requireClaimPurposes: true, encryptResponse: true } : { encryptResponse: opts.encryptResponse ?? true }),
      // Profile it-wallet-2 (IT-Wallet 1.5.0, EUDIW path, simulated): verifier_info with a registrar dataset and
      // a registration certificate the sandbox signs itself, and the trusted list the PID must chain to.
      ...(it2 ? { verifierInfo: await sandboxVerifierInfo(), trustedAuthorities: [{ type: 'etsi_tl', values: [SANDBOX_TRUSTED_LIST] }] } : {}),
      signer,
      // TS12 e-mandate, bound to the PID: the wallet shows a TS12 summary whose reference_number binds the
      // mandate by hash and whose purpose spells it out. TS12 itself binds e-mandates to an SCA attestation.
      ...(o.emandate ? { transactionDataType: 'emandate' as const, emandate: { credential: 'pid' as const } } : {}),
    });
    await stores.requestSessions.put(id, req.session);
    const record: RequestRecord = {
      id,
      agentId: agent.id,
      mandate,
      emandate: Boolean(o.emandate),
      clientId: it ? itClientId : clientId,
      ...(it ? { profile: o.profile } : {}),
      signing: { requestAudience: req.requestAudience, createdAt: req.session.createdAt },
      disclosure: req.disclosure,
      requestObject: req.requestObject!,
      params: req.params,
      state: 'pending',
      ...(o.confirmation ? { confirms: o.confirmation.of.id } : {}),
      createdAt: new Date().toISOString(),
      expiresAt: req.expiresAt,
    };
    requests.set(id, record);
    if (status) statusRefs.set(mandate.id, status);
    events.append(o.confirmation ? 'confirmation_requested' : 'mandate_requested', {
      request_id: id,
      mandate_id: mandate.id,
      ...(o.confirmation ? { confirms: o.confirmation.of.id } : {}),
      agent: o.confirmation ? agents.get(o.confirmation.of.agentId)?.name : (agent as { name?: string }).name,
      scope: scopeLine(mandate),
      purpose: mandate.purpose,
      ...(it ? { profile: `${o.profile} (simulated)` } : {}),
      claims: req.disclosure.map((d) => (d.purpose ? `${d.claim}: ${d.purpose}` : d.claim)),
    });
    return record;
  }
  const statusRefs = new Map<string, StatusReference>();

  /**
   * The registrar dataset and a registration certificate (WRPRC) for profile it-wallet-2. In the IT-Wallet
   * System both come from the registrar; here the platform signs the certificate with its own request key,
   * so a wallet can read it but must not trust it.
   */
  let verifierInfoCache: VerifierInfo[] | undefined;
  async function sandboxVerifierInfo(): Promise<VerifierInfo[]> {
    if (verifierInfoCache) return verifierInfoCache;
    const dataset = {
      identifier: publicUrl,
      srvDescription: [{ lang: 'en', value: 'Plenipo sandbox: mandates for software agents (simulated)' }],
      registryURI: `${publicUrl}/registrar (simulated)`,
      intendedUseIdentifier: `${publicUrl}/use/mandate`,
      purpose: [{ lang: 'en', value: 'Approve a mandate that limits what a software agent may do' }],
      policyURI: `${publicUrl}/privacy`,
    };
    const wrprc = await signCompactJwt(
      { sub: publicUrl, name: 'Plenipo sandbox platform', simulated: true, iat: nowSeconds(), ...dataset },
      { alg: 'ES256', typ: 'rc-rp+jwt', x5c: signer!.x5c },
      signer!.key,
    );
    verifierInfoCache = [
      { format: 'registrar_dataset', data: dataset },
      { format: 'registration_cert', data: wrprc },
    ];
    return verifierInfoCache;
  }

  function requestLinks(r: RequestRecord) {
    const requestUri = `${publicUrl}/request/${r.id}`;
    if (r.profile === 'it-wallet-2') {
      // EUDIW path: eu-eaap:// invocation, and request_uri_method=post so the wallet can send its wallet_nonce.
      const q = { client_id: r.clientId, request_uri: requestUri, request_uri_method: 'post' };
      const walletLink = opts.walletUrl ? `${opts.walletUrl}/authorize?${new URLSearchParams(q)}` : undefined;
      return { request_uri: requestUri, request_uri_method: 'post', authorization_url: `${IT_WALLET_EUDIW_SCHEME}?${new URLSearchParams(q)}`, wallet_url: walletLink };
    }
    const authorizationUrl = authorizationRequestUrl(r.clientId, requestUri);
    // The EUDI reference apps also answer their own scheme; Android matches its intent filter on a host.
    const eudiUrl = authorizationRequestUrl(r.clientId, requestUri, 'eudi-openid4vp://authorize');
    const walletLink = opts.walletUrl
      ? `${opts.walletUrl}/authorize?${new URLSearchParams({ client_id: r.clientId, request_uri: requestUri })}`
      : undefined;
    return { request_uri: requestUri, authorization_url: authorizationUrl, eudi_wallet_url: eudiUrl, wallet_url: walletLink };
  }

  function requestView(r: RequestRecord) {
    return {
      request_id: r.id,
      state: shownState(r),
      mandate_id: r.mandate.id,
      agent_id: r.agentId,
      error: r.error,
      expires_at: new Date(r.expiresAt * 1000).toISOString(),
      ...(r.profile ? { profile: r.profile } : {}),
      ...(r.confirms ? { confirms: r.confirms } : {}),
      ...(r.root ? { confirmation: r.root } : {}),
      claims: r.disclosure,
      ...requestLinks(r),
    };
  }

  function mandateView(m: MandateRecord) {
    return {
      id: m.id,
      state: effectiveState(m),
      own_state: m.state,
      depth: m.depth,
      parent_id: m.parentId,
      agent: agents.get(m.agentId)?.name,
      agent_id: m.agentId,
      principal: m.principal,
      mandate: m.mandate,
      created_at: m.createdAt,
    };
  }

  /** A mandate is only as valid as every mandate above it. */
  function effectiveState(m: MandateRecord): MandateRecord['state'] {
    let cur: MandateRecord | undefined = m;
    while (cur) {
      if (cur.state !== 'active') return cur.state;
      cur = cur.parentId ? mandates.get(cur.parentId) : undefined;
    }
    return 'active';
  }

  async function handleResponse(r: RequestRecord, body: Record<string, unknown>): Promise<void> {
    // An approved request is final: a second response (the link opened twice, a second device) is
    // answered with 409 and changes nothing, so it can never undo the approval.
    if (r.state === 'active') {
      events.append('response_ignored', { request_id: r.id, mandate_id: r.mandate.id, reason: 'request_already_used' });
      throw new HttpError(409, 'request_already_used');
    }
    if (typeof body.error === 'string' && body.response === undefined) {
      // An error response is not authenticated: anyone who saw the request could post one. It marks the
      // request as refused but does not consume the session, so a genuine approval still counts.
      const s = await stores.requestSessions.get(r.id);
      if (!s || body.state !== s.state) throw new HttpError(400, 'invalid_request');
      r.state = 'refused';
      r.error = /^[a-z_]{1,40}$/.test(body.error) ? body.error : 'unknown_error';
      // The wallet's reason, when it gives one (the IO app sends the title of its failure screen): printable
      // text only and short, since the event feed is public and the body is not authenticated.
      const description =
        typeof body.error_description === 'string'
          ? body.error_description.replace(/[^\p{L}\p{N}\p{P}\p{Zs}]/gu, ' ').replace(/\s+/g, ' ').trim().slice(0, 160)
          : '';
      events.append('mandate_refused', { request_id: r.id, mandate_id: r.mandate.id, error: r.error, ...(description ? { error_description: description } : {}) });
      return;
    }
    const payload: Record<string, unknown> = { ...body };
    if (typeof payload.vp_token === 'string') {
      try {
        payload.vp_token = JSON.parse(payload.vp_token);
      } catch {
        throw new HttpError(400, 'invalid_request');
      }
    }
    await verifyAndApprove(r, r.id, (session, o) => handleMandateResponse(payload, session, o));
  }

  /** What every wallet answer is checked against, whichever way it came. */
  function responseOptions(): MandateResponseOptions {
    return {
      now: nowSeconds(),
      trustAnchors: opts.pidTrustAnchors,
      trustedIssuers: opts.pidTrustedIssuers,
      pidStatusTrust: opts.pidStatusTrust,
      statusFetcher: opts.statusFetcher,
      sessions: stores.responseSessions,
      // TS12 e-mandate roots are experimental and opt-in; the sandbox accepts them bound to the PID.
      emandate: { allowPidBinding: true },
      // EU PIDs, and the simulated Italian-style PIDs of profile it-wallet-1.
      acceptedVcts: [PID_VCT, IT_WALLET_PID_VCT],
    };
  }

  /**
   * Checks an answer against the session kept under `sessionId` and, when it holds, approves the request. Shared
   * by the wallet's POST to response_uri and by the answer a page gets from the Digital Credentials API.
   */
  async function verifyAndApprove(
    r: RequestRecord,
    sessionId: string,
    check: (session: MandateRequestSession, o: MandateResponseOptions) => Promise<MandateResponseResult>,
  ): Promise<void> {
    try {
      const session = await stores.requestSessions.get(sessionId);
      if (!session) throw new RootError('ROOT_INVALID', 'the request session has expired');
      const { root, verified } = await check(session, responseOptions());
      // The other way of answering may have approved the request while this answer was being checked.
      if (r.state === 'active') throw new RootError('REPLAY', 'the request was approved by another answer');
      r.state = 'active';
      if (r.confirms) {
        // A payment confirmation is not a mandate the agent acts under: the agent presents it with that payment.
        r.root = root;
        events.append('payment_confirmed', {
          request_id: r.id,
          confirms: r.confirms,
          person: `${verified.principal.given_name ?? ''} ${verified.principal.family_name ?? ''}`.trim(),
          scope: scopeLine(r.mandate),
        });
        return;
      }
      const record: MandateRecord = {
        id: r.mandate.id,
        mandate: r.mandate,
        chain: { root, delegations: [] },
        agentId: r.agentId,
        depth: 0,
        status: statusRefs.get(r.mandate.id),
        state: 'active',
        principal: verified.principal,
        createdAt: new Date().toISOString(),
      };
      mandates.set(record.id, record);
      events.append('mandate_approved', {
        request_id: r.id,
        mandate_id: record.id,
        depth: 0,
        agent: agents.get(r.agentId)?.name,
        person: `${verified.principal.given_name ?? ''} ${verified.principal.family_name ?? ''}`.trim(),
        pid_issuer: verified.pidIssuer,
        scope: scopeLine(r.mandate),
        mandate: r.mandate,
        tx_hash: sha256(root.transaction_data),
        ...(sessionId !== r.id ? { via: 'digital_credentials_api' } : {}),
      });
    } catch (e) {
      if (e instanceof RootError) {
        // Two responses racing: the one that lost must not mark an approved request as failed.
        if (r.state === 'active' || e.code === 'REPLAY') {
          events.append('response_ignored', { request_id: r.id, mandate_id: r.mandate.id, reason: 'request_already_used' });
          throw new HttpError(409, 'request_already_used');
        }
        r.state = 'failed';
        r.error = e.code;
        // The detail (which origin, which check) is what makes a run with a real wallet debuggable; the sandbox's
        // data is fictional, so it goes to the public feed as well as to the log.
        console.warn(`[platform] wallet response rejected: ${e.code}: ${e.message}${e.detail ? ` (${e.detail})` : ''}`);
        events.append('mandate_rejected', { request_id: r.id, mandate_id: r.mandate.id, code: e.code, reason: e.message, ...(e.detail ? { detail: e.detail } : {}) });
        throw new HttpError(400, 'invalid_request');
      }
      throw e;
    }
  }

  /**
   * Whether a page may ask for this request over the Digital Credentials API: the library allows it for signed,
   * encrypted requests of a `plenipo_mandate`, and the sandbox keeps the IT-Wallet profiles on their own flows.
   */
  function dcApiOffered(r: RequestRecord): boolean {
    return dcApiOrigins.length > 0 && !r.emandate && !r.profile && (opts.encryptResponse ?? true);
  }

  /**
   * The request over the Digital Credentials API for the same mandate, made once: same client, claims and expiry
   * as the QR code request, with `expected_origins` from the configuration and a session of its own.
   */
  function dcApiRequest(r: RequestRecord): Promise<DigitalCredentialRequest> {
    r.dcApi ??= (async () => {
      const req = await createMandateRequest({
        mandate: r.mandate,
        clientId: r.clientId,
        signer,
        dcApi: { origins: dcApiOrigins },
        lifetimeSeconds: Math.max(1, r.expiresAt - nowSeconds()),
        disclose: r.disclosure.map((d) => d.claim),
        claimPurposes: Object.fromEntries(r.disclosure.filter((d) => d.purpose).map((d) => [d.claim, d.purpose!])),
      });
      await stores.requestSessions.put(dcApiSessionId(r.id), req.session);
      events.append('request_fetched', { request_id: r.id, via: 'digital_credentials_api' });
      return req.digitalRequest!;
    })();
    // A failure is not kept: the next click tries again.
    r.dcApi.catch(() => {
      r.dcApi = undefined;
    });
    return r.dcApi;
  }

  async function delegate(parent: MandateRecord, agentName: string, spec: MandateSpec, ownJwk?: JWK): Promise<MandateRecord> {
    if (effectiveState(parent) !== 'active') throw new HttpError(409, 'parent mandate is not active');
    const parentAgent = agents.get(parent.agentId)!;
    if (!parentAgent.key) throw new HttpError(409, 'the parent agent holds its own key: it signs its delegations itself (delegateMandate)');
    const sub = await newAgent(agentName, ownJwk);
    const now = nowSeconds();
    const nbf = Math.max(now, parent.mandate.nbf);
    const exp = Math.min(nbf + (spec.ttlSeconds ?? 24 * 3600), parent.mandate.exp);
    const status = publisher.allocate();
    let child: Mandate;
    let jws: string;
    try {
      child = createMandate({
        agentJwk: sub.publicJwk,
        actions: spec.actions,
        counterparties: spec.counterparties,
        // A sub-agent pays the accounts the person approved, or fewer.
        ...((spec.accounts ?? parent.mandate.accounts) ? { accounts: spec.accounts ?? parent.mandate.accounts } : {}),
        limits: spec.limits,
        nbf,
        exp,
        maxDepth: spec.maxDepth,
        purpose: spec.purpose,
        status,
      });
      jws = await delegateMandate({ parent: parent.mandate, parentAgentKey: parentAgent.key.privateKey, child });
    } catch (e) {
      // The library refuses to sign a child that widens its parent; report why to the operator.
      events.append('delegation_refused', { parent_id: parent.id, agent: sub.name, reason: (e as Error).message });
      throw new HttpError(400, (e as Error).message);
    }
    const record: MandateRecord = {
      id: child.id,
      mandate: child,
      chain: { root: parent.chain.root, delegations: [...parent.chain.delegations, jws] },
      agentId: sub.id,
      parentId: parent.id,
      depth: parent.depth + 1,
      status,
      state: 'active',
      principal: parent.principal,
      createdAt: new Date().toISOString(),
    };
    mandates.set(record.id, record);
    events.append('mandate_delegated', {
      mandate_id: record.id,
      parent_id: parent.id,
      depth: record.depth,
      agent: sub.name,
      parent_agent: parentAgent.name,
      person: `${parent.principal.given_name ?? ''} ${parent.principal.family_name ?? ''}`.trim(),
      scope: scopeLine(child),
      mandate: child,
    });
    return record;
  }

  function setState(m: MandateRecord, action: 'revoke' | 'suspend' | 'reinstate'): void {
    if (!m.status) throw new HttpError(409, 'mandate has no status entry');
    if (m.state === 'revoked' && action !== 'revoke') throw new HttpError(409, 'a revoked mandate cannot be changed');
    publisher[action](m.status);
    m.state = action === 'revoke' ? 'revoked' : action === 'suspend' ? 'suspended' : 'active';
    events.append(action === 'revoke' ? 'mandate_revoked' : action === 'suspend' ? 'mandate_suspended' : 'mandate_reinstated', {
      mandate_id: m.id,
      depth: m.depth,
      agent: agents.get(m.agentId)?.name,
      children: [...mandates.values()].filter((c) => c.parentId === m.id).map((c) => c.id),
    });
  }

  function getMandate(req: Request): MandateRecord {
    const m = mandates.get(req.params.id);
    if (!m) throw new HttpError(404, 'unknown mandate');
    return m;
  }

  // ---- OpenID4VP endpoints: the only ones a phone wallet needs to reach ----
  router.get('/request/:id', (req, res) => {
    const r = requests.get(req.params.id);
    if (!r) throw new HttpError(404, 'unknown request');
    // Once approved, the request object is no longer served: a wallet that fetches it again says so.
    if (r.state === 'active') {
      events.append('request_refetched', { request_id: r.id, mandate_id: r.mandate.id });
      throw new HttpError(410, 'request_already_used');
    }
    // After its expiry the request is no longer served, for wallets that do not check the exp claim.
    if (shownState(r) === 'expired') {
      events.append('request_expired', { request_id: r.id, mandate_id: r.mandate.id });
      throw new HttpError(410, 'request_expired');
    }
    events.append('request_fetched', { request_id: r.id });
    sendText(res, 200, r.requestObject, 'application/oauth-authz-req+jwt');
  });
  // request_uri_method=post (OpenID4VP 1.0, 5.10): the wallet sends its metadata and a wallet_nonce, and gets
  // the request object signed again with that wallet_nonce. Errors in JSON with error and error_description.
  router.post('/request/:id', async (req, res) => {
    const r = requests.get(req.params.id);
    const fail = (status: number, error: string, description: string) => sendJson(res, status, { error, error_description: description });
    if (!r) return fail(404, 'invalid_request', 'unknown request');
    if (r.state === 'active') return fail(410, 'invalid_request', 'request_already_used');
    if (shownState(r) === 'expired') return fail(410, 'invalid_request', 'request_expired');
    const type = String(req.headers['content-type'] ?? '').split(';')[0].trim().toLowerCase();
    if (type !== 'application/x-www-form-urlencoded') return fail(400, 'invalid_request', 'the body must be application/x-www-form-urlencoded');
    let body: Record<string, unknown>;
    try {
      body = await readFields(req, 16 * 1024);
    } catch {
      return fail(400, 'invalid_request', 'the body could not be read');
    }
    if (body.wallet_metadata !== undefined) {
      try {
        const md = JSON.parse(String(body.wallet_metadata));
        if (typeof md !== 'object' || md === null || Array.isArray(md)) throw new Error();
      } catch {
        return fail(400, 'invalid_request', 'wallet_metadata must be a JSON object');
      }
    }
    const walletNonce = body.wallet_nonce === undefined ? undefined : String(body.wallet_nonce);
    if (walletNonce !== undefined && (walletNonce.length === 0 || walletNonce.length > 512)) return fail(400, 'invalid_request', 'invalid wallet_nonce');
    const jwt = await signMandateRequestObject(
      { params: r.params, requestAudience: r.signing.requestAudience, expiresAt: r.expiresAt, session: { createdAt: r.signing.createdAt } } as Parameters<typeof signMandateRequestObject>[0],
      signer!,
      walletNonce !== undefined ? { walletNonce } : {},
    );
    events.append('request_fetched', { request_id: r.id, method: 'post', ...(walletNonce ? { wallet_nonce: true } : {}) });
    sendText(res, 200, jwt, 'application/oauth-authz-req+jwt');
  });
  router.post('/response/:id', async (req, res) => {
    const r = requests.get(req.params.id);
    if (!r) throw new HttpError(404, 'unknown request');
    const body = await readFields(req, 512 * 1024);
    await handleResponse(r, body);
    sendJson(res, 200, {});
  });
  router.get('/status/mandates', async (_req, res) => sendText(res, 200, await publisher.token(), 'application/statuslist+jwt'));
  // The CA of the request object certificate: a wallet that should open this platform's requests trusts it.
  router.get('/rp-ca.pem', (_req, res) => {
    if (!rpAnchorPem) throw new HttpError(404, 'no relying party CA is published');
    sendText(res, 200, rpAnchorPem, 'application/x-pem-file');
  });
  router.get('/events', (req, res) => sendJson(res, 200, eventsHandler(events)(req)));

  // ---- Platform API, used by agents and by the "my mandates" page ----
  router.get('/api/info', (_req, res) =>
    sendJson(res, 200, {
      client_id: clientId,
      status_list: publisher.uri,
      status_signer: statusSigner,
      rp_ca: rpAnchorPem ? `${publicUrl}/rp-ca.pem` : undefined,
      presets: PRESETS.map((p) => p.id),
    }),
  );
  router.post('/api/requests', async (req, res) => {
    const body = await readFields(req);
    let spec: MandateSpec;
    if (typeof body.preset === 'string') {
      const p = PRESETS.find((x) => x.id === body.preset);
      if (!p) throw new HttpError(400, 'unknown preset');
      spec = p.spec();
      if (body.ttl_seconds !== undefined) {
        if (!Number.isSafeInteger(body.ttl_seconds) || (body.ttl_seconds as number) <= 0) throw new HttpError(400, 'invalid ttl_seconds');
        spec.ttlSeconds = body.ttl_seconds as number;
      }
    } else spec = parseSpec(body);
    let r: RequestRecord;
    try {
      if (body.transaction_data_type !== undefined && body.transaction_data_type !== 'plenipo_mandate' && body.transaction_data_type !== 'emandate') {
        throw new HttpError(400, 'transaction_data_type must be plenipo_mandate or emandate');
      }
      if (body.profile !== undefined && body.profile !== 'it-wallet-1' && body.profile !== 'it-wallet-2') throw new HttpError(400, 'profile must be it-wallet-1 or it-wallet-2');
      if (body.profile !== undefined && body.transaction_data_type === 'emandate') throw new HttpError(400, `profile ${String(body.profile)} uses plenipo_mandate`);
      r = await createRequest(String(body.agent_name ?? 'Assistant'), spec, {
        agentJwk: body.agent_jwk === undefined ? undefined : parseAgentJwk(body.agent_jwk),
        emandate: body.transaction_data_type === 'emandate',
        ...(body.profile === 'it-wallet-1' || body.profile === 'it-wallet-2' ? { profile: body.profile as ItProfile } : {}),
      });
    } catch (e) {
      if (e instanceof HttpError) throw e;
      throw new HttpError(400, (e as Error).message);
    }
    sendJson(res, 201, requestView(r));
  });
  router.get('/api/requests/:id', (req, res) => {
    const r = requests.get(req.params.id);
    if (!r) throw new HttpError(404, 'unknown request');
    sendJson(res, 200, requestView(r));
  });
  router.get('/api/mandates', (_req, res) => sendJson(res, 200, [...mandates.values()].map(mandateView)));
  router.get('/api/mandates/:id', (req, res) => sendJson(res, 200, { ...mandateView(getMandate(req)), chain: getMandate(req).chain }));
  for (const action of ['revoke', 'suspend', 'reinstate'] as const) {
    router.post(`/api/mandates/:id/${action}`, (req, res) => {
      const m = getMandate(req);
      setState(m, action);
      sendJson(res, 200, mandateView(m));
    });
    router.post(`/mandates/:id/${action}`, (req, res) => {
      setState(getMandate(req), action);
      redirect(res, '/');
    });
  }
  router.post('/api/mandates/:id/delegate', async (req, res) => {
    const body = await readFields(req);
    const m = await delegate(
      getMandate(req),
      String(body.agent_name ?? 'Sub-agent'),
      parseSpec(body),
      body.agent_jwk === undefined ? undefined : parseAgentJwk(body.agent_jwk),
    );
    sendJson(res, 201, mandateView(m));
  });
  // A wallet confirmation of one payment above `limits.confirm_above`, for the agent of this mandate.
  router.post('/api/mandates/:id/confirmations', async (req, res) => {
    const m = getMandate(req);
    if (effectiveState(m) !== 'active') throw new HttpError(409, 'mandate is not active');
    const body = await readFields(req, 16 * 1024);
    if (typeof body.action !== 'string' || typeof body.counterparty !== 'string') throw new HttpError(400, 'action and counterparty required');
    const amount = parseAmount(body.amount);
    if (!amount) throw new HttpError(400, 'amount required');
    // The account the person approved for this payee, when the chain lists accounts.
    const account = m.mandate.accounts?.find((a) => {
      try {
        return payeeAccounts([body.counterparty as string])[0].iban === a.iban;
      } catch {
        return false;
      }
    });
    let mandate: Mandate;
    try {
      mandate = createPaymentConfirmation({
        agentJwk: m.mandate.agent.jwk,
        action: body.action,
        counterparty: body.counterparty,
        amount,
        ...(account ? { account } : {}),
        ttlSeconds: MAX_CONFIRMATION_SECONDS,
      });
    } catch (e) {
      throw new HttpError(400, (e as Error).message);
    }
    const r = await createRequest('', { actions: mandate.actions }, { confirmation: { of: m, mandate } });
    sendJson(res, 201, requestView(r));
  });
  router.post('/api/mandates/:id/invocations', async (req, res) => {
    const m = getMandate(req);
    const body = await readFields(req, 64 * 1024);
    if (typeof body.action !== 'string' || typeof body.aud !== 'string') throw new HttpError(400, 'action and aud required');
    if (body.counterparty !== undefined && typeof body.counterparty !== 'string') throw new HttpError(400, 'invalid counterparty');
    if (body.nonce !== undefined && typeof body.nonce !== 'string') throw new HttpError(400, 'invalid nonce');
    if (body.idempotency_key !== undefined && (typeof body.idempotency_key !== 'string' || !IDEMPOTENCY_KEY_RE.test(body.idempotency_key))) {
      throw new HttpError(400, 'invalid idempotency_key');
    }
    const agent = agents.get(m.agentId)!;
    if (!agent.key) throw new HttpError(409, 'this agent holds its own key: it signs its invocations itself');
    const invocation = await createInvocation(agent.key.privateKey, {
      mandateId: m.id,
      action: body.action,
      counterparty: body.counterparty as string | undefined,
      amount: parseAmount(body.amount),
      aud: body.aud,
      nonce: body.nonce as string | undefined,
      args: body.args,
      ...(typeof body.idempotency_key === 'string' ? { idempotencyKey: body.idempotency_key } : {}),
      // The invocation is bound to the exact chain presented with it (chain_hash).
      chain: m.chain,
    });
    sendJson(res, 200, { mandate_id: m.id, chain: m.chain, invocation });
  });

  // ---- Web pages ----
  router.get('/', (_req, res) => sendHtml(res, homePage()));
  router.post('/requests/new', async (req, res) => {
    const body = await readFields(req);
    const p = PRESETS.find((x) => x.id === body.preset) ?? PRESETS[0];
    const r = await createRequest(String(body.agent_name || 'Bill assistant'), p.spec(), { emandate: body.emandate === 'on' });
    redirect(res, `/requests/${r.id}`);
  });
  // ---- Digital Credentials API: the page asks for the request, hands it to the browser, posts the answer ----
  function dcApiRecord(req: Request): RequestRecord {
    const r = requests.get(req.params.id);
    if (!r) throw new HttpError(404, 'unknown request');
    if (!dcApiOffered(r)) throw new HttpError(404, 'this request is not offered over the Digital Credentials API');
    return r;
  }
  router.post('/requests/:id/dc-api', async (req, res) => {
    const r = dcApiRecord(req);
    if (r.state === 'active') throw new HttpError(410, 'request_already_used');
    if (shownState(r) === 'expired') throw new HttpError(410, 'request_expired');
    // No origin from the caller: the request lists the platform's configured origin only.
    sendJson(res, 200, { digital: await dcApiRequest(r) });
  });
  router.post('/requests/:id/dc-api/response', async (req, res) => {
    const r = dcApiRecord(req);
    if (r.state === 'active') {
      events.append('response_ignored', { request_id: r.id, mandate_id: r.mandate.id, reason: 'request_already_used' });
      throw new HttpError(409, 'request_already_used');
    }
    if (!r.dcApi) throw new HttpError(400, 'no request was made over the Digital Credentials API');
    const body = await readFields(req, 512 * 1024);
    const answer = { protocol: body.protocol, data: body.data } as DcApiAnswer;
    await verifyAndApprove(r, dcApiSessionId(r.id), (session, o) => handleDcApiMandateResponse(answer, session, o));
    sendJson(res, 200, { state: r.state });
  });
  router.get('/requests/:id', async (req, res) => {
    const r = requests.get(req.params.id);
    if (!r) throw new HttpError(404, 'unknown request');
    const links = requestLinks(r);
    const shown = shownState(r);
    // Approved or expired, the request object is no longer served: no QR code or links that lead to a 410.
    const closed = shown === 'active' || shown === 'expired';
    const qr = closed ? '' : await QRCode.toString(links.authorization_url, { type: 'svg', margin: 1, width: 240 });
    const state =
      shown === 'pending'
        ? '<span class="badge b-warn">waiting for the wallet</span>'
        : shown === 'active'
          ? '<span class="badge b-allow">approved</span>'
          : `<span class="badge b-deny">${escapeHtml(shown)}${r.error ? ': ' + escapeHtml(r.error) : ''}</span>`;
    const expiry =
      shown === 'pending'
        ? `<p><strong>Approve before ${utcTime(r.expiresAt)}</strong> (${Math.max(0, Math.ceil((r.expiresAt - nowSeconds()) / 60))} minutes left). After that the wallet can no longer answer and the agent must ask again.</p>`
        : shown === 'expired'
          ? `<p>This request expired at ${utcTime(r.expiresAt)}: the agent must ask again.</p>`
          : '';
    const dcApi = shown === 'pending' && dcApiOffered(r);
    sendHtml(
      res,
      page({
        title: 'Agent Platform',
        service: 'platform',
        subtitle: 'Mandate request',
        nav: [['My mandates', '/']],
        // While the wallet is open over the Digital Credentials API the page must not reload, or the call is lost.
        head: dcApi ? `<noscript><meta http-equiv="refresh" content="2"></noscript>${dcApiScript(r.id)}` : shown === 'pending' ? '<meta http-equiv="refresh" content="2">' : '',
        body: `<div class="grid cols-2"><div class="card"><h2>Approve in your wallet ${state}</h2>
${expiry}${
          closed
            ? `<p class="row"><a class="btn primary" href="/">My mandates</a></p>`
            : `${dcApi ? DC_API_BUTTON : ''}<div id="other-ways"><p>Scan with an EUDI wallet, or open the sandbox wallet.</p><div style="background:#fff;display:inline-block;padding:8px;border-radius:8px">${qr}</div>
<p class="row">${links.wallet_url ? `<a class="btn primary" href="${escapeHtml(links.wallet_url)}" target="_blank">Open in the sandbox wallet</a>` : ''}<a class="btn" href="${escapeHtml(links.authorization_url)}">Open in a wallet on this device</a></p></div>`
        }
${rpAnchorPem ? `<p class="muted" style="font-size:13px">A Plenipo build of the EUDI reference wallet trusts this platform through <a href="/rp-ca.pem">rp-ca.pem</a>.</p>` : ''}
<label>request_uri</label><code>${escapeHtml(links.request_uri)}</code><label>client_id</label><code>${escapeHtml(clientId)}</code></div>
<div class="card"><h2>What the agent asks for</h2>${mandateDl(r.mandate)}</div></div>`,
      }),
    );
  });

  function mandateDl(m: Mandate): string {
    const bankHost = opts.bankHost;
    return `<dl class="kv"><dt>Purpose</dt><dd>${escapeHtml(m.purpose ?? '')}</dd>
<dt>Actions</dt><dd>${m.actions.map((a) => `<code>${escapeHtml(a)}</code>`).join(' ')}</dd>
<dt>Counterparties</dt><dd>${(m.counterparties ?? ['any']).map((c) => `${escapeHtml(counterpartyLabel(c, bankHost))} <span class="muted mono">${escapeHtml(c)}</span>`).join('<br>')}</dd>
<dt>Limits</dt><dd>${m.limits ? `${m.limits.per_operation !== undefined ? formatEuro(m.limits.per_operation) + ' per payment' : ''}${m.limits.total !== undefined ? ', ' + formatEuro(m.limits.total) + ' in total' : ''}${periodLimits(m.limits).map((p) => `, ${formatEuro(p.amount)} per ${p.unit}`).join('')}${m.limits.max_operations !== undefined ? ', at most ' + m.limits.max_operations + ' payments' : ''}${m.limits.confirm_above !== undefined ? ', payments above ' + formatEuro(m.limits.confirm_above) + ' confirmed in the wallet' : ''}` : 'none'}</dd>
<dt>Valid</dt><dd>${formatTime(m.nbf)} → ${formatTime(m.exp)}</dd>
<dt>Sub-delegation</dt><dd>${m.delegation?.max_depth ? `up to ${m.delegation.max_depth} level(s)` : 'not allowed'}</dd></dl>`;
  }

  function homePage(): string {
    const list = [...mandates.values()];
    const roots = list.filter((m) => !m.parentId);
    const render = (m: MandateRecord, open: boolean): string => {
      const st = effectiveState(m);
      const cls = st === 'active' ? 'b-allow' : st === 'suspended' ? 'b-warn' : 'b-deny';
      const own = m.state !== st ? ` <span class="muted">(via parent)</span>` : '';
      const kids = list.filter((c) => c.parentId === m.id).map((c) => render(c, open)).join('');
      const actions: Array<'suspend' | 'reinstate' | 'revoke'> = m.state === 'active' ? ['suspend', 'revoke'] : m.state === 'suspended' ? ['reinstate', 'revoke'] : [];
      const buttons = actions
        .map((a) => `<form method="post" action="/mandates/${encodeURIComponent(m.id)}/${a}"><button class="small${a === 'revoke' ? ' danger' : ''}">${a}</button></form>`)
        .join('');
      return `<div class="card" style="margin:${m.depth ? '10px 0 0 22px' : '0 0 14px'};${st === 'active' ? '' : 'opacity:.75'}">
<div class="row"><strong>${escapeHtml(agents.get(m.agentId)?.name)}</strong><span class="badge ${cls}">${st}</span>${own}
<span class="muted">for ${escapeHtml(`${m.principal.given_name ?? ''} ${m.principal.family_name ?? ''}`)}</span><span class="mono muted">${escapeHtml(m.id.slice(0, 8))}</span>
<span style="margin-left:auto" class="row">${buttons}</span></div>
<div class="muted" style="font-size:13.5px;margin-top:4px">${m.depth ? `sub-delegation, depth ${m.depth} · ` : ''}${escapeHtml(scopeLine(m.mandate))}</div>
<details${open ? ' open' : ''} style="margin-top:6px"><summary class="muted" style="font-size:13px">Details</summary><div style="margin-top:8px">${mandateDl(m.mandate)}</div></details>${kids}</div>`;
    };
    const pending = [...requests.values()]
      .filter((r) => r.state !== 'active')
      .slice(-8)
      .reverse()
      .map((r) => `<li><a href="/requests/${r.id}">${escapeHtml(agents.get(r.agentId)?.name)}</a> <span class="badge ${shownState(r) === 'pending' ? 'b-warn' : 'b-deny'}">${shownState(r)}</span> <span class="muted">${escapeHtml(r.error ?? '')}</span></li>`)
      .join('');
    return page({
      title: 'Agent Platform',
      service: 'platform',
      subtitle: 'My mandates: what my agents may do, and the switch to stop them',
      nav: [['Status list', '/status/mandates'], ['API', '/api/mandates']],
      head: autoRefresh(5),
      body: `<div class="grid cols-main">
<div>${roots.reverse().map((m, i) => render(m, i === 0)).join('') || '<div class="card muted">No mandates yet. Create a request on the right, then approve it in the wallet.</div>'}</div>
<div><div class="card"><h2>New mandate request</h2><form method="post" action="/requests/new">
<label>Agent name</label><input name="agent_name" value="Bill assistant">
<label>Template</label><select name="preset">${PRESETS.map((p) => `<option value="${p.id}">${escapeHtml(p.label)}</option>`).join('')}</select>
<label style="display:flex;gap:8px;align-items:center;margin-top:10px"><input type="checkbox" name="emandate" style="width:auto"><span>As a TS12 e-mandate (<code>urn:eudi:sca:emandate:1</code>, bound to the PID)</span></label>
<p><button class="primary">Create request</button></p></form></div>
<div class="card" style="margin-top:16px"><h2>Recent requests</h2><ul class="plain">${pending || '<li class="muted">none</li>'}</ul></div></div></div>`,
    });
  }

  return { ...running, clientId, itClientId, publicUrl, statusSigner, rpAnchorPem, dcApiAudiences: dcApiOrigins.map(dcApiAudience), events };
}
