/**
 * IT-Wallet technical specification 1.5.0 (EUDIW pre-release), remote flow, EUDIW path (`x509_hash`).
 * Each case names the Remote Credential Verifier Test Matrix entry (RPR-nn) it covers. Cases about
 * QR codes, user sessions, redirects and status endpoints belong to the platform, not to this library.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { decodeJwt, decodeProtectedHeader } from 'jose';
import {
  createMandate,
  createMandateRequest,
  generateAgentKey,
  handleMandateResponse,
  InMemoryNonceStore,
  signMandateRequestObject,
  x509HashClientId,
  type AgentKey,
  type Mandate,
  type MandateResponseOptions,
} from '../src/index.js';
import {
  IT_WALLET_EUDIW_PROFILE,
  IT_WALLET_EUDIW_SCHEME,
  IT_WALLET_PID_VCT,
  itWalletIdentityMatch,
  itWalletRequestOptions,
  itWalletRequestProblems,
  itWalletVerifyDefaults,
  type VerifierInfo,
} from '../src/experimental.js';
import {
  createTestCertificateAuthority,
  createTestPidProvider,
  createTestWallet,
  type TestCertificateAuthority,
  type TestPidProvider,
  type TestWallet,
} from '../src/testing.js';
import { fromBase64url, sha256 } from '../src/encoding.js';

const RESPONSE_URI = 'https://agents.example/response';
const TL = 'https://trusted-list.example.org';

let agent: AgentKey;
let ca: TestCertificateAuthority;
let rp: Awaited<ReturnType<TestCertificateAuthority['issueLeaf']>>;
let provider: TestPidProvider;
let wallet: TestWallet;

const verifierInfo: VerifierInfo[] = [
  {
    format: 'registrar_dataset',
    data: {
      identifier: 'https://agents.example',
      srvDescription: [{ lang: 'en', value: 'Payments by software agents under a mandate' }],
      registryURI: 'https://registrar.example.org',
      intendedUseIdentifier: 'https://agents.example/use/mandate',
      purpose: [{ lang: 'en', value: 'Approve a mandate for a software agent' }],
      policyURI: 'https://agents.example/privacy',
    },
  },
  { format: 'registration_cert', data: 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2ln' },
];

function mandate(): Mandate {
  return createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.sepa'],
    counterparties: ['lumen.example'],
    limits: { currency: 'EUR', per_operation: 15000, total: 30000 },
    purpose: 'Pay the electricity bills',
  });
}

function eudiwRequest(m: Mandate = mandate()) {
  return createMandateRequest(
    itWalletRequestOptions({
      profile: IT_WALLET_EUDIW_PROFILE,
      mandate: m,
      responseUri: RESPONSE_URI,
      signer: { key: rp.privateKey, x5c: rp.x5c },
      verifierInfo,
      trustedAuthorities: [{ type: 'etsi_tl', values: [TL] }],
    }),
  );
}

function responseOptions(over: Partial<MandateResponseOptions> = {}): MandateResponseOptions {
  return {
    trustedIssuers: [provider.trusted],
    now: Math.floor(Date.now() / 1000),
    sessions: new InMemoryNonceStore(),
    ...itWalletVerifyDefaults(),
    ...over,
  };
}

beforeAll(async () => {
  agent = await generateAgentKey();
  ca = await createTestCertificateAuthority();
  rp = await ca.issueLeaf('https://agents.example');
  provider = await createTestPidProvider('https://pid.it.test', { vct: IT_WALLET_PID_VCT });
  wallet = await createTestWallet({ clientIdPrefixes: ['openid_federation', 'x509_hash'], checkX509Hash: true });
  wallet.storePid(
    await provider.issuePid(wallet.holderJwk, {
      given_name: 'Maria',
      family_name: 'Rossi',
      birth_date: '1984-03-12',
      personal_administrative_number: 'RSSMRA84C52H501X',
    }),
  );
});

describe('IT-Wallet 1.5.0, request object on the EUDIW path', () => {
  it('has no problem the profile knows of', async () => {
    const req = await eudiwRequest();
    expect(itWalletRequestProblems(req.params, req.requestObject, { profile: IT_WALLET_EUDIW_PROFILE })).toEqual([]);
  });

  it('RPR-88, RPR-89, RPR-118: ES256, typ oauth-authz-req+jwt, x5c with the certificate the client_id hashes, no trust anchor', async () => {
    const req = await eudiwRequest();
    const h = decodeProtectedHeader(req.requestObject!);
    expect(h.alg).toBe('ES256');
    expect(h.typ).toBe('oauth-authz-req+jwt');
    expect(h.x5c?.[0]).toBe(rp.x5c[0]);
    expect(req.params.client_id).toBe(x509HashClientId(rp.x5c[0]));
    expect(h.x5c).not.toContain(ca.certificateB64);
  });

  it('RPR-90, RPR-91, RPR-92, RPR-94, RPR-117: response mode, type and URI, iat and exp, one client_id prefix', async () => {
    const req = await eudiwRequest();
    const p = decodeJwt(req.requestObject!);
    expect(p.response_mode).toBe('direct_post.jwt');
    expect(p.response_type).toBe('vp_token');
    expect(p.response_uri).toBe(RESPONSE_URI);
    expect(typeof p.iat).toBe('number');
    expect(p.exp).toBeGreaterThan(p.iat!);
    expect(String(p.client_id).startsWith('x509_hash:')).toBe(true);
  });

  it('iss equals the prefix-qualified client_id, and aud is present', async () => {
    const req = await eudiwRequest();
    const p = decodeJwt(req.requestObject!);
    expect(p.iss).toBe(req.params.client_id);
    expect(typeof p.aud).toBe('string');
  });

  it('RPR-93: nonce of at least 32 characters', async () => {
    const req = await eudiwRequest();
    expect(String(req.params.nonce).length).toBeGreaterThanOrEqual(32);
  });

  it('RPR-96: client_metadata carries the ephemeral key with kid and use, and both A128GCM and A256GCM', async () => {
    const req = await eudiwRequest();
    const cm = req.params.client_metadata as any;
    expect(cm.jwks.keys).toHaveLength(1);
    expect(cm.jwks.keys[0]).toMatchObject({ use: 'enc' });
    expect(typeof cm.jwks.keys[0].kid).toBe('string');
    expect(cm.encrypted_response_enc_values_supported).toEqual(expect.arrayContaining(['A128GCM', 'A256GCM']));
  });

  it('RPR-120: verifier_info with registrar_dataset and registration_cert, without credential_ids', async () => {
    const req = await eudiwRequest();
    const vi = decodeJwt(req.requestObject!).verifier_info as VerifierInfo[];
    expect(vi.map((v) => v.format).sort()).toEqual(['registrar_dataset', 'registration_cert']);
    expect(vi.some((v) => 'credential_ids' in v)).toBe(false);
  });

  it('every DCQL query names the ETSI trusted list (trusted_authorities etsi_tl)', async () => {
    const req = await eudiwRequest();
    for (const q of (req.params.dcql_query as any).credentials) {
      expect(q.trusted_authorities).toEqual([{ type: 'etsi_tl', values: [TL] }]);
    }
  });

  it('transaction_data is an array of base64url strings', async () => {
    const req = await eudiwRequest();
    const td = req.params.transaction_data as unknown[];
    expect(td.every((s) => typeof s === 'string' && /^[A-Za-z0-9_-]+$/.test(s))).toBe(true);
  });

  it('the invocation URL uses eu-eaap:// on the EUDIW path', () => {
    expect(IT_WALLET_EUDIW_SCHEME).toBe('eu-eaap://');
  });

  it('refuses to build an EUDIW request without verifier_info or trusted authorities', () => {
    const base = { profile: IT_WALLET_EUDIW_PROFILE, mandate: mandate(), responseUri: RESPONSE_URI, signer: { key: rp.privateKey, x5c: rp.x5c } } as const;
    expect(() => itWalletRequestOptions({ ...base, trustedAuthorities: [{ type: 'etsi_tl', values: [TL] }] })).toThrow(/verifierInfo/);
    expect(() => itWalletRequestOptions({ ...base, verifierInfo })).toThrow(/trustedAuthorities/);
    expect(() => itWalletRequestOptions({ ...base, verifierInfo: [verifierInfo[0]], trustedAuthorities: [{ type: 'etsi_tl', values: [TL] }] })).toThrow(/registration_cert/);
  });

  it('names what a 1.4.7-style request is missing for 1.5.0', async () => {
    const req = await createMandateRequest(itWalletRequestOptions({ mandate: mandate(), responseUri: RESPONSE_URI, signer: { key: rp.privateKey, x5c: rp.x5c } }));
    const problems = itWalletRequestProblems(req.params, req.requestObject, { profile: IT_WALLET_EUDIW_PROFILE });
    expect(problems).toEqual(expect.arrayContaining([expect.stringMatching(/verifier_info/), expect.stringMatching(/trusted_authorities/)]));
  });
});

describe('IT-Wallet 1.5.0, request_uri_method post', () => {
  it('RPR-07, RPR-81: the request object can be signed again with the wallet_nonce the wallet sent', async () => {
    const req = await eudiwRequest();
    const again = await signMandateRequestObject(req, { key: rp.privateKey, x5c: rp.x5c }, { walletNonce: 'qPmxiNFCR3QTm19POc8u' });
    const p = decodeJwt(again);
    expect(p.wallet_nonce).toBe('qPmxiNFCR3QTm19POc8u');
    expect(p.nonce).toBe(req.params.nonce);
    expect(p.exp).toBe(req.expiresAt);
    expect(decodeJwt(req.requestObject!).wallet_nonce).toBeUndefined();
  });

  it('refuses an empty wallet_nonce', async () => {
    const req = await eudiwRequest();
    await expect(signMandateRequestObject(req, { key: rp.privateKey, x5c: rp.x5c }, { walletNonce: '' })).rejects.toThrow(/wallet_nonce/);
  });
});

describe('IT-Wallet 1.5.0, response', () => {
  it('RPR-12, RPR-13, RPR-101 to RPR-107: an encrypted response with a KB-JWT bound to the prefixed client_id and the nonce is accepted', async () => {
    const req = await eudiwRequest();
    const body = await wallet.respond(req.requestObject!);
    const { verified } = await handleMandateResponse(body, req.session, responseOptions());
    expect(verified.keyBinding.aud).toBe(req.params.client_id);
    expect(verified.keyBinding.nonce).toBe(req.params.nonce);
  });

  it('RPR-106: a KB-JWT whose aud is the client_id without its prefix is refused', async () => {
    const req = await eudiwRequest();
    const bare = String(req.params.client_id).slice('x509_hash:'.length);
    const body = await wallet.respond(req.requestObject!, { tamperKeyBinding: (_q, kb) => { kb.aud = bare; } });
    await expect(handleMandateResponse(body, req.session, responseOptions())).rejects.toThrow(/audience/);
  });

  it('RPR-107, RPR-39: a KB-JWT with another nonce is refused', async () => {
    const req = await eudiwRequest();
    const body = await wallet.respond(req.requestObject!, { tamperKeyBinding: (_q, kb) => { kb.nonce = 'another-nonce-of-sufficient-length-0000'; } });
    await expect(handleMandateResponse(body, req.session, responseOptions())).rejects.toThrow(/nonce/);
  });

  it('a wallet that ignores transaction_data is refused: no mandate is approved without its hash', async () => {
    // The key binding JWT of the IO app as of December 2026 (io-react-native-wallet, prepareVpToken):
    // aud, nonce, sd_hash and iat, without transaction_data_hashes. The person never saw the mandate.
    const req = await eudiwRequest();
    const body = await wallet.respond(req.requestObject!, {
      tamperKeyBinding: (_q, kb) => {
        delete kb.transaction_data_hashes;
        delete kb.transaction_data_hashes_alg;
      },
    });
    await expect(handleMandateResponse(body, req.session, responseOptions())).rejects.toMatchObject({
      code: 'TX_DATA_MISMATCH',
      message: expect.stringMatching(/no transaction_data_hashes/),
    });
  });

  it('RPR-121 (proposed in italia/eid-wallet-it-docs#1311): a hash computed over anything but the exact string is refused', async () => {
    const req = await eudiwRequest();
    const body = await wallet.respond(req.requestObject!, {
      tamperKeyBinding: (_q, kb) => {
        // The hash of the decoded JSON instead of the base64url string the request carried.
        const tx = (req.params.transaction_data as string[])[0];
        kb.transaction_data_hashes = [sha256(fromBase64url(tx))];
      },
    });
    await expect(handleMandateResponse(body, req.session, responseOptions())).rejects.toMatchObject({ code: 'TX_DATA_MISMATCH' });
  });

  it('RPR-122 (proposed in italia/eid-wallet-it-docs#1311): invalid_transaction_data posted unencrypted is reported as the wallet sent it', async () => {
    const req = await eudiwRequest();
    const opts = responseOptions();
    const error = { error: 'invalid_transaction_data', state: req.params.state };
    await expect(handleMandateResponse(error, req.session, opts)).rejects.toMatchObject({
      code: 'ROOT_INVALID',
      message: expect.stringMatching(/the wallet returned invalid_transaction_data/),
    });
    // An error response is not authenticated: it does not consume the session.
    const body = await wallet.respond(req.requestObject!);
    await expect(handleMandateResponse(body, req.session, opts)).resolves.toBeDefined();
  });

  it('an unencrypted error with another state is still refused as malformed', async () => {
    const req = await eudiwRequest();
    const error = { error: 'invalid_transaction_data', state: 'another-state' };
    await expect(handleMandateResponse(error, req.session, responseOptions())).rejects.toMatchObject({ code: 'MALFORMED' });
  });

  it('RPR-13: a response encrypted with A256GCM is accepted', async () => {
    const req = await eudiwRequest();
    const body = await wallet.respond(req.requestObject!, { enc: 'A256GCM' });
    await expect(handleMandateResponse(body, req.session, responseOptions())).resolves.toBeDefined();
  });

  it('RPR-37, RPR-52: a response encrypted to another key is refused', async () => {
    const req = await eudiwRequest();
    const other = await eudiwRequest();
    const body = await wallet.respond(other.requestObject!);
    await expect(handleMandateResponse(body, req.session, responseOptions())).rejects.toThrow();
  });
});

describe('IT-Wallet 1.5.0, identity matching (RPR-115, RPR-116)', () => {
  it('uses personal_administrative_number, or tax_id_code, as the primary key', () => {
    expect(itWalletIdentityMatch({ personal_administrative_number: 'RSSMRA84C52H501X', tax_id_code: 'TINIT-X' })).toEqual({
      method: 'unique_identifier',
      claim: 'personal_administrative_number',
      key: 'RSSMRA84C52H501X',
    });
    expect(itWalletIdentityMatch({ tax_id_code: 'TINIT-RSSMRA84C52H501X' })).toEqual({
      method: 'unique_identifier',
      claim: 'tax_id_code',
      key: 'TINIT-RSSMRA84C52H501X',
    });
  });

  it('without a unique identifier, binds on names, date of birth and place of birth, normalised', () => {
    const a = itWalletIdentityMatch({ given_name: 'Mària ', family_name: 'ROSSI', birthdate: '1984-03-12', place_of_birth: { country: 'IT', locality: 'Roma' } });
    const b = itWalletIdentityMatch({ given_name: 'maria', family_name: 'Rossi', birth_date: '1984-03-12', place_of_birth: { country: 'it', locality: 'ROMA' } });
    expect(a?.method).toBe('attributes');
    expect(a?.key).toBe(b?.key);
    const other = itWalletIdentityMatch({ given_name: 'Maria', family_name: 'Rossi', birthdate: '1984-03-12', place_of_birth: { country: 'IT', locality: 'Milano' } });
    expect(other?.key).not.toBe(a?.key);
  });

  it('does not match on a subset that would allow a person swap', () => {
    expect(itWalletIdentityMatch({ given_name: 'Maria', family_name: 'Rossi', birthdate: '1984-03-12' })).toBeNull();
    expect(itWalletIdentityMatch({ given_name: 'Maria', family_name: 'Rossi', place_of_birth: { country: 'IT' } })).toBeNull();
    expect(itWalletIdentityMatch({ given_name: 'Maria', family_name: 'Rossi', birthdate: '12/03/1984', place_of_birth: { country: 'IT' } })).toBeNull();
  });
});
