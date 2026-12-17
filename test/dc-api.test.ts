import { describe, expect, it, beforeAll } from 'vitest';
import { decodeJwt } from 'jose';
import {
  createMandate,
  createMandateRequest,
  generateAgentKey,
  handleDcApiMandateResponse,
  handleMandateResponse,
  InMemoryNonceStore,
  signMandateRequestObject,
  x509HashClientId,
  type AgentKey,
  type Mandate,
  type DcApiTransport,
  type MandateRequestCommonOptions,
  type MandateRequestOptions,
  type MandateResponseOptions,
} from '../src/index.js';
import { deserializeSession, serializeSession } from '../src/stores/index.js';
import {
  createTestCertificateAuthority,
  createTestPidProvider,
  createTestWallet,
  type TestCertificateAuthority,
  type TestPidProvider,
  type TestWallet,
} from '../src/testing.js';

const ORIGIN = 'https://platform.example';
// Any SHA-256 in base64url has this form; a real app's origin comes from its signing certificate.
const APP_ORIGIN = `android:apk-key-hash:${'A'.repeat(43)}`;

let agent: AgentKey;
let rp: Awaited<ReturnType<TestCertificateAuthority['issueLeaf']>>;
let provider: TestPidProvider;
let wallet: TestWallet;

function mandate(): Mandate {
  return createMandate({
    agentJwk: agent.publicJwk,
    actions: ['payments.transfer'],
    counterparties: ['lumen.example'],
    limits: { currency: 'EUR', per_operation: 15000, total: 30000 },
    purpose: 'Pay the electricity bills',
  });
}

/** Any mix of options, so the tests can also make the requests the types rule out and see them refused at run time. */
type AnyRequestOptions = Partial<MandateRequestCommonOptions> & { responseUri?: string; dcApi?: DcApiTransport['dcApi'] };

function signedRequestOptions(over: AnyRequestOptions = {}): MandateRequestOptions {
  return {
    mandate: mandate(),
    clientId: x509HashClientId(rp.x5c[0]),
    signer: { key: rp.privateKey, x5c: rp.x5c },
    ...(over.dcApi ? {} : { responseUri: 'https://platform.example/response' }),
    ...over,
  } as MandateRequestOptions;
}

function responseOptions(over: Partial<MandateResponseOptions> = {}): MandateResponseOptions {
  return { trustedIssuers: [provider.trusted], now: Math.floor(Date.now() / 1000), sessions: new InMemoryNonceStore(), ...over };
}

beforeAll(async () => {
  agent = await generateAgentKey();
  const ca = await createTestCertificateAuthority();
  rp = await ca.issueLeaf('https://platform.example');
  provider = await createTestPidProvider('https://pid.example');
  wallet = await createTestWallet();
  wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi' }));
});

describe('test wallet over the Digital Credentials API', () => {
  /** Turns a direct_post.jwt request into a DC API one by hand, as the proof of concept in #117 did. */
  async function handMadeDcApiRequest(origins: string[]) {
    const req = await createMandateRequest(signedRequestOptions());
    delete req.params.response_uri;
    delete req.params.state;
    req.params.response_mode = 'dc_api.jwt';
    req.params.expected_origins = origins;
    const request = await signMandateRequestObject(req, { key: rp.privateKey, x5c: rp.x5c });
    return { req, digital: { requests: [{ protocol: 'openid4vp-v1-signed', data: { request } }] } };
  }

  it('binds the key binding JWT to the origin, which handleMandateResponse refuses as not this client', async () => {
    const { req, digital } = await handMadeDcApiRequest([ORIGIN]);
    const answer = await wallet.respondDcApi(digital, ORIGIN);
    expect(answer.protocol).toBe('openid4vp-v1-signed');
    expect(typeof answer.data.response).toBe('string');
    // The same failure the Android wallet produced: aud is origin:<origin>, not the client_id.
    await expect(handleMandateResponse(answer.data, { ...req.session, state: undefined as unknown as string }, responseOptions())).rejects.toThrow(
      /audience is not this client/,
    );
  });

  it('refuses a request whose expected_origins does not list the caller', async () => {
    const { digital } = await handMadeDcApiRequest([ORIGIN]);
    const answer = await wallet.respondDcApi(digital, 'https://phishing.example');
    expect(answer.data).toEqual({ error: 'invalid_request' });
  });

  it('refuses a request without the signed protocol', async () => {
    const answer = await wallet.respondDcApi({ requests: [{ protocol: 'openid4vp-v1-unsigned', data: {} }] }, ORIGIN);
    expect(answer.data).toEqual({ error: 'invalid_request' });
  });
});

describe('mandate requests over the Digital Credentials API (#117)', () => {
  it('a mandate approved through the DC API gives the same root as through the QR code', async () => {
    const req = await createMandateRequest(signedRequestOptions({ dcApi: { origins: [ORIGIN] } }));
    const params = decodeJwt(req.requestObject!);
    expect(params.response_mode).toBe('dc_api.jwt');
    expect(params.expected_origins).toEqual([ORIGIN]);
    expect(params.response_uri).toBeUndefined();
    expect(params.state).toBeUndefined();
    const answer = await wallet.respondDcApi(req.digitalRequest!, ORIGIN);
    const { root, verified } = await handleDcApiMandateResponse(answer, req.session, responseOptions());
    expect(verified.keyBinding.aud).toBe(`origin:${ORIGIN}`);
    expect(root.transaction_data).toBe(req.session.transactionData);
  });

  it('accepts the origin of an Android app', async () => {
    const req = await createMandateRequest(signedRequestOptions({ dcApi: { origins: [APP_ORIGIN] } }));
    expect(decodeJwt(req.requestObject!).expected_origins).toEqual([APP_ORIGIN]);
  });

  it('lists all configured origins, or only the one the caller picks among them', async () => {
    const all = await createMandateRequest(signedRequestOptions({ dcApi: { origins: [ORIGIN, APP_ORIGIN] } }));
    expect(decodeJwt(all.requestObject!).expected_origins).toEqual([ORIGIN, APP_ORIGIN]);
    const one = await createMandateRequest(signedRequestOptions({ dcApi: { origins: [ORIGIN, APP_ORIGIN], origin: APP_ORIGIN } }));
    expect(decodeJwt(one.requestObject!).expected_origins).toEqual([APP_ORIGIN]);
    expect(one.session.expectedOrigins).toEqual([APP_ORIGIN]);
    // A request picked for the app is refused by the wallet when a web page uses it.
    const fromPage = await wallet.respondDcApi(one.digitalRequest!, ORIGIN);
    await expect(handleDcApiMandateResponse(fromPage, one.session, responseOptions())).rejects.toThrow(/wallet returned invalid_request/);
  });
});

describe('refused Digital Credentials API requests and answers', () => {
  const dcApiRequest = (over: AnyRequestOptions = {}) => createMandateRequest(signedRequestOptions({ dcApi: { origins: [ORIGIN] }, ...over }));

  it('refuses origins that are not https origins or Android app origins, when the request is made', async () => {
    for (const origins of [
      [],
      ['http://platform.example'],
      ['https://platform.example/'],
      ['https://platform.example/path'],
      ['https://Platform.example'],
      ['android:apk-key-hash:short'],
      [ORIGIN, ORIGIN],
      Array.from({ length: 17 }, (_, i) => `https://p${i}.example`),
    ]) {
      await expect(dcApiRequest({ dcApi: { origins } })).rejects.toThrow(/invalid dcApi/);
    }
  });

  it('refuses, when the request is made, an origin the caller picks outside the configured list', async () => {
    for (const origin of ['https://phishing.example', 'https://platform.example/', APP_ORIGIN]) {
      await expect(dcApiRequest({ dcApi: { origins: [ORIGIN], origin } })).rejects.toThrow(/not one of the configured origins/);
    }
  });

  it('refuses a request without signer, an e-mandate, or an unencrypted response', async () => {
    await expect(createMandateRequest({ mandate: mandate(), clientId: 'redirect_uri:https://platform.example/cb', dcApi: { origins: [ORIGIN] } })).rejects.toThrow(/signed/);
    await expect(dcApiRequest({ transactionDataType: 'emandate', emandate: { scaVcts: ['urn:test:sca'] } })).rejects.toThrow(/e-mandates/);
    await expect(dcApiRequest({ encryptResponse: false })).rejects.toThrow(/encrypted/);
  });

  it('refuses a responseUri, a client identifier that cannot sign, and a wallet_nonce', async () => {
    await expect(dcApiRequest({ responseUri: 'https://platform.example/response' })).rejects.toThrow(/no responseUri/);
    for (const clientId of ['redirect_uri:https://platform.example/cb', 'origin:https://platform.example']) {
      await expect(dcApiRequest({ clientId })).rejects.toThrow(/can sign/);
    }
    const req = await dcApiRequest();
    await expect(signMandateRequestObject(req, { key: rp.privateKey, x5c: rp.x5c }, { walletNonce: 'n' })).rejects.toThrow(/wallet_nonce/);
  });

  it('the test wallet refuses a DC API request that does not come through the API', async () => {
    const req = await dcApiRequest();
    expect(await wallet.respond(req.requestObject!)).toEqual({ error: 'invalid_request' });
  });

  it('refuses an origin: client identifier for a QR code or link request too', async () => {
    // Otherwise handleMandateResponse would accept the audience origin:<origin> outside the DC API.
    await expect(createMandateRequest(signedRequestOptions({ clientId: 'origin:https://platform.example' }))).rejects.toThrow(/reserved for the wallet/);
    await expect(createMandateRequest({ mandate: mandate(), clientId: 'origin:https://platform.example', responseUri: 'https://platform.example/response' })).rejects.toThrow(/reserved for the wallet/);
  });

  it('still requires responseUri without dcApi', async () => {
    await expect(createMandateRequest(signedRequestOptions({ responseUri: undefined }))).rejects.toThrow(/responseUri/);
  });

  it('a wallet called from an origin outside the list refuses, and nothing reaches the platform', async () => {
    const req = await dcApiRequest();
    const answer = await wallet.respondDcApi(req.digitalRequest!, 'https://phishing.example');
    await expect(handleDcApiMandateResponse(answer, req.session, responseOptions())).rejects.toThrow(/wallet returned invalid_request/);
  });

  it('refuses a key binding bound to the client identifier, or to another origin', async () => {
    const req = await dcApiRequest();
    const toClient = await wallet.respondDcApi(req.digitalRequest!, ORIGIN, {
      tamperKeyBinding: (_q, kb) => {
        kb.aud = req.session.clientId;
      },
    });
    await expect(handleDcApiMandateResponse(toClient, req.session, responseOptions())).rejects.toThrow(/not an expected origin/);
    const toOther = await wallet.respondDcApi(req.digitalRequest!, ORIGIN, {
      tamperKeyBinding: (_q, kb) => {
        kb.aud = 'origin:https://phishing.example';
      },
    });
    await expect(handleDcApiMandateResponse(toOther, req.session, responseOptions())).rejects.toThrow(/not an expected origin/);
  });

  it('refuses a key binding signed before the request was made, over both transports', async () => {
    const before = (_q: string, kb: Record<string, unknown>) => {
      kb.iat = req.session.createdAt - 3600;
    };
    const req = await dcApiRequest();
    const answer = await wallet.respondDcApi(req.digitalRequest!, ORIGIN, { tamperKeyBinding: before });
    await expect(handleDcApiMandateResponse(answer, req.session, responseOptions())).rejects.toThrow(/before the request was made/);
    const qr = await createMandateRequest(signedRequestOptions());
    const body = await wallet.respond(qr.requestObject!, {
      tamperKeyBinding: (_q, kb) => {
        kb.iat = qr.session.createdAt - 3600;
      },
    });
    await expect(handleMandateResponse(body, qr.session, responseOptions())).rejects.toThrow(/before the request was made/);
    // Within the clock skew it is accepted.
    const skewed = await createMandateRequest(signedRequestOptions());
    const ok = await wallet.respond(skewed.requestObject!, {
      tamperKeyBinding: (_q, kb) => {
        kb.iat = skewed.session.createdAt - 30;
      },
    });
    const { verified } = await handleMandateResponse(ok, skewed.session, responseOptions());
    expect(verified.approvedAt).toBe(skewed.session.createdAt - 30);
  });

  it('refuses another protocol and an unencrypted answer', async () => {
    const req = await dcApiRequest();
    const answer = await wallet.respondDcApi(req.digitalRequest!, ORIGIN);
    await expect(handleDcApiMandateResponse({ ...answer, protocol: 'openid4vp-v1-unsigned' }, req.session, responseOptions())).rejects.toThrow(/protocol/);
    await expect(handleDcApiMandateResponse({ protocol: answer.protocol, data: { vp_token: {} } }, req.session, responseOptions())).rejects.toThrow(/encrypted/);
  });

  it('does not mix the two transports: a DC API session in handleMandateResponse, a QR session in handleDcApiMandateResponse', async () => {
    const dc = await dcApiRequest();
    const dcAnswer = await wallet.respondDcApi(dc.digitalRequest!, ORIGIN);
    await expect(handleMandateResponse(dcAnswer.data, dc.session, responseOptions())).rejects.toThrow(/handleDcApiMandateResponse/);
    const qr = await createMandateRequest(signedRequestOptions());
    const qrBody = await wallet.respond(qr.requestObject!);
    await expect(handleDcApiMandateResponse({ protocol: 'openid4vp-v1-signed', data: qrBody }, qr.session, responseOptions())).rejects.toThrow(
      /not made over the Digital Credentials API/,
    );
  });

  it('refuses an answer redeemed twice, and an answer replayed on a second session', async () => {
    const sessions = new InMemoryNonceStore();
    const req = await dcApiRequest();
    const answer = await wallet.respondDcApi(req.digitalRequest!, ORIGIN);
    await handleDcApiMandateResponse(answer, req.session, responseOptions({ sessions }));
    await expect(handleDcApiMandateResponse(answer, req.session, responseOptions({ sessions }))).rejects.toMatchObject({ code: 'REPLAY' });
    // Another session has another key: the answer cannot even be decrypted, and its nonce is not this one.
    const second = await dcApiRequest();
    await expect(handleDcApiMandateResponse(answer, second.session, responseOptions({ sessions }))).rejects.toThrow(/decrypted/);
  });

  it('refuses an expired DC API session', async () => {
    const req = await dcApiRequest({ lifetimeSeconds: 60 });
    const answer = await wallet.respondDcApi(req.digitalRequest!, ORIGIN);
    await expect(handleDcApiMandateResponse(answer, req.session, responseOptions({ now: req.expiresAt + 1 }))).rejects.toThrow(/expired/);
    // The lifetime survives the session store (#121): format 3 keeps expiresAt like format 2.
    const back = await deserializeSession(await serializeSession(req.session));
    expect(back.expiresAt).toBe(req.expiresAt);
    await expect(handleDcApiMandateResponse(answer, back, responseOptions({ now: req.expiresAt + 1 }))).rejects.toThrow(/expired/);
  });

  it('stores a DC API session as version 3 and reads it back; QR sessions stay version 2', async () => {
    const req = await dcApiRequest();
    const text = await serializeSession(req.session);
    expect(JSON.parse(text)).toMatchObject({ v: 3, responseMode: 'dc_api.jwt', expectedOrigins: [ORIGIN] });
    const back = await deserializeSession(text);
    const answer = await wallet.respondDcApi(req.digitalRequest!, ORIGIN);
    const { verified } = await handleDcApiMandateResponse(answer, back, responseOptions());
    expect(verified.keyBinding.aud).toBe(`origin:${ORIGIN}`);
    const qr = await createMandateRequest(signedRequestOptions());
    expect(JSON.parse(await serializeSession(qr.session)).v).toBe(2);
  });

  it('refuses stored sessions whose version and response mode disagree, or whose origins are invalid', async () => {
    const req = await dcApiRequest();
    const stored = JSON.parse(await serializeSession(req.session));
    await expect(deserializeSession(JSON.stringify({ ...stored, v: 2 }))).rejects.toThrow(/response mode/);
    await expect(deserializeSession(JSON.stringify({ ...stored, expectedOrigins: ['http://x.example'] }))).rejects.toThrow(/expectedOrigins/);
    await expect(deserializeSession(JSON.stringify({ ...stored, expectedOrigins: undefined }))).rejects.toThrow(/expectedOrigins/);
    const qr = JSON.parse(await serializeSession((await createMandateRequest(signedRequestOptions())).session));
    await expect(deserializeSession(JSON.stringify({ ...qr, v: 3 }))).rejects.toThrow(/version 3 is for Digital Credentials API/);
    await expect(deserializeSession(JSON.stringify({ ...qr, expectedOrigins: [ORIGIN] }))).rejects.toThrow(/version does not define/);
  });
});
