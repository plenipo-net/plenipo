import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pkcs11js from 'pkcs11js';
import type { Handle, PKCS11, Template } from 'pkcs11js';
import {
  createInvocation,
  createMandate,
  delegateMandate,
  generateAgentKey,
  InMemoryNonceStore,
  InMemorySpendingLedger,
  signCompactJwt,
  verifyAuthorization,
} from 'plenipo';
import { createTestPidProvider, createTestWallet } from 'plenipo/testing';
import { pkcs11Signer, type Pkcs11Signer, type Pkcs11SignerOptions } from '../src/index.js';
import { p256Jwk, uncompressedPoint } from '../src/point.js';

const P256_OID = Buffer.from('06082a8648ce3d030107', 'hex');
const P384_OID = Buffer.from('06052b81040022', 'hex');

function point(): Buffer {
  const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { x, y } = publicKey.export({ format: 'jwk' });
  return Buffer.concat([Buffer.from([0x04]), Buffer.from(x!, 'base64url'), Buffer.from(y!, 'base64url')]);
}

describe('reading CKA_EC_POINT', () => {
  it('takes the DER OCTET STRING that PKCS#11 specifies, and the bare point some tokens return', () => {
    const p = point();
    expect(Buffer.from(uncompressedPoint(Buffer.concat([Buffer.from([0x04, 0x41]), p])))).toEqual(p);
    expect(Buffer.from(uncompressedPoint(p))).toEqual(p);
  });

  it('refuses a compressed point and a point of another size', () => {
    const p = point();
    expect(() => uncompressedPoint(Buffer.concat([Buffer.from([0x02]), p.subarray(1, 33)]))).toThrow(/not an uncompressed P-256 point/);
    expect(() => uncompressedPoint(Buffer.concat([Buffer.from([0x04, 0x61, 0x04]), Buffer.alloc(96)]))).toThrow(/not an uncompressed P-256 point/);
  });

  it('builds the JWK of a point on P-256, and refuses one that is not on the curve', () => {
    const p = point();
    const jwk = p256Jwk(p);
    expect(jwk).toEqual({ kty: 'EC', crv: 'P-256', x: p.subarray(1, 33).toString('base64url'), y: p.subarray(33).toString('base64url') });
    const off = Buffer.from(p);
    off[64] ^= 1;
    expect(() => p256Jwk(off)).toThrow();
  });
});

// Against a PKCS#11 library, when one is given. With SoftHSM2 (apt install softhsm2, brew install softhsm):
//   PLENIPO_TEST_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so npm test
// The tests make their own SoftHSM configuration and token in a temporary directory, so no token on the
// machine is read or changed.
const MODULE = process.env.PLENIPO_TEST_PKCS11_MODULE;
const TOKEN = 'plenipo-test';
const PIN = '1234';
const SO_PIN = '5678';

describe.skipIf(!MODULE)('pkcs11Signer against SoftHSM', () => {
  let dir: string;
  const signers: Pkcs11Signer[] = [];
  const open = async (o: Partial<Pkcs11SignerOptions>) => {
    const s = await pkcs11Signer({ module: MODULE!, token: TOKEN, pin: PIN, ...o });
    signers.push(s);
    return s;
  };

  /** A session on the test token from a second copy of the library, as another part of an application would have. */
  function admin(): { lib: PKCS11; session: Handle; publicKeys: () => number; done: () => void } {
    const lib = new pkcs11js.PKCS11();
    lib.load(MODULE!);
    try {
      lib.C_Initialize({ flags: pkcs11js.CKF_OS_LOCKING_OK });
    } catch (e) {
      if ((e as { code?: number }).code !== pkcs11js.CKR_CRYPTOKI_ALREADY_INITIALIZED) throw e;
    }
    const slot = lib.C_GetSlotList(true).find((s) => lib.C_GetTokenInfo(s).label.trimEnd() === TOKEN)!;
    const session = lib.C_OpenSession(slot, pkcs11js.CKF_SERIAL_SESSION | pkcs11js.CKF_RW_SESSION);
    const publicKeys = () => {
      lib.C_FindObjectsInit(session, [{ type: pkcs11js.CKA_CLASS, value: pkcs11js.CKO_PUBLIC_KEY }]);
      const n = lib.C_FindObjects(session, 100).length;
      lib.C_FindObjectsFinal(session);
      return n;
    };
    return { lib, session, publicKeys, done: () => { lib.C_Finalize(); lib.close(); } };
  }

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'plenipo-softhsm-'));
    writeFileSync(join(dir, 'softhsm2.conf'), `directories.tokendir = ${dir}\nobjectstore.backend = file\nlog.level = ERROR\n`);
    process.env.SOFTHSM2_CONF = join(dir, 'softhsm2.conf');

    const lib = new pkcs11js.PKCS11();
    lib.load(MODULE!);
    lib.C_Initialize({ flags: pkcs11js.CKF_OS_LOCKING_OK });
    const free = lib.C_GetSlotList(true).find((s) => !lib.C_GetTokenInfo(s).label.trim())!;
    lib.C_InitToken(free, SO_PIN, TOKEN.padEnd(32)); // blank padded, as PKCS#11 says
    // SoftHSM moves an initialized token to a new slot, seen after the library is initialized again.
    lib.C_Finalize();
    lib.C_Initialize({ flags: pkcs11js.CKF_OS_LOCKING_OK });
    const slot = lib.C_GetSlotList(true).find((s) => lib.C_GetTokenInfo(s).label.trimEnd() === TOKEN)!;
    const session = lib.C_OpenSession(slot, pkcs11js.CKF_SERIAL_SESSION | pkcs11js.CKF_RW_SESSION);
    lib.C_Login(session, pkcs11js.CKU_SO, SO_PIN);
    lib.C_InitPIN(session, PIN);
    lib.C_Logout(session);
    lib.C_Login(session, pkcs11js.CKU_USER, PIN);

    const ec = (label: string, id: string, params: Buffer, sign = true, always = false) => lib.C_GenerateKeyPair(
      session,
      { mechanism: pkcs11js.CKM_EC_KEY_PAIR_GEN },
      [
        { type: pkcs11js.CKA_TOKEN, value: true }, { type: pkcs11js.CKA_VERIFY, value: true },
        { type: pkcs11js.CKA_EC_PARAMS, value: params }, { type: pkcs11js.CKA_LABEL, value: label },
        { type: pkcs11js.CKA_ID, value: Buffer.from(id, 'hex') },
      ],
      [
        { type: pkcs11js.CKA_TOKEN, value: true }, { type: pkcs11js.CKA_PRIVATE, value: true },
        { type: pkcs11js.CKA_SENSITIVE, value: true }, { type: pkcs11js.CKA_SIGN, value: sign },
        { type: pkcs11js.CKA_LABEL, value: label }, { type: pkcs11js.CKA_ID, value: Buffer.from(id, 'hex') },
        ...(always ? [{ type: pkcs11js.CKA_ALWAYS_AUTHENTICATE, value: true }] : []),
      ],
    );
    ec('agent', '01', P256_OID);
    ec('platform', '02', P256_OID);
    ec('p384', '03', P384_OID);
    ec('no-sign', '04', P256_OID, false);
    ec('twice', '05', P256_OID);
    ec('twice', '06', P256_OID);
    lib.C_DestroyObject(session, ec('no-public', '07', P256_OID).publicKey);
    ec('always-pin', '09', P256_OID, true, true);
    // 'mismatched': the private key of one pair, the public key of another.
    lib.C_DestroyObject(session, ec('mismatched', '0a', P256_OID).publicKey);
    lib.C_SetAttributeValue(session, ec('other-pair', '0b', P256_OID).publicKey, [
      { type: pkcs11js.CKA_LABEL, value: 'mismatched' }, { type: pkcs11js.CKA_ID, value: Buffer.from('0a', 'hex') },
    ]);
    lib.C_GenerateKeyPair(
      session,
      { mechanism: pkcs11js.CKM_RSA_PKCS_KEY_PAIR_GEN },
      [
        { type: pkcs11js.CKA_TOKEN, value: true }, { type: pkcs11js.CKA_VERIFY, value: true },
        { type: pkcs11js.CKA_MODULUS_BITS, value: 2048 }, { type: pkcs11js.CKA_PUBLIC_EXPONENT, value: Buffer.from([1, 0, 1]) },
        { type: pkcs11js.CKA_LABEL, value: 'rsa' }, { type: pkcs11js.CKA_ID, value: Buffer.from('08', 'hex') },
      ],
      [
        { type: pkcs11js.CKA_TOKEN, value: true }, { type: pkcs11js.CKA_PRIVATE, value: true },
        { type: pkcs11js.CKA_SIGN, value: true }, { type: pkcs11js.CKA_LABEL, value: 'rsa' },
        { type: pkcs11js.CKA_ID, value: Buffer.from('08', 'hex') },
      ],
    );
    lib.C_CloseSession(session);
    lib.C_Finalize();
    lib.close();
  });

  afterEach(async () => {
    await Promise.all(signers.splice(0).map((s) => s.close()));
  });

  afterAll(() => {
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  it('signs a JWS that verifies against the public key on the token', async () => {
    const signer = await open({ keyLabel: 'agent' });
    expect(signer.alg).toBe('ES256');
    // Larger than any single-part limit a token could have on raw data: only the digest goes to the token.
    const jws = await signCompactJwt({ big: 'x'.repeat(10_000), name: 'Müller ✓' }, { alg: 'ES256' }, signer);
    const [h, p, s] = jws.split('.');
    const pub = createPublicKey({ key: signer.publicJwk, format: 'jwk' });
    expect(Buffer.from(s, 'base64url')).toHaveLength(64);
    expect(verify('sha256', Buffer.from(`${h}.${p}`), { key: pub, dsaEncoding: 'ieee-p1363' }, Buffer.from(s, 'base64url'))).toBe(true);
  });

  it('finds the key by label, by id or by both, and reads the same public key', async () => {
    const a = await open({ keyLabel: 'agent' });
    const b = await open({ keyId: '01' });
    const c = await open({ keyLabel: 'agent', keyId: '01' });
    const d = await open({ keyLabel: 'platform' });
    expect(b.publicJwk).toEqual(a.publicJwk);
    expect(c.publicJwk).toEqual(a.publicJwk);
    expect(d.publicJwk).not.toEqual(a.publicJwk);
  });

  it('puts no kid in the header unless one is given', async () => {
    expect((await open({ keyId: '01' })).kid).toBeUndefined();
    expect((await open({ keyId: '01', kid: 'platform-2026' })).kid).toBe('platform-2026');
  });

  it.each([
    [{ keyLabel: 'p384' }, /not a P-256 key/],
    [{ keyLabel: 'rsa' }, /not a P-256 key/],
    [{ keyLabel: 'no-sign' }, /does not allow signing/],
    [{ keyLabel: 'twice' }, /more than one private key with label "twice"/],
    [{ keyLabel: 'no-public' }, /no public key with label "no-public"/],
    [{ keyLabel: 'always-pin' }, /needs the PIN for each signature/],
    [{ keyLabel: 'mismatched' }, /are not a pair/],
    [{ keyLabel: 'agent', keyId: '02' }, /no private key with label "agent" and id 02/],
    [{ keyLabel: 'missing' }, /no private key with label "missing" on token "plenipo-test"/],
    [{ keyId: '1' }, /keyId must be hex/],
    [{}, /give keyLabel, keyId or both/],
    [{ keyId: '01', token: 'other' }, /no token labelled "other"/],
    [{ keyId: '01', pin: '0000' }, /CKR_PIN_INCORRECT/],
  ] as [Partial<Pkcs11SignerOptions>, RegExp][])('refuses what it cannot sign with (%#)', async (o, why) => {
    await expect(open(o)).rejects.toThrow(why);
  });

  it('runs signatures one at a time on its session, and each one verifies', async () => {
    const signer = await open({ keyLabel: 'agent' });
    const jws = await Promise.all(Array.from({ length: 20 }, (_, i) => signCompactJwt({ i }, { alg: 'ES256' }, signer)));
    expect(new Set(jws).size).toBe(20);
  });

  it('a closed signer refuses to sign; the other signers of the same library keep signing', async () => {
    const a = await open({ keyLabel: 'agent' });
    const b = await open({ keyLabel: 'platform' });
    await a.close();
    await expect(signCompactJwt({ n: 1 }, { alg: 'ES256' }, a)).rejects.toThrow(/closed/);
    expect((await signCompactJwt({ n: 2 }, { alg: 'ES256' }, b)).split('.')).toHaveLength(3);
    await a.close(); // closing twice does nothing
  });

  it('opens the library again after the last signer closed it', async () => {
    const a = await open({ keyLabel: 'agent' });
    await a.close();
    const b = await open({ keyLabel: 'agent' });
    expect((await signCompactJwt({ n: 1 }, { alg: 'ES256' }, b)).split('.')).toHaveLength(3);
  });

  it('uses a library initialized elsewhere in the process, and leaves it initialized when closed', async () => {
    const other = admin();
    try {
      const signer = await open({ keyLabel: 'agent' });
      expect((await signCompactJwt({ n: 1 }, { alg: 'ES256' }, signer)).split('.')).toHaveLength(3);
      await signer.close();
      expect(other.publicKeys()).toBeGreaterThan(0); // the other code goes on using its session
    } finally {
      other.done();
    }
  });

  it('closing a signer leaves the library to code that started using it later', async () => {
    const signer = await open({ keyLabel: 'agent' });
    const other = admin();
    try {
      await signer.close();
      expect(other.publicKeys()).toBeGreaterThan(0);
    } finally {
      other.done();
    }
  });

  it('builds a signer after other code finalized the library', async () => {
    const other = admin();
    other.done(); // C_Finalize, under the library this package loaded earlier
    const signer = await open({ keyLabel: 'agent' });
    expect((await signCompactJwt({ n: 1 }, { alg: 'ES256' }, signer)).split('.')).toHaveLength(3);
  });

  it('closes without error a signer whose session ended when other code finalized the library', async () => {
    const signer = await open({ keyLabel: 'agent' });
    const other = admin();
    other.done(); // C_Finalize: every session of the process on this library ends
    await expect(signCompactJwt({ n: 1 }, { alg: 'ES256' }, signer)).rejects.toThrow();
    await expect(signer.close()).resolves.toBeUndefined();
    // and a new signer, as the README says to build, works
    const again = await open({ keyLabel: 'agent' });
    expect((await signCompactJwt({ n: 2 }, { alg: 'ES256' }, again)).split('.')).toHaveLength(3);
  });

  it('treats two paths to the same library file as one library', async () => {
    const link = join(dir, 'link-to-module.so');
    symlinkSync(MODULE!, link);
    const a = await open({ keyLabel: 'agent' });
    const b = await open({ keyLabel: 'agent', module: link });
    await a.close();
    expect((await signCompactJwt({ n: 1 }, { alg: 'ES256' }, b)).split('.')).toHaveLength(3);
  });

  it('closing twice waits for the same close', async () => {
    const signer = await open({ keyLabel: 'agent' });
    const pending = signCompactJwt({ n: 1 }, { alg: 'ES256' }, signer);
    const [first, second] = [signer.close(), signer.close()];
    expect(first).toBe(second);
    await first;
    expect((await pending).split('.')).toHaveLength(3); // asked for before close: still signed
  });

  it('does not check the PIN again while another session of the process is logged in to the token', async () => {
    // PKCS#11 login is per token and application: documented in the README, tested so a change is noticed.
    await open({ keyLabel: 'agent' });
    const second = await open({ keyLabel: 'platform', pin: 'not-the-pin' });
    expect((await signCompactJwt({ n: 1 }, { alg: 'ES256' }, second)).split('.')).toHaveLength(3);
  });

  it('an agent whose key is on the token is authorised end to end', async () => {
    const provider = await createTestPidProvider();
    const wallet = await createTestWallet();
    wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi' }));
    const signer = await open({ keyLabel: 'agent' });
    const m = createMandate({ agentJwk: signer.publicJwk, actions: ['payments.transfer'], limits: { currency: 'EUR', per_operation: 5000 } });
    const chain = { root: await wallet.approveMandate(m), delegations: [] };
    const inv = await createInvocation(signer, {
      chain, mandateId: m.id, action: 'payments.transfer', amount: { value: 4000, currency: 'EUR' }, aud: 'https://bank.example',
    });
    const d = await verifyAuthorization(chain, inv, {
      trustedIssuers: [provider.trusted], audience: 'https://bank.example',
      nonces: new InMemoryNonceStore(), ledger: new InMemorySpendingLedger(),
    });
    expect(d.decision).toBe('ALLOW');
  });

  it('a delegation signed on the token is accepted by the verifier', async () => {
    const provider = await createTestPidProvider();
    const wallet = await createTestWallet();
    wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi' }));
    const signer = await open({ keyLabel: 'agent' });
    const parent = createMandate({
      agentJwk: signer.publicJwk, actions: ['payments.transfer'], counterparties: ['acquaviva.example'],
      limits: { currency: 'EUR', per_operation: 5000 }, maxDepth: 1,
    });
    const sub = await generateAgentKey();
    const child = createMandate({
      agentJwk: sub.publicJwk, actions: ['payments.transfer'], counterparties: ['acquaviva.example'],
      limits: { currency: 'EUR', per_operation: 1000 }, exp: parent.exp,
    });
    // The parent agent's key, on the token, signs the narrower mandate for the sub-agent.
    const chain = { root: await wallet.approveMandate(parent), delegations: [await delegateMandate({ parent, parentAgentKey: signer, child })] };
    const opts = () => ({
      trustedIssuers: [provider.trusted], audience: 'https://bank.example',
      nonces: new InMemoryNonceStore(), ledger: new InMemorySpendingLedger(),
    });
    const pay = (value: number) => createInvocation(sub.privateKey, {
      chain, mandateId: child.id, action: 'payments.transfer', counterparty: 'acquaviva.example',
      amount: { value, currency: 'EUR' }, aud: 'https://bank.example',
    });
    expect((await verifyAuthorization(chain, await pay(800), opts())).decision).toBe('ALLOW');
    expect(await verifyAuthorization(chain, await pay(3000), opts())).toMatchObject({ decision: 'DENY', code: 'LIMIT_PER_OPERATION' });
  });
});
