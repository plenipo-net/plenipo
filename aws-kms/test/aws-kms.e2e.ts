import { describe, expect, it } from 'vitest';
import { createHash, createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { CreateAliasCommand, CreateKeyCommand, GetPublicKeyCommand, KMSClient, SignCommand } from '@aws-sdk/client-kms';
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
import { awsKmsSigner } from '../src/index.js';
import { FIXED_HEADER, FIXED_PAYLOAD } from './fixed.js';

type Command = { constructor: { name: string }; input: Record<string, unknown> };
const ARN = 'arn:aws:kms:eu-south-1:111122223333:key/0b8c2f1e-0000-4000-8000-000000000001';

const unbytes = (v: unknown): unknown =>
  v && typeof v === 'object' && '$bytes' in v ? new Uint8Array(Buffer.from((v as { $bytes: string }).$bytes, 'base64')) : v;
const decode = (o: Record<string, unknown>) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, unbytes(v)]));

/** Plays back the calls recorded by scripts/record.ts, and fails if the adapter sends anything else. */
function replay(file: string) {
  const rec = JSON.parse(readFileSync(new URL(`./fixtures/${file}`, import.meta.url), 'utf8'));
  const calls = [...rec.calls];
  const client = {
    send: async (cmd: Command) => {
      const next = calls.shift();
      expect(cmd.constructor.name).toBe(next.command);
      const sent = Object.fromEntries(Object.entries(cmd.input).filter(([, v]) => v !== undefined)
        .map(([k, v]) => [k, v instanceof Uint8Array ? new Uint8Array(v) : v])); // a Buffer compares as a Uint8Array
      expect(sent).toEqual(decode(next.input));
      return decode(next.output);
    },
  };
  return { rec, client, done: () => expect(calls).toHaveLength(0) };
}

/**
 * A KMS stand-in for what does not need a real signature: the key's metadata, and the requests the adapter
 * sends. Node cannot sign a precomputed digest, so Sign answers with whatever `signature` returns.
 */
function stubKms(meta: Record<string, unknown>, signature: (input: Record<string, unknown>) => Uint8Array = () => new Uint8Array()) {
  const sent: Command[] = [];
  const client = {
    send: async (cmd: Command) => {
      sent.push(cmd);
      if (cmd instanceof GetPublicKeyCommand) return { KeyId: ARN, KeyUsage: 'SIGN_VERIFY', ...meta };
      if (cmd instanceof SignCommand) return { KeyId: ARN, Signature: signature(cmd.input), SigningAlgorithm: cmd.input.SigningAlgorithm };
      throw new Error(`unexpected ${cmd.constructor.name}`);
    },
  };
  return { client, sent };
}

function spki(namedCurve: string): Uint8Array {
  const { publicKey } = generateKeyPairSync('ec', { namedCurve });
  return new Uint8Array(publicKey.export({ format: 'der', type: 'spki' }));
}

const P256 = { KeySpec: 'ECC_NIST_P256', SigningAlgorithms: ['ECDSA_SHA_256'] };

describe('awsKmsSigner, with responses recorded from a KMS', () => {
  it('signs a JWS that verifies against the key KMS holds, sending only a digest', async () => {
    const { rec, client, done } = replay('p256.json');
    const signer = await awsKmsSigner({ client, keyId: rec.alias });
    expect(signer.alg).toBe('ES256');
    const jws = await signCompactJwt(FIXED_PAYLOAD, FIXED_HEADER, signer);
    expect(jws).toBe(rec.jws);
    done();
    const [h, p, s] = jws.split('.');
    const pub = createPublicKey({ key: Buffer.from(rec.calls[0].output.PublicKey.$bytes, 'base64'), format: 'der', type: 'spki' });
    expect(verify('sha256', Buffer.from(`${h}.${p}`), { key: pub, dsaEncoding: 'ieee-p1363' }, Buffer.from(s, 'base64url'))).toBe(true);
  });
});

describe('awsKmsSigner, with responses recorded from AWS KMS (eu-north-1)', () => {
  const rec = JSON.parse(readFileSync(new URL('./fixtures/aws-eu-north-1.json', import.meta.url), 'utf8'));
  const keyArn: string = rec.getPublicKey.KeyId;

  /** Answers GetPublicKey, then each Sign with the recorded signature, after checking the request matches the recording. */
  function awsReplay(entry: { digest: string; request: Record<string, string>; response: Record<string, string> }) {
    const sent: string[] = [];
    const client = {
      send: async (cmd: Command) => {
        sent.push(cmd.constructor.name);
        if (cmd instanceof GetPublicKeyCommand) {
          return { ...rec.getPublicKey, PublicKey: new Uint8Array(Buffer.from(rec.getPublicKey.PublicKey, 'base64')) };
        }
        if (cmd instanceof SignCommand) {
          expect(cmd.input.KeyId).toBe(keyArn);
          expect(cmd.input.MessageType).toBe(entry.request.MessageType);
          expect(cmd.input.SigningAlgorithm).toBe(entry.request.SigningAlgorithm);
          expect(Buffer.from(cmd.input.Message!).toString('base64')).toBe(entry.digest);
          return { ...entry.response, Signature: new Uint8Array(Buffer.from(entry.response.Signature, 'base64')) };
        }
        throw new Error(`unexpected ${cmd.constructor.name}`);
      },
    };
    return { client, sent };
  }

  for (const entry of rec.sign) {
    it(`signs the "${entry.name}" input with the signature AWS returned`, async () => {
      const { client, sent } = awsReplay(entry);
      const signer = await awsKmsSigner({ client, keyId: keyArn });
      const [h, p] = (entry.signingInput as string).split('.');
      const header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8'));
      const payload = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));
      // signCompactJwt rebuilds the signing input from header and payload; it must be the one AWS signed.
      const jws = await signCompactJwt(payload, header, signer);
      expect(jws.slice(0, jws.lastIndexOf('.'))).toBe(entry.signingInput);
      expect(sent).toEqual(['GetPublicKeyCommand', 'SignCommand']);
      const pub = createPublicKey({ key: Buffer.from(rec.getPublicKey.PublicKey, 'base64'), format: 'der', type: 'spki' });
      const sig = Buffer.from(jws.slice(jws.lastIndexOf('.') + 1), 'base64url');
      expect(sig).toHaveLength(64);
      expect(verify('sha256', Buffer.from(entry.signingInput), { key: pub, dsaEncoding: 'ieee-p1363' }, sig)).toBe(true);
    });
  }

  it('includes an input over the 4096 bytes KMS takes as a raw message', () => {
    expect(rec.sign.some((e: { signingInput: string }) => Buffer.byteLength(e.signingInput) > 4096)).toBe(true);
  });
});

describe('awsKmsSigner', () => {
  it('builds an ES256 signer that carries the public key KMS holds', async () => {
    const PublicKey = spki('P-256');
    const { client } = stubKms({ ...P256, PublicKey });
    const signer = await awsKmsSigner({ client, keyId: 'alias/k' });
    const { kty, crv, x, y } = createPublicKey({ key: Buffer.from(PublicKey), format: 'der', type: 'spki' }).export({ format: 'jwk' });
    expect(signer.alg).toBe('ES256');
    expect(signer.publicJwk).toEqual({ kty, crv, x, y });
  });

  it('accepts the deprecated CustomerMasterKeySpec when KeySpec is missing', async () => {
    const { client } = stubKms({ CustomerMasterKeySpec: 'ECC_NIST_P256', SigningAlgorithms: ['ECDSA_SHA_256'], PublicKey: spki('P-256') });
    expect((await awsKmsSigner({ client, keyId: 'k' })).alg).toBe('ES256');
  });

  it.each([
    [{ KeySpec: 'RSA_2048', SigningAlgorithms: ['RSASSA_PSS_SHA_256'] }, /key spec RSA_2048/],
    [{ KeySpec: 'ECC_SECG_P256K1', SigningAlgorithms: ['ECDSA_SHA_256'] }, /key spec ECC_SECG_P256K1/],
    [{ KeySpec: 'ECC_NIST_P384', SigningAlgorithms: ['ECDSA_SHA_384'] }, /key spec ECC_NIST_P384/],
    [{ KeySpec: 'ECC_NIST_P521', SigningAlgorithms: ['ECDSA_SHA_512'] }, /key spec ECC_NIST_P521/],
    [{ ...P256, KeyUsage: 'ENCRYPT_DECRYPT' }, /not SIGN_VERIFY/],
    [{ KeySpec: 'ECC_NIST_P256', SigningAlgorithms: [] }, /does not allow ECDSA_SHA_256/],
    [{ ...P256, PublicKey: undefined }, /no public key/],
    [{ ...P256, PublicKey: spki('P-384') }, /not a P-256 key/],
  ])('refuses a key it cannot sign with (%#)', async (meta, why) => {
    const { client } = stubKms({ PublicKey: spki('P-256'), ...meta });
    await expect(awsKmsSigner({ client, keyId: 'alias/k' })).rejects.toThrow(why);
  });

  it('signs with the key the alias named when the public key was read, hashing the input itself', async () => {
    const { client, sent } = stubKms({ ...P256, PublicKey: spki('P-256') }, () => {
      throw new Error('stop after the request');
    });
    const signer = await awsKmsSigner({ client, keyId: 'alias/plenipo-platform', grantTokens: ['g'] });
    const big = { blob: 'x'.repeat(10_000) }; // above the 4096-byte limit on RAW messages
    await expect(signCompactJwt(big, { alg: 'ES256' }, signer)).rejects.toThrow(/stop after the request/);
    const [get, sign] = sent;
    expect(get.input).toEqual({ KeyId: 'alias/plenipo-platform', GrantTokens: ['g'] });
    const input = `${Buffer.from('{"alg":"ES256"}').toString('base64url')}.${Buffer.from(JSON.stringify(big)).toString('base64url')}`;
    expect(sign.input).toEqual({
      KeyId: ARN,
      Message: createHash('sha256').update(input).digest(),
      MessageType: 'DIGEST',
      SigningAlgorithm: 'ECDSA_SHA_256',
      GrantTokens: ['g'],
    });
  });

  it('puts no kid in the header unless one is given', async () => {
    const { client } = stubKms({ ...P256, PublicKey: spki('P-256') });
    expect((await awsKmsSigner({ client, keyId: 'k' })).kid).toBeUndefined();
    expect((await awsKmsSigner({ client, keyId: 'k', kid: 'platform-2026' })).kid).toBe('platform-2026');
  });

  it('refuses a signature that is not from the key whose public key it read', async () => {
    const { rec } = replay('p256.json');
    const other = Buffer.from(rec.calls[1].output.Signature.$bytes, 'base64'); // valid DER, from another key
    const { client } = stubKms({ ...P256, PublicKey: spki('P-256') }, () => new Uint8Array(other));
    const signer = await awsKmsSigner({ client, keyId: 'k' });
    await expect(signCompactJwt(FIXED_PAYLOAD, FIXED_HEADER, signer)).rejects.toThrow(/does not verify/);
  });
});

// Against a KMS endpoint, when one is given: PLENIPO_TEST_KMS_ENDPOINT=http://127.0.0.1:5006 npm test
// (docker run -p 5006:8080 nsmithuk/local-kms). Creates keys there.
const endpoint = process.env.PLENIPO_TEST_KMS_ENDPOINT;
describe.skipIf(!endpoint)('awsKmsSigner against a KMS endpoint', () => {
  const kms = new KMSClient({ region: 'eu-west-2', endpoint, credentials: { accessKeyId: 'test', secretAccessKey: 'test' } });
  const newKey = async (KeySpec: 'ECC_NIST_P256' | 'ECC_NIST_P384' | 'ECC_NIST_P521') => {
    const k = await kms.send(new CreateKeyCommand({ KeySpec, KeyUsage: 'SIGN_VERIFY' }));
    const alias = `alias/plenipo-test-${k.KeyMetadata!.KeyId}`;
    await kms.send(new CreateAliasCommand({ AliasName: alias, TargetKeyId: k.KeyMetadata!.KeyId }));
    return alias;
  };

  it('signs a JWS larger than the 4096 bytes KMS takes as a raw message', async () => {
    const signer = await awsKmsSigner({ client: kms, keyId: await newKey('ECC_NIST_P256') });
    // signCompactJwt verifies every signature against the public key before returning it.
    const jws = await signCompactJwt({ big: 'x'.repeat(10_000) }, { alg: 'ES256' }, signer);
    expect(jws.split('.')).toHaveLength(3);
  });

  it.each(['ECC_NIST_P384', 'ECC_NIST_P521'] as const)('refuses a %s key', async (spec) => {
    await expect(awsKmsSigner({ client: kms, keyId: await newKey(spec) })).rejects.toThrow(/needs ECC_NIST_P256/);
  });

  it('an agent whose key is in KMS is authorised end to end', async () => {
    const provider = await createTestPidProvider();
    const wallet = await createTestWallet();
    wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi' }));
    const signer = await awsKmsSigner({ client: kms, keyId: await newKey('ECC_NIST_P256') });
    const m = createMandate({ agentJwk: signer.publicJwk!, actions: ['payments.transfer'], limits: { currency: 'EUR', per_operation: 5000 } });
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

  it('a delegation signed in KMS is accepted by the verifier', async () => {
    const provider = await createTestPidProvider();
    const wallet = await createTestWallet();
    wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi' }));
    const signer = await awsKmsSigner({ client: kms, keyId: await newKey('ECC_NIST_P256') });
    const parent = createMandate({
      agentJwk: signer.publicJwk!, actions: ['payments.transfer'], counterparties: ['acquaviva.example'],
      limits: { currency: 'EUR', per_operation: 5000 }, maxDepth: 1,
    });
    const sub = await generateAgentKey();
    const child = createMandate({
      agentJwk: sub.publicJwk, actions: ['payments.transfer'], counterparties: ['acquaviva.example'],
      limits: { currency: 'EUR', per_operation: 1000 }, exp: parent.exp,
    });
    // The parent agent's key, in KMS, signs the narrower mandate for the sub-agent.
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
