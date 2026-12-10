// Status lists read from mirrors (issue #122): a copy is verified like the original, and every source failing
// still ends in an unavailable list, so the call is denied as before.
import 'reflect-metadata';
import { beforeAll, describe, expect, it } from 'vitest';
import { deflateSync } from 'node:zlib';
import { SignJWT } from 'jose';
import {
  checkStatus,
  generateAgentKey,
  mirroredStatusFetcher,
  MAX_STATUS_SOURCES,
  nowSeconds,
  StatusUnavailableError,
  type AgentKey,
  type StatusFetcher,
} from '../src/index.js';

const uri = 'https://platform.example/status/1';
const mirrorA = 'https://cdn-a.example/platform/status/1';
const mirrorB = 'https://copies.bank.example/status/1';

let issuerKey: AgentKey;
let otherKey: AgentKey;
beforeAll(async () => {
  issuerKey = await generateAgentKey();
  otherKey = await generateAgentKey();
});

// Entry 0 valid, entry 1 revoked, at 1 bit per entry.
const tokenFor = async (opts: { sub?: string; key?: AgentKey; typ?: string } = {}) => {
  const now = nowSeconds();
  const raw = new Uint8Array(16);
  raw[0] = 0b0000_0010;
  return new SignJWT({ sub: opts.sub ?? uri, iat: now, exp: now + 3600, status_list: { bits: 1, lst: deflateSync(raw).toString('base64url') } })
    .setProtectedHeader({ alg: 'ES256', typ: opts.typ ?? 'statuslist+jwt' })
    .sign((opts.key ?? issuerKey).privateKey);
};

/** A base fetcher that answers from a table and records what it was asked. */
const stub = (answers: Record<string, string | Error>) => {
  const calls: { source: string; maxAgeSeconds?: number }[] = [];
  const fetcher: StatusFetcher = async (source, opts) => {
    calls.push({ source, ...(opts?.maxAgeSeconds !== undefined ? { maxAgeSeconds: opts.maxAgeSeconds } : {}) });
    const a = answers[source];
    if (a === undefined) throw new Error('connection refused');
    if (a instanceof Error) throw a;
    return a;
  };
  return { fetcher, calls };
};

const check = (fetcher: StatusFetcher, idx: number, extra: Record<string, unknown> = {}) =>
  checkStatus(
    { status_list: { uri, idx } },
    {
      trust: { trustedIssuers: [{ iss: 'https://platform.example', jwk: issuerKey.publicJwk }] },
      signer: 'https://platform.example',
      allowedOrigins: ['https://platform.example'],
      fetcher,
      now: nowSeconds(),
      ...extra,
    },
  );

describe('mirroredStatusFetcher', () => {
  it('reads the list from a mirror when the original is down, and the revocation still counts', async () => {
    const { fetcher, calls } = stub({ [uri]: new Error('HTTP 503'), [mirrorA]: await tokenFor() });
    const mirrored = mirroredStatusFetcher({ mirrors: { [uri]: [mirrorA] }, fetcher });
    expect(await check(mirrored, 0)).toBe(0);
    expect(await check(mirrored, 1)).toBe(1);
    expect(calls.map((c) => c.source)).toEqual([uri, mirrorA, uri, mirrorA]);
  });

  it('uses the original when it answers, without asking the mirrors', async () => {
    const { fetcher, calls } = stub({ [uri]: await tokenFor(), [mirrorA]: new Error('should not be asked') });
    const mirrored = mirroredStatusFetcher({ mirrors: { [uri]: [mirrorA] }, fetcher });
    expect(await check(mirrored, 1)).toBe(1);
    expect(calls.map((c) => c.source)).toEqual([uri]);
  });

  it('moves on from a source that answers with another list or with something that is not a list', async () => {
    const { fetcher, calls } = stub({
      [uri]: '<html>maintenance</html>',
      [mirrorA]: await tokenFor({ sub: 'https://platform.example/status/2' }),
      [mirrorB]: await tokenFor(),
    });
    const mirrored = mirroredStatusFetcher({ mirrors: { [uri]: [mirrorA, mirrorB] }, fetcher });
    expect(await check(mirrored, 1)).toBe(1);
    expect(calls.map((c) => c.source)).toEqual([uri, mirrorA, mirrorB]);
  });

  it('refuses a list from a mirror signed by a key it does not trust', async () => {
    const { fetcher } = stub({ [uri]: new Error('HTTP 503'), [mirrorA]: await tokenFor({ key: otherKey }) });
    const mirrored = mirroredStatusFetcher({ mirrors: { [uri]: [mirrorA] }, fetcher });
    const result = check(mirrored, 0);
    await expect(result).rejects.toThrow();
    await expect(result).rejects.not.toBeInstanceOf(StatusUnavailableError);
  });

  it('reports the list unavailable when every source fails, naming each one', async () => {
    const { fetcher } = stub({ [uri]: new Error('HTTP 503'), [mirrorA]: new Error('timeout') });
    const mirrored = mirroredStatusFetcher({ mirrors: { [uri]: [mirrorA] }, fetcher });
    const result = check(mirrored, 0);
    await expect(result).rejects.toBeInstanceOf(StatusUnavailableError);
    await expect(result).rejects.toThrow(/2 source\(s\).*platform\.example: HTTP 503.*cdn-a\.example: timeout/);
  });

  it('forwards the maximum age to every source it asks', async () => {
    const { fetcher, calls } = stub({ [uri]: new Error('HTTP 503'), [mirrorA]: await tokenFor() });
    const mirrored = mirroredStatusFetcher({ mirrors: { [uri]: [mirrorA] }, fetcher });
    expect(await check(mirrored, 0, { maxAgeSeconds: 0 })).toBe(0);
    expect(calls).toEqual([
      { source: uri, maxAgeSeconds: 0 },
      { source: mirrorA, maxAgeSeconds: 0 },
    ]);
  });

  it('puts the original last or leaves it out when asked', async () => {
    const token = await tokenFor();
    const last = stub({ [mirrorA]: new Error('down'), [uri]: token });
    expect(await check(mirroredStatusFetcher({ mirrors: { [uri]: [mirrorA] }, original: 'last', fetcher: last.fetcher }), 0)).toBe(0);
    expect(last.calls.map((c) => c.source)).toEqual([mirrorA, uri]);

    const never = stub({ [mirrorA]: token, [uri]: new Error('should not be asked') });
    expect(await check(mirroredStatusFetcher({ mirrors: { [uri]: [mirrorA] }, original: 'never', fetcher: never.fetcher }), 0)).toBe(0);
    expect(never.calls.map((c) => c.source)).toEqual([mirrorA]);
  });

  it('reads a list without mirrors from its original location only', async () => {
    const { fetcher, calls } = stub({ [uri]: new Error('HTTP 503') });
    const mirrored = mirroredStatusFetcher({ mirrors: { 'https://other.example/status': [mirrorA] }, fetcher });
    await expect(check(mirrored, 0)).rejects.toBeInstanceOf(StatusUnavailableError);
    expect(calls.map((c) => c.source)).toEqual([uri]);
  });

  it('accepts mirrors from a function and checks them on every call', async () => {
    const { fetcher } = stub({ [uri]: new Error('HTTP 503'), [mirrorA]: await tokenFor() });
    expect(await check(mirroredStatusFetcher({ mirrors: (u) => (u === uri ? [mirrorA] : []), fetcher }), 0)).toBe(0);
    const plain = mirroredStatusFetcher({ mirrors: () => ['http://cdn.example/status/1'], fetcher });
    await expect(check(plain, 0)).rejects.toThrow(/must use https/);
  });

  it('refuses a configuration with plain http, too many sources or a bad original', () => {
    expect(() => mirroredStatusFetcher({ mirrors: { [uri]: ['http://cdn.example/status/1'] } })).toThrow(/must use https/);
    expect(() => mirroredStatusFetcher({ mirrors: { 'http://platform.example/status/1': [mirrorA] } })).toThrow(/must use https/);
    expect(() => mirroredStatusFetcher({ mirrors: { [uri]: [mirrorA] }, original: 'sometimes' as any })).toThrow(/first, last or never/);
    const many = Array.from({ length: MAX_STATUS_SOURCES }, (_, i) => `https://m${i}.example/status/1`);
    const fetcher = mirroredStatusFetcher({ mirrors: { [uri]: many } });
    return expect(fetcher(uri)).rejects.toThrow(/more than 4 sources/);
  });
});
