/**
 * Generates test-vectors/plenipo-0.3-sequences.json: vectors of several steps that share their stores, for what a
 * single call cannot show (cumulative totals and payment counts, replay, idempotency keys, duplicates, a
 * confirmation spent once) and for status lists, which the file carries so that no vector needs the network.
 * Run with `npm run vectors:sequences`.
 *
 * Like the other generators it signs with ECDSA, so a run replaces every token: the committed file is the
 * reference. Every step has its own `now`; invocations that must fall at a given time are signed for that time.
 */
import { writeFileSync, mkdirSync } from 'node:fs';
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from 'jose';
import {
  createInvocation,
  createMandate,
  createPaymentConfirmation,
  delegateMandate,
  generateAgentKey,
  mandateHash,
  StatusListPublisher,
  type Amount,
  type InvocationInput,
  type Mandate,
  type MandateChain,
  type RootAuthorization,
  type TrustedIssuer,
} from '../src/index.js';
import { createTestPidProvider, createTestWallet } from '../src/testing.js';

const AUD = 'https://bank.example';
const PLATFORM = 'https://platform.example';
const MANDATE_STATUS = `${PLATFORM}/status/mandates`;

type Outcome = 'executed' | 'not_executed' | 'unknown';
type Expect = { decision: 'ALLOW' | 'DENY'; code?: string; at?: number };

interface Step {
  /** Overrides the chain of the vector for this step. */
  chain?: MandateChain;
  invocation: string;
  now: number;
  expected?: { action?: string; counterparty?: string | null; amount?: Amount | null; args?: unknown };
  /** The wallet confirmation presented with the invocation (spec section 6.2). */
  confirmation?: RootAuthorization;
  /** Overrides the status lists of the vector for this step. */
  statusLists?: Record<string, string>;
  /** How an allowed step ended; default `executed`. Ignored after DENY. */
  outcome?: Outcome;
  expect: Expect;
}

interface SequenceVector {
  id: string;
  description: string;
  chain: MandateChain;
  verifier: { audience: string; idempotency?: boolean; duplicates?: boolean };
  statusLists?: Record<string, string>;
  steps: Step[];
}

async function main() {
  const provider = await createTestPidProvider('https://pid-provider.test');
  const statusProvider = await createTestPidProvider('https://pid-provider-status.test', { statusList: true });
  const outsider = await createTestPidProvider('https://pid-provider-outsider.test');

  const wallet = await createTestWallet();
  wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi' }));
  const statusWallet = await createTestWallet();
  statusWallet.storePid(await statusProvider.issuePid(statusWallet.holderJwk, { given_name: 'Luca', family_name: 'Bianchi' }));
  const pidEntry = statusProvider.lastStatus!;
  const outsiderWallet = await createTestWallet();
  outsiderWallet.storePid(await outsider.issuePid(outsiderWallet.holderJwk, { given_name: 'Anna', family_name: 'Verdi' }));

  const agent = await generateAgentKey();
  const sub = await generateAgentKey();

  // The platform publishes the status list of the mandates it obtained; a stranger signs a list for the same URI.
  const platformKey = await generateKeyPair('ES256', { extractable: true });
  const statusIssuers: TrustedIssuer[] = [{ iss: PLATFORM, jwk: await exportJWK(platformKey.publicKey) }];
  const strangerKey = await generateKeyPair('ES256', { extractable: true });
  const mandateList = (key: CryptoKey) => new StatusListPublisher({ uri: MANDATE_STATUS, signingKey: key, iss: PLATFORM, lifetimeSeconds: 10 * 365 * 86400 });
  const platformList = mandateList(platformKey.privateKey);

  const t0 = Math.floor(Date.now() / 1000);
  const eur = (value: number): Amount => ({ value, currency: 'EUR' });
  const pay = (counterparty: string, value: number) => ({ action: 'payments.transfer', counterparty, amount: eur(value) });

  /** An invocation signed at `iat`, which createInvocation always sets to the current time. */
  const invokeAt = async (key: CryptoKey, input: Omit<InvocationInput, 'aud'> & { aud?: string }, iat: number): Promise<string> => {
    const claims = decodeJwt(await createInvocation(key, { aud: AUD, ...input }));
    return new SignJWT({ ...claims, iat }).setProtectedHeader({ alg: 'ES256', typ: 'plenipo-invocation+jwt' }).sign(key);
  };
  const approved = async (m: Mandate, w = wallet): Promise<MandateChain> => ({ root: await w.approveMandate(m), delegations: [] });
  const household = (limits: Mandate['limits'], extra: Partial<Parameters<typeof createMandate>[0]> = {}) =>
    createMandate({
      agentJwk: agent.publicJwk,
      actions: ['payments.transfer', 'accounts.read'],
      counterparties: ['acquaviva.example', 'lumen-energia.example'],
      limits,
      nbf: t0,
      ttlSeconds: 30 * 86400,
      ...extra,
    });

  const vectors: SequenceVector[] = [];
  /** One step per call, each at its own time after the start of the vector; `at` seconds after `t0`. */
  const steps = async (chain: MandateChain, key: CryptoKey, mandateId: string, calls: Array<{ at: number; call: ReturnType<typeof pay> | { action: string }; expect: Expect } & Partial<Step> & { idem?: string; args?: unknown }>) =>
    Promise.all(
      calls.map(async ({ at, call, expect, idem, args, ...rest }) => ({
        invocation: await invokeAt(key, { chain, mandateId, ...call, ...(idem ? { idempotencyKey: idem, args: args ?? {} } : args !== undefined ? { args } : {}) }, t0 + at),
        now: t0 + at + 1,
        ...rest,
        expect,
      })),
    );
  const add = (id: string, description: string, chain: MandateChain, s: Step[], extra: Partial<SequenceVector> = {}) =>
    vectors.push({ id, description, chain, verifier: { audience: AUD, ...extra.verifier }, ...(extra.statusLists ? { statusLists: extra.statusLists } : {}), steps: s });

  // Totals and counts of payments.
  {
    const m = household({ currency: 'EUR', per_operation: 15000, total: 30000 });
    const c = await approved(m);
    add('seq-total-third-payment', 'Three payments within the per-operation limit; the third would take the sum above the total, and a refused payment reserves nothing, so the rest of the total can still be spent.', c, await steps(c, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 12000), expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('lumen-energia.example', 12000), expect: { decision: 'ALLOW' } },
      { at: 20, call: pay('acquaviva.example', 12000), expect: { decision: 'DENY', code: 'LIMIT_TOTAL' } },
      { at: 30, call: pay('acquaviva.example', 6000), expect: { decision: 'ALLOW' } },
    ]));
  }
  {
    const m = household({ currency: 'EUR', per_operation: 15000, total: 20000 });
    const c = await approved(m);
    add('seq-not-executed-frees-budget', 'A payment that certainly did not run is released, so its amount can be spent again; the total still holds.', c, await steps(c, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 15000), outcome: 'not_executed', expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('acquaviva.example', 15000), expect: { decision: 'ALLOW' } },
      { at: 20, call: pay('lumen-energia.example', 6000), expect: { decision: 'DENY', code: 'LIMIT_TOTAL' } },
    ]));
  }
  {
    const m = household({ currency: 'EUR', per_operation: 15000, total: 20000 });
    const c = await approved(m);
    add('seq-unknown-outcome-counts', 'A payment whose outcome is unknown stays reserved and counts against the total.', c, await steps(c, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 15000), outcome: 'unknown', expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('lumen-energia.example', 6000), expect: { decision: 'DENY', code: 'LIMIT_TOTAL' } },
    ]));
  }
  {
    const m = household({ currency: 'EUR', per_operation: 15000, max_operations: 2 });
    const c = await approved(m);
    add('seq-max-operations', 'A mandate for at most two payments refuses the third, whatever its amount.', c, await steps(c, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 1000), expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('acquaviva.example', 1000), expect: { decision: 'ALLOW' } },
      { at: 20, call: pay('acquaviva.example', 1), expect: { decision: 'DENY', code: 'LIMIT_OPERATIONS' } },
    ]));
  }
  {
    const m = household({ currency: 'EUR', per_operation: 15000, max_operations: 1 });
    const c = await approved(m);
    add('seq-operation-released', 'A payment that did not run gives its place back under a count of payments.', c, await steps(c, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 1000), outcome: 'not_executed', expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('acquaviva.example', 1000), expect: { decision: 'ALLOW' } },
      { at: 20, call: pay('acquaviva.example', 1000), expect: { decision: 'DENY', code: 'LIMIT_OPERATIONS' } },
    ]));
  }
  {
    const parent = household({ currency: 'EUR', per_operation: 15000, total: 20000 }, { maxDepth: 1 });
    const root = await approved(parent);
    const child = createMandate({
      agentJwk: sub.publicJwk,
      actions: ['payments.transfer'],
      counterparties: ['lumen-energia.example'],
      limits: { currency: 'EUR', per_operation: 15000, total: 20000 },
      nbf: parent.nbf,
      exp: parent.exp,
    });
    const delegated: MandateChain = { root: root.root, delegations: [await delegateMandate({ parent, parentAgentKey: agent.privateKey, child })] };
    const first = await steps(root, agent.privateKey, parent.id, [{ at: 0, call: pay('acquaviva.example', 15000), expect: { decision: 'ALLOW' } }]);
    const second = await steps(delegated, sub.privateKey, child.id, [{ at: 10, call: pay('lumen-energia.example', 6000), chain: delegated, expect: { decision: 'DENY', code: 'LIMIT_TOTAL' } }]);
    add('seq-total-shared-by-chain', 'The parent agent spends under the root; the sub-agent then hits the total of the root, which counts both.', root, [...first, ...second]);
  }
  {
    // The next UTC midnight after t0: one payment just before it, one just after, then one more on the new day.
    const midnight = Math.ceil((t0 + 120) / 86400) * 86400;
    const m = household({ currency: 'EUR', total: 50000, per_day: 5000 });
    const c = await approved(m);
    add('seq-per-day-midnight', 'A limit per day starts again at midnight UTC, and holds within the new day.', c, await steps(c, agent.privateKey, m.id, [
      { at: midnight - 30 - t0, call: pay('acquaviva.example', 5000), expect: { decision: 'ALLOW' } },
      { at: midnight + 30 - t0, call: pay('acquaviva.example', 5000), expect: { decision: 'ALLOW' } },
      { at: midnight + 60 - t0, call: pay('acquaviva.example', 1), expect: { decision: 'DENY', code: 'LIMIT_PERIOD' } },
    ]));
  }

  // Replay and freshness.
  {
    const m = household({ currency: 'EUR', per_operation: 30000, total: 30000 });
    const c = await approved(m);
    const [once, rest] = await steps(c, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 1000), expect: { decision: 'ALLOW' } },
      { at: 20, call: pay('acquaviva.example', 29000), expect: { decision: 'ALLOW' } },
    ]);
    add('seq-replay', 'The same signed invocation presented twice: the second is a replay, and its amount is not counted, so the rest of the total can still be spent.', c, [
      once,
      { invocation: once.invocation, now: once.now + 5, expect: { decision: 'DENY', code: 'REPLAY' } },
      rest,
    ]);
    add('seq-stale-invocation', 'An invocation verified 121 seconds after it was signed is too old.', c, await steps(c, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 1000), now: t0 + 121, expect: { decision: 'DENY', code: 'INVOCATION_STALE' } },
    ]));
    add('seq-future-invocation', 'An invocation signed 61 seconds after the verifier clock, beyond the tolerated skew.', c, await steps(c, agent.privateKey, m.id, [
      { at: 61, call: pay('acquaviva.example', 1000), now: t0, expect: { decision: 'DENY', code: 'INVOCATION_STALE' } },
    ]));
  }

  // Idempotency keys and duplicates.
  {
    const m = household({ currency: 'EUR', per_operation: 15000, total: 30000 });
    const c = await approved(m);
    const key = 'seqvectoridemkey0000000000000001';
    const args = { invoice: 'ACQ-2026-118' };
    const idem = { verifier: { audience: AUD, idempotency: true } };
    add('seq-idem-retry-after-execution', 'A retry with the same idempotency key, a new nonce and the same request, after the first attempt ran.', c, await steps(c, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 8950), idem: key, args, expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('acquaviva.example', 8950), idem: key, args, expect: { decision: 'DENY', code: 'ALREADY_EXECUTED' } },
    ]), idem);
    add('seq-idem-conflict', 'The same idempotency key used again for a different amount.', c, await steps(c, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 8950), idem: key, args, expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('acquaviva.example', 9950), idem: key, args, expect: { decision: 'DENY', code: 'IDEMPOTENCY_CONFLICT' } },
    ]), idem);
    add('seq-idem-not-executed', 'An attempt that certainly did not run frees its key for the retry.', c, await steps(c, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 8950), idem: key, args, outcome: 'not_executed', expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('acquaviva.example', 8950), idem: key, args, expect: { decision: 'ALLOW' } },
    ]), idem);
    add('seq-idem-unknown', 'An attempt whose outcome is unknown blocks the retry until it is reconciled.', c, await steps(c, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 8950), idem: key, args, outcome: 'unknown', expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('acquaviva.example', 8950), idem: key, args, expect: { decision: 'DENY', code: 'IDEMPOTENCY_UNRESOLVED' } },
    ]), idem);
    add('seq-duplicate-payment', 'The same payment under the same approval, signed twice without a key, after the first one ran.', c, await steps(c, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 8950), args, expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('acquaviva.example', 8950), args, expect: { decision: 'DENY', code: 'DUPLICATE_SUSPECTED' } },
    ]), { verifier: { audience: AUD, duplicates: true } });
  }

  // Status lists, carried in the file: a URI that is not there cannot be obtained.
  {
    const valid = household({ currency: 'EUR', per_operation: 15000, total: 30000 }, { status: platformList.allocate() });
    const revoked = household({ currency: 'EUR', per_operation: 15000, total: 30000 }, { status: platformList.allocate() });
    const suspended = household({ currency: 'EUR', per_operation: 15000, total: 30000 }, { status: platformList.allocate() });
    const later = household({ currency: 'EUR', per_operation: 15000, total: 30000 }, { status: platformList.allocate() });
    const before = await platformList.token();
    platformList.revoke(revoked.status!);
    platformList.suspend(suspended.status!);
    platformList.revoke(later.status!);
    const after = await platformList.token();
    const forgedList = mandateList(strangerKey.privateKey);
    const forged = await forgedList.token();
    const one = async (m: Mandate, expect: Expect, w = wallet) => {
      const c = await approved(m, w);
      return { c, s: await steps(c, agent.privateKey, m.id, [{ at: 0, call: pay('acquaviva.example', 1000), expect }]) };
    };
    let r = await one(valid, { decision: 'ALLOW' });
    add('seq-status-valid', 'A mandate whose status list entry is valid.', r.c, r.s, { statusLists: { [MANDATE_STATUS]: after } });
    r = await one(revoked, { decision: 'DENY', code: 'REVOKED', at: 0 });
    add('seq-status-revoked', 'A mandate revoked in its status list.', r.c, r.s, { statusLists: { [MANDATE_STATUS]: after } });
    r = await one(suspended, { decision: 'DENY', code: 'REVOKED', at: 0 });
    add('seq-status-suspended', 'A mandate suspended in its status list is refused like a revoked one.', r.c, r.s, { statusLists: { [MANDATE_STATUS]: after } });
    {
      const c = await approved(valid);
      add('seq-status-unavailable', 'The status list of the mandate cannot be obtained: the payment is refused, and a retry passes once the list can be read.', c, await steps(c, agent.privateKey, valid.id, [
        { at: 0, call: pay('acquaviva.example', 1000), expect: { decision: 'DENY', code: 'STATUS_UNAVAILABLE' } },
        { at: 10, call: pay('acquaviva.example', 1000), statusLists: { [MANDATE_STATUS]: after }, expect: { decision: 'ALLOW' } },
      ]), { statusLists: {} });
    }
    r = await one(valid, { decision: 'DENY', code: 'STATUS_UNTRUSTED' });
    add('seq-status-wrong-signer', 'A status list for the right URI signed by a key the verifier does not trust.', r.c, r.s, { statusLists: { [MANDATE_STATUS]: forged } });
    const c = await approved(later);
    add('seq-revoked-between-calls', 'The first payment passes; the person revokes the mandate; the second is refused.', c, await steps(c, agent.privateKey, later.id, [
      { at: 0, call: pay('acquaviva.example', 1000), statusLists: { [MANDATE_STATUS]: before }, expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('acquaviva.example', 1000), statusLists: { [MANDATE_STATUS]: after }, expect: { decision: 'DENY', code: 'REVOKED', at: 0 } },
    ]));
    // The PID itself is revoked by its provider.
    const pidValid = await statusProvider.statusList!.token();
    statusProvider.statusList!.revoke(pidEntry);
    const pidRevoked = await statusProvider.statusList!.token();
    const plain = household({ currency: 'EUR', per_operation: 15000, total: 30000 });
    const pc = await approved(plain, statusWallet);
    const pidUri = statusProvider.lastStatus!.status_list.uri;
    add('seq-pid-revoked', 'The PID at the root is valid for the first payment and revoked by its provider before the second.', pc, await steps(pc, agent.privateKey, plain.id, [
      { at: 0, call: pay('acquaviva.example', 1000), statusLists: { [pidUri]: pidValid }, expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('acquaviva.example', 1000), statusLists: { [pidUri]: pidRevoked }, expect: { decision: 'DENY', code: 'PID_REVOKED', at: 0 } },
    ]));
  }

  // Revocation along a chain of delegations: every mandate of the chain is checked, not only the leaf.
  {
    const third = await generateAgentKey();
    const root = household({ currency: 'EUR', per_operation: 15000, total: 30000 }, { maxDepth: 2, status: platformList.allocate() });
    const rc = await approved(root);
    const middle = createMandate({
      agentJwk: sub.publicJwk,
      actions: ['payments.transfer'],
      counterparties: ['acquaviva.example'],
      limits: { currency: 'EUR', per_operation: 15000, total: 30000 },
      nbf: root.nbf,
      exp: root.exp,
      maxDepth: 1,
      status: platformList.allocate(),
    });
    const leaf = createMandate({
      agentJwk: third.publicJwk,
      actions: ['payments.transfer'],
      counterparties: ['acquaviva.example'],
      limits: { currency: 'EUR', per_operation: 10000, total: 20000 },
      nbf: root.nbf,
      exp: root.exp,
      status: platformList.allocate(),
    });
    const toMiddle = await delegateMandate({ parent: root, parentAgentKey: agent.privateKey, child: middle });
    const toLeaf = await delegateMandate({ parent: middle, parentAgentKey: sub.privateKey, child: leaf });
    const twoHops: MandateChain = { root: rc.root, delegations: [toMiddle, toLeaf] };
    const allValid = await platformList.token();
    platformList.revoke(middle.status!);
    const middleRevoked = await platformList.token();
    add('seq-revoked-intermediate-delegation', 'Two hops below the root; the middle delegation is revoked while the leaf entry stays valid, and the leaf can no longer pay.', twoHops, await steps(twoHops, third.privateKey, leaf.id, [
      { at: 0, call: pay('acquaviva.example', 1000), statusLists: { [MANDATE_STATUS]: allValid }, expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('acquaviva.example', 1000), statusLists: { [MANDATE_STATUS]: middleRevoked }, expect: { decision: 'DENY', code: 'REVOKED', at: 1 } },
    ]));

    const parent = household({ currency: 'EUR', per_operation: 15000, total: 30000 }, { maxDepth: 1, status: platformList.allocate() });
    const pc = await approved(parent);
    const child = createMandate({
      agentJwk: sub.publicJwk,
      actions: ['payments.transfer'],
      counterparties: ['acquaviva.example'],
      limits: { currency: 'EUR', per_operation: 15000, total: 30000 },
      nbf: parent.nbf,
      exp: parent.exp,
      status: platformList.allocate(),
    });
    const oneHop: MandateChain = { root: pc.root, delegations: [await delegateMandate({ parent, parentAgentKey: agent.privateKey, child })] };
    const rootValid = await platformList.token();
    platformList.revoke(parent.status!);
    const rootRevoked = await platformList.token();
    add('seq-revoked-root-stops-sub-agent', 'The person revokes the root mandate: the sub-agent, whose own delegation is still valid, can no longer pay.', oneHop, await steps(oneHop, sub.privateKey, child.id, [
      { at: 0, call: pay('acquaviva.example', 1000), statusLists: { [MANDATE_STATUS]: rootValid }, expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('acquaviva.example', 1000), statusLists: { [MANDATE_STATUS]: rootRevoked }, expect: { decision: 'DENY', code: 'REVOKED', at: 0 } },
    ]));
  }

  // Delegations.
  {
    const parent = household({ currency: 'EUR', per_operation: 15000, total: 30000 }, { maxDepth: 1 });
    const pc = await approved(parent);
    const childInput = (limits: Mandate['limits'], extra: Partial<Parameters<typeof createMandate>[0]> = {}) =>
      createMandate({ agentJwk: sub.publicJwk, actions: ['payments.transfer'], counterparties: ['acquaviva.example'], limits, nbf: parent.nbf, exp: parent.exp, ...extra });
    /** Signed by hand, since delegateMandate refuses what attenuation forbids. */
    const byHand = async (child: Mandate, parentOf: Mandate = parent, root = pc.root): Promise<MandateChain> => ({
      root,
      delegations: [
        await new SignJWT({ mandate: child, parent_id: parentOf.id, parent_hash: mandateHash(parentOf), iat: t0 })
          .setProtectedHeader({ alg: 'ES256', typ: 'plenipo-delegation+jwt' })
          .sign(agent.privateKey),
      ],
    });
    const oneDelegated = async (id: string, description: string, chain: MandateChain, child: Mandate, expect: Expect) =>
      add(id, description, chain, await steps(chain, sub.privateKey, child.id, [{ at: 0, call: pay('acquaviva.example', 1000), expect }]));
    let child = childInput({ currency: 'EUR', per_operation: 20000, total: 30000 });
    await oneDelegated('seq-delegation-raises-limit', 'A delegation with a per-operation limit above its parent, for a payment within both.', await byHand(child), child, { decision: 'DENY', code: 'ATTENUATION_VIOLATION', at: 1 });
    child = childInput({ currency: 'EUR', per_operation: 15000 });
    await oneDelegated('seq-delegation-drops-total', 'A delegation that leaves out the total of its parent.', await byHand(child), child, { decision: 'DENY', code: 'ATTENUATION_VIOLATION', at: 1 });
    child = childInput({ currency: 'EUR', per_operation: 15000, total: 30000 }, { exp: parent.exp + 3600 });
    await oneDelegated('seq-delegation-outlives-parent', 'A delegation that expires after its parent.', await byHand(child), child, { decision: 'DENY', code: 'ATTENUATION_VIOLATION', at: 1 });
    child = childInput({ currency: 'EUR', per_operation: 15000, total: 30000 }, { counterparties: ['acquaviva.example', 'example.org'] });
    await oneDelegated('seq-delegation-adds-payee', 'A delegation that adds a payee its parent does not list, for a payment to a listed one.', await byHand(child), child, { decision: 'DENY', code: 'ATTENUATION_VIOLATION', at: 1 });
    const other = household({ currency: 'EUR', per_operation: 15000, total: 30000 }, { maxDepth: 1 });
    child = childInput({ currency: 'EUR', per_operation: 15000, total: 30000 });
    await oneDelegated('seq-delegation-wrong-parent', 'A delegation that names another mandate as its parent.', await byHand(child, other), child, { decision: 'DENY', code: 'DELEGATION_PARENT_MISMATCH', at: 1 });
    const flat = household({ currency: 'EUR', per_operation: 15000, total: 30000 }, { maxDepth: 0 });
    const flatRoot = await approved(flat);
    child = childInput({ currency: 'EUR', per_operation: 15000, total: 30000 }, { nbf: flat.nbf, exp: flat.exp });
    await oneDelegated('seq-delegation-not-allowed', 'A delegation under a mandate that allows none.', await byHand(child, flat, flatRoot.root), child, { decision: 'DENY', code: 'DELEGATION_NOT_ALLOWED', at: 1 });
  }

  // The root.
  {
    const m = household({ currency: 'EUR', per_operation: 15000, total: 30000 });
    const c = await approved(m);
    // The transaction data say what the person approved; an agent that widens them breaks their hash.
    const widened = JSON.parse(Buffer.from(c.root.transaction_data, 'base64url').toString('utf8'));
    widened.mandate.limits.per_operation = 150000;
    const tampered: MandateChain = { root: { ...c.root, transaction_data: Buffer.from(JSON.stringify(widened)).toString('base64url') }, delegations: [] };
    add('seq-tampered-transaction-data', 'Transaction data changed after the person approved them.', tampered, await steps(tampered, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 1000), expect: { decision: 'DENY', code: 'TX_DATA_MISMATCH', at: 0 } },
    ]));
    const o = household({ currency: 'EUR', per_operation: 15000, total: 30000 });
    const oc = await approved(o, outsiderWallet);
    add('seq-untrusted-pid-provider', 'A mandate approved with a PID from a provider the verifier does not trust.', oc, await steps(oc, agent.privateKey, o.id, [
      { at: 0, call: pay('acquaviva.example', 1000), expect: { decision: 'DENY', code: 'PID_ISSUER_UNTRUSTED', at: 0 } },
    ]));
  }

  // Wallet confirmation above the threshold, spent once.
  {
    const m = household({ currency: 'EUR', per_operation: 15000, total: 30000, confirm_above: 5000 });
    const c = await approved(m);
    const confirm = async (value: number) =>
      wallet.approveMandate(createPaymentConfirmation({ agentJwk: agent.publicJwk, action: 'payments.transfer', counterparty: 'acquaviva.example', amount: eur(value), nbf: t0, ttlSeconds: 300 }));
    const confirmation = await confirm(8950);
    add('seq-confirmation-once', 'A payment above the threshold with the wallet confirmation, then the same confirmation presented again.', c, await steps(c, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 8950), confirmation, expect: { decision: 'ALLOW' } },
      { at: 10, call: pay('acquaviva.example', 8950), confirmation, expect: { decision: 'DENY', code: 'CONFIRMATION_INVALID' } },
    ]));
    const other = await confirm(7000);
    add('seq-confirmation-other-amount', 'A confirmation of another amount does not confirm this payment.', c, await steps(c, agent.privateKey, m.id, [
      { at: 0, call: pay('acquaviva.example', 8950), confirmation: other, expect: { decision: 'DENY', code: 'CONFIRMATION_INVALID' } },
    ]));
  }

  const out = {
    profile: 'plenipo-0.3',
    kind: 'sequences',
    generated: new Date().toISOString().slice(0, 10),
    notes:
      'Each vector is a sequence of steps verified in order against the same stores: a fresh nonce store and spending ledger per vector, and, ' +
      'where verifier.idempotency or verifier.duplicates is true, a fresh idempotency store or duplicate store (lease 300 s, retention 24 h, on the vector clock). ' +
      'Verify each step at its own now, with the trusted issuers below, no revocation registry and no status cache: the status lists of a step are those of the step, ' +
      'or else of the vector, keyed by URI, and a URI that is absent cannot be obtained. Status lists of mandates are trusted when signed by one of statusIssuers. ' +
      'After an ALLOW, settle the step as its outcome says (default executed): executed commits the reservations and ends idempotency and duplicate records as executed, ' +
      'not_executed releases them, unknown leaves the reservations pending and ends the records as unknown. ' +
      'The PID provider pid-provider-outsider.test is deliberately not trusted. Where expect.code is absent only the decision is normative.',
    trustedIssuers: [provider.trusted, statusProvider.trusted],
    statusIssuers,
    vectors,
  };
  mkdirSync(new URL('../test-vectors/', import.meta.url), { recursive: true });
  writeFileSync(new URL('../test-vectors/plenipo-0.3-sequences.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
  console.log(`wrote ${vectors.length} sequence vectors (${vectors.reduce((n, v) => n + v.steps.length, 0)} steps) to test-vectors/plenipo-0.3-sequences.json`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
