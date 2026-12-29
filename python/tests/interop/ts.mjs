// Bridge to the TypeScript library built in this repository (npm run build at the root).
//   root:       { agentJwk, mandate, confirm? } -> { chain, trusted, confirmation? }
//               the test wallet approves the mandate and, with `confirm`, a payment confirmation for the same agent
//   crosscheck: { mandates, pairs, chains, args? } -> what the library computes for each
//   act:        { trusted, chain, privateJwk, mandateId, aud, action, counterparty?, amount? } -> { decision, code?, at? }
//               the agent at the end of the chain signs an invocation with the library, the verifier decides
//   verify:     { trusted, aud, idempotency?, calls: [{ headers } | { chain, invocation, confirmation? }, expected?] }
//               -> [{ decision, code?, at? } | { malformed }], invocations signed elsewhere, one verifier for all calls;
//               an allowed call is recorded as executed, as a service would after running it
//   mcp:        { trusted, aud, tool: { action, money }, calls: [{ args, meta }] } -> { results, executed }
//               a tool wrapped with guardTool, called with the _meta the agent built
import { webcrypto } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

const base = process.env.PLENIPO_TS;
const lib = await import(pathToFileURL(join(base, 'dist/index.js')).href);
const testing = await import(pathToFileURL(join(base, 'dist/testing.js')).href);
const mcp = await import(pathToFileURL(join(base, 'dist/mcp.js')).href);
const input = JSON.parse(await new Promise((r) => { let s = ''; process.stdin.on('data', (d) => (s += d)); process.stdin.on('end', () => r(s)); }));
const out = (x) => process.stdout.write(JSON.stringify(x));
const short = (d) => ({ decision: d.decision, ...(d.code ? { code: d.code } : {}), ...(d.at !== undefined ? { at: d.at } : {}) });

switch (process.argv[2]) {
  case 'root': {
    const provider = await testing.createTestPidProvider();
    const wallet = await testing.createTestWallet();
    wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi' }));
    const root = await wallet.approveMandate(lib.createMandate({ agentJwk: input.agentJwk, ...input.mandate }));
    const confirmation = input.confirm
      ? await wallet.approveMandate(lib.createPaymentConfirmation({ agentJwk: input.agentJwk, ...input.confirm }))
      : undefined;
    out({ chain: { root, delegations: [] }, trusted: provider.trusted, ...(confirmation ? { confirmation } : {}) });
    break;
  }
  case 'crosscheck':
    out({
      validate: input.mandates.map((m) => lib.validateMandate(m)),
      mandateHash: input.mandates.map((m) => { try { return lib.mandateHash(m); } catch { return null; } }),
      attenuation: input.pairs.map(([p, c]) => lib.attenuationViolations(p, c)),
      chainHash: input.chains.map((c) => lib.chainHash(c)),
      argsHash: (input.args ?? []).map((a) => lib.argsHash(a)),
      amounts: (input.amounts ?? []).map((a) => lib.amountProblems(a)),
    });
    break;
  case 'act': {
    const key = await webcrypto.subtle.importKey('jwk', input.privateJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const invocation = await lib.createInvocation(key, {
      chain: input.chain, mandateId: input.mandateId, action: input.action, aud: input.aud,
      ...(input.counterparty ? { counterparty: input.counterparty } : {}),
      ...(input.amount ? { amount: input.amount } : {}),
    });
    const d = await lib.verifyAuthorization(input.chain, invocation, {
      trustedIssuers: [input.trusted], audience: input.aud,
      nonces: new lib.InMemoryNonceStore(), ledger: new lib.InMemorySpendingLedger(),
    });
    out(short(d));
    break;
  }
  case 'verify': {
    const nonces = new lib.InMemoryNonceStore();
    const ledger = new lib.InMemorySpendingLedger();
    const idempotency = input.idempotency ? new lib.InMemoryIdempotencyStore() : undefined;
    const results = [];
    for (const call of input.calls) {
      let { chain, invocation, confirmation } = call;
      if (call.headers) {
        const parsed = lib.parseAuthorizationHeaders(new Headers(call.headers));
        if (!parsed.ok) { results.push({ malformed: parsed.reason }); continue; }
        ({ chain, invocation, confirmation } = parsed);
      }
      const d = await lib.verifyAuthorization(chain, invocation, {
        trustedIssuers: [input.trusted], audience: input.aud, nonces, ledger,
        ...(idempotency ? { idempotency } : {}),
        ...(confirmation ? { confirmation } : {}),
        ...(call.expected ? { expected: call.expected } : {}),
      });
      if (d.decision === 'ALLOW') {
        for (const r of [d.reservation, d.operation_reservation]) if (r) await ledger.commit(r);
        if (d.idempotency) await idempotency.finish(d.idempotency.key, d.idempotency.attempt, 'executed');
      }
      results.push(short(d));
    }
    out(results);
    break;
  }
  case 'mcp': {
    let executed = 0;
    const money = input.tool.money;
    const tool = mcp.guardTool(async (args) => {
      executed += 1;
      return { content: [{ type: 'text', text: `done ${executed}` }] };
    }, {
      trustedIssuers: [input.trusted], audience: input.aud, action: input.tool.action,
      nonces: new lib.InMemoryNonceStore(), ledger: new lib.InMemorySpendingLedger(),
      idempotency: new lib.InMemoryIdempotencyStore(),
      counterparty: money ? (a) => a.payee : null,
      amount: money ? (a) => ({ value: a.amount_cents, currency: 'EUR' }) : null,
    });
    const results = [];
    for (const call of input.calls) results.push(await tool(call.args, { _meta: call.meta }));
    out({ results, executed });
    break;
  }
  default:
    process.exit(2);
}
