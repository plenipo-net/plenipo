// Bridge to the TypeScript library built in this repository (npm run build at the root).
//   root:      { agentJwk, mandate }  -> { chain, trusted }       the test wallet approves the mandate
//   crosscheck: { mandates, pairs, chains } -> what the library computes for each
//   act:       { trusted, chain, privateJwk, mandateId, aud, action, counterparty?, amount? } -> { decision, code?, at? }
//              the agent at the end of the chain signs an invocation, the verifier decides
import { webcrypto } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

const base = process.env.PLENIPO_TS;
const lib = await import(pathToFileURL(join(base, 'dist/index.js')).href);
const testing = await import(pathToFileURL(join(base, 'dist/testing.js')).href);
const input = JSON.parse(await new Promise((r) => { let s = ''; process.stdin.on('data', (d) => (s += d)); process.stdin.on('end', () => r(s)); }));
const out = (x) => process.stdout.write(JSON.stringify(x));

switch (process.argv[2]) {
  case 'root': {
    const provider = await testing.createTestPidProvider();
    const wallet = await testing.createTestWallet();
    wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi' }));
    const root = await wallet.approveMandate(lib.createMandate({ agentJwk: input.agentJwk, ...input.mandate }));
    out({ chain: { root, delegations: [] }, trusted: provider.trusted });
    break;
  }
  case 'crosscheck':
    out({
      validate: input.mandates.map((m) => lib.validateMandate(m)),
      mandateHash: input.mandates.map((m) => { try { return lib.mandateHash(m); } catch { return null; } }),
      attenuation: input.pairs.map(([p, c]) => lib.attenuationViolations(p, c)),
      chainHash: input.chains.map((c) => lib.chainHash(c)),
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
    out({ decision: d.decision, ...(d.code ? { code: d.code } : {}), ...(d.at !== undefined ? { at: d.at } : {}) });
    break;
  }
  default:
    process.exit(2);
}
