/**
 * Generates test-vectors/receipts-0.1.json: decision and outcome receipts (experimental, docs/receipts.md) with the
 * result a conforming checker reaches, valid or refused with a code. Run with `npm run vectors:receipts`. Signatures
 * are ECDSA, so a run replaces every token: the committed file is the reference.
 */
import { writeFileSync } from 'node:fs';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { createInvocation, createMandate, generateAgentKey, InMemoryNonceStore, InMemorySpendingLedger, verifyAuthorization } from '../src/index.js';
import { createDecisionReceipt, createOutcomeReceipt, OUTCOME_RECEIPT_TYP, RECEIPT_TYP } from '../src/experimental.js';
import { createTestPidProvider, createTestWallet } from '../src/testing.js';

const AUD = 'https://bank.example';
const VERIFIER = 'https://verifier.bank.example';

type Expect = { valid: true; kind: 'decision' | 'outcome'; result?: 'ALLOW' | 'DENY'; code?: string; revealed?: Record<string, string> } | { valid: false; error: string };

async function main() {
  const provider = await createTestPidProvider();
  const wallet = await createTestWallet();
  wallet.storePid(await provider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi' }));
  const agent = await generateAgentKey();
  const m = createMandate({ agentJwk: agent.publicJwk, actions: ['payments.transfer'], counterparties: ['acquaviva.example'], limits: { currency: 'EUR', per_operation: 15000, total: 30000 }, ttlSeconds: 86400 });
  const chain = { root: await wallet.approveMandate(m), delegations: [] };
  const bank = await generateKeyPair('ES256', { extractable: true });
  const other = await generateKeyPair('ES256', { extractable: true });
  const decide = async (value: number) => {
    const invocation = await createInvocation(agent.privateKey, { chain, mandateId: m.id, aud: AUD, action: 'payments.transfer', counterparty: 'acquaviva.example', amount: { value, currency: 'EUR' } });
    const d = await verifyAuthorization(chain, invocation, { trustedIssuers: [provider.trusted], audience: AUD, nonces: new InMemoryNonceStore(), ledger: new InMemorySpendingLedger() });
    return createDecisionReceipt(d, { verifierId: VERIFIER, signer: bank.privateKey, invocation, service: AUD, principalSecret: 'vector-pseudonym-secret-0000001' });
  };
  const allow = await decide(8950);
  const deny = await decide(15001);
  const outcome = await createOutcomeReceipt(allow.payload, 'executed', { verifierId: VERIFIER, signer: bank.privateKey });
  const sign = (payload: Record<string, unknown>, typ = RECEIPT_TYP, key = bank.privateKey) => new SignJWT(payload).setProtectedHeader({ alg: 'ES256', typ }).sign(key);
  const [h, , s] = allow.receipt.split('.');
  const forged = Buffer.from(JSON.stringify(['c2FsdHNhbHRzYWx0c2FsdA', 'counterparty', 'example.org'])).toString('base64url');

  const vectors: Array<{ id: string; description: string; receipt: string; disclosures?: string[]; expect: Expect }> = [
    { id: 'allow', description: 'A decision receipt of an ALLOW.', receipt: allow.receipt, expect: { valid: true, kind: 'decision', result: 'ALLOW', revealed: {} } },
    { id: 'allow-disclosed', description: 'The same receipt with the disclosure of its payee.', receipt: allow.receipt, disclosures: [allow.disclosures.counterparty!], expect: { valid: true, kind: 'decision', result: 'ALLOW', revealed: { counterparty: 'acquaviva.example' } } },
    { id: 'deny', description: 'A decision receipt of a DENY after the invocation was verified.', receipt: deny.receipt, expect: { valid: true, kind: 'decision', result: 'DENY', code: 'LIMIT_PER_OPERATION', revealed: {} } },
    { id: 'outcome', description: 'The outcome receipt of the ALLOW.', receipt: outcome.receipt, expect: { valid: true, kind: 'outcome' } },
    { id: 'altered', description: 'The ALLOW with its amount changed after signing.', receipt: `${h}.${Buffer.from(JSON.stringify({ ...allow.payload, amount: { value: 1, currency: 'EUR' } })).toString('base64url')}.${s}`, expect: { valid: false, error: 'SIGNATURE_INVALID' } },
    { id: 'other-key', description: 'A receipt in the name of the trusted verifier, signed with another key.', receipt: await sign({ ...allow.payload }, RECEIPT_TYP, other.privateKey), expect: { valid: false, error: 'SIGNATURE_INVALID' } },
    { id: 'untrusted', description: 'A receipt by a verifier that is not trusted.', receipt: await sign({ ...allow.payload, iss: 'https://someone.example' }), expect: { valid: false, error: 'UNTRUSTED' } },
    { id: 'wrong-typ', description: 'A receipt with another media type.', receipt: await sign({ ...allow.payload }, 'JWT'), expect: { valid: false, error: 'MALFORMED' } },
    { id: 'unknown-member', description: 'A receipt with a member the format does not define.', receipt: await sign({ ...allow.payload, settled: true }), expect: { valid: false, error: 'MALFORMED' } },
    { id: 'allow-with-code', description: 'An ALLOW that carries a deny code.', receipt: await sign({ ...allow.payload, code: 'LIMIT_TOTAL' }), expect: { valid: false, error: 'MALFORMED' } },
    { id: 'deny-with-principal', description: 'A DENY that names a person.', receipt: await sign({ ...deny.payload, principal: allow.payload.principal }), expect: { valid: false, error: 'MALFORMED' } },
    { id: 'disclosure-mismatch', description: 'A disclosure of another payee.', receipt: allow.receipt, disclosures: [forged], expect: { valid: false, error: 'MALFORMED' } },
    { id: 'outcome-unknown-value', description: 'An outcome receipt with an outcome the format does not define.', receipt: await sign({ ...outcome.payload, outcome: 'paid' }, OUTCOME_RECEIPT_TYP), expect: { valid: false, error: 'MALFORMED' } },
  ];
  const out = {
    format: 'plenipo-receipt 0.1 (experimental)',
    generated: new Date().toISOString().slice(0, 10),
    notes:
      'Check each receipt with the trusted verifiers below and the disclosures of the vector: a decision receipt (typ plenipo-receipt+jwt) or an outcome receipt (typ plenipo-outcome+jwt), ' +
      'by its typ. A valid one gives the result and the values its disclosures reveal; a refused one gives the error: MALFORMED, SIGNATURE_INVALID or UNTRUSTED.',
    trustedVerifiers: [{ iss: VERIFIER, jwk: await exportJWK(bank.publicKey) }],
    vectors,
  };
  writeFileSync(new URL('../test-vectors/receipts-0.1.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
  console.log(`wrote ${vectors.length} receipt vectors to test-vectors/receipts-0.1.json`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
