/**
 * A tool of the Vercel AI SDK (`ai`) guarded by Plenipo, without MCP. The `pay_invoice` tool calls
 * `verifyAuthorization` before it moves any money: a payee listed in the mandate passes, a payee outside
 * it is refused with a DENY code.
 *
 *   npm run example:ai-sdk
 *
 * No network and no model: the tool is called directly, as the agent loop would call it after the model
 * chose it. Everything runs in one process with test keys: a test PID provider and wallet stand in for the
 * EUDI ones.
 */
import { tool } from 'ai';
import { z } from 'zod';
import {
  createInvocation,
  createMandate,
  generateAgentKey,
  InMemoryNonceStore,
  InMemorySpendingLedger,
  verifyAuthorization,
  type MandateChain,
} from '../src/index.js';
import { createTestPidProvider, createTestWallet } from '../src/testing.js';

const SERVICE = 'https://payments.example';

// 1. Test identity: a PID provider and the person's wallet.
const pidProvider = await createTestPidProvider('https://pid.example.eu');
const wallet = await createTestWallet();
wallet.storePid(await pidProvider.issuePid(wallet.holderJwk, { given_name: 'Maria', family_name: 'Rossi' }));

// 2. The agent asks for a mandate and Maria approves it in her wallet.
const agent = await generateAgentKey();
const mandate = createMandate({
  agentJwk: agent.publicJwk,
  actions: ['payments.transfer'],
  counterparties: ['acquaviva.example', 'lumen-energia.example'],
  limits: { currency: 'EUR', per_operation: 15000, total: 30000 },
  ttlSeconds: 30 * 86400,
  purpose: 'Pay the household bills',
});
const chain: MandateChain = { root: await wallet.approveMandate(mandate), delegations: [] };

// 3. The tool. The model fills `input`; the chain and the signed invocation travel in the tool context,
//    which the model never sees. Here the tool is called directly with an invocation signed for that exact
//    input. In a real `generateText` loop the context is set before the model picks the payee and amount,
//    so the agent signs the invocation after the model chose the call, e.g. in a wrapper around `execute`.
const nonces = new InMemoryNonceStore();
const ledger = new InMemorySpendingLedger();

/** Stands in for the bank call. Here it always succeeds; a real one may throw before the money moves. */
async function simulatePayment(_payee: string, _amountMinor: number): Promise<void> {}

const payInvoice = tool({
  description: 'Pay an invoice to a payee',
  inputSchema: z.object({
    payee_host: z.string().describe('Host name of the payee, e.g. acquaviva.example'),
    amount_minor: z.number().int().positive().describe('Amount in euro cents'),
  }),
  contextSchema: z.object({ chain: z.custom<MandateChain>(), invocation: z.string() }),
  execute: async (input, { context }) => {
    // `expected` comes from the input, the call that will actually run, never from the invocation.
    // This example leaves idempotency out (spec section 5.1): a real service that may see retries passes
    // an idempotency store with `requireIdempotency`, and the agent sends `idempotencyKey`.
    const amount = { value: input.amount_minor, currency: 'EUR' };
    const decision = await verifyAuthorization(context.chain, context.invocation, {
      audience: SERVICE,
      trustedIssuers: [pidProvider.trusted],
      nonces,
      ledger,
      expected: { action: 'payments.transfer', counterparty: input.payee_host, amount, args: input },
    });
    if (decision.decision === 'DENY') return { status: 'refused', code: decision.code, reason: decision.reason };

    // The amount, and the operation when a mandate counts them, are reserved on the ledger. Commit them
    // after the payment; release them if the payment certainly did not happen.
    const reservations = [decision.reservation, decision.operation_reservation].filter(
      (r): r is string => r !== undefined,
    );
    try {
      await simulatePayment(input.payee_host, input.amount_minor);
    } catch (e) {
      // Release only when the bank says the payment did not happen. On a timeout or another unknown
      // outcome, leave the reservations pending until reconciled, as `guardTool` does: they keep counting.
      for (const r of reservations) await ledger.release(r);
      throw e;
    }
    for (const r of reservations) await ledger.commit(r);
    const who = `${decision.principal.given_name} ${decision.principal.family_name}`;
    return { status: 'paid', payee: input.payee_host, amount_minor: input.amount_minor, for: who };
  },
});

// 4. The agent: for each call it signs an invocation bound to the exact input, then runs the tool.
async function pay(payee_host: string, amount_minor: number) {
  const input = { payee_host, amount_minor };
  const invocation = await createInvocation(agent.privateKey, {
    chain,
    mandateId: mandate.id,
    action: 'payments.transfer',
    counterparty: payee_host,
    amount: { value: amount_minor, currency: 'EUR' },
    aud: SERVICE,
    args: input,
  });
  const result = await payInvoice.execute!(input, {
    toolCallId: crypto.randomUUID(),
    messages: [],
    context: { chain, invocation },
  });
  console.log(`pay ${payee_host} ${(amount_minor / 100).toFixed(2)} EUR`.padEnd(36), JSON.stringify(result));
}

await pay('acquaviva.example', 8950);
await pay('example.org', 1000);
