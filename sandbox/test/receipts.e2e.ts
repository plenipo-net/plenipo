/**
 * Decision receipts in the sandbox bank (experimental): the PSD2-like API returns them, they verify with the keys
 * the bank publishes, and the bank's page checks them in the browser without sending them anywhere.
 */
import { createRequire } from 'node:module';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { verifyDecisionReceipt, verifyOutcomeReceipt } from 'plenipo/experimental';
import { SandboxAgentClient } from '../src/agent/client.js';
import { startSandbox, type Sandbox } from '../src/sandbox.js';

let sb: Sandbox;
let last: { receipt: string; disclosures: string[]; payload: Record<string, unknown> } | undefined;
let client: SandboxAgentClient;
// The browser check runs where Playwright is installed (it is not a dependency of the sandbox) and is skipped elsewhere.
type Browser = { newPage(): Promise<any>; close(): Promise<void> };
let browser: Browser | undefined;
const playwright = (() => {
  try {
    return createRequire(import.meta.url)('playwright') as { chromium: { launch(): Promise<Browser> } };
  } catch {
    return undefined;
  }
})();

beforeAll(async () => {
  sb = await startSandbox({ ports: { dashboard: 0, pid: 0, wallet: 0, platform: 0, bank: 0 } });
  client = new SandboxAgentClient({ platform: sb.urls.platform, wallet: sb.urls.wallet, bank: sb.urls.bank, dashboard: sb.urls.dashboard });
  browser = playwright ? await playwright.chromium.launch() : undefined;
});

afterAll(async () => {
  await browser?.close();
  await client?.close();
  await sb?.close();
});

describe('decision receipts in the sandbox bank', () => {
  it('returns receipts for a payment and for a refusal, which verify with the published keys', async () => {
    const mandateId = await client.obtainMandate({ agentName: 'Receipt test', person: 'luca', preset: 'utilities' });
    const { trustedVerifiers } = (await (await fetch(`${sb.urls.bank}/.well-known/plenipo-receipt-keys`)).json()) as { trustedVerifiers: [] };
    const paid = await client.restPay(mandateId, sb.bank.audiences.rest, { payee: 'lumen-energia.example', amount_cents: 6210, reference: 'Lumen 2026-12' });
    expect(paid.status).toBe(200);
    const v = await verifyDecisionReceipt(paid.receipt!.receipt, { trustedVerifiers, disclosures: paid.receipt!.disclosures });
    expect(v.payload).toMatchObject({ result: 'ALLOW', service: sb.bank.audiences.rest, amount: { value: 6210, currency: 'EUR' } });
    expect(v.revealed.counterparty).toBe('lumen-energia.example');
    expect(JSON.stringify(v.payload)).not.toContain('Bianchi');
    expect(await verifyOutcomeReceipt(paid.receipt!.outcome!, { trustedVerifiers })).toMatchObject({ outcome: 'executed', receipt: v.payload.jti });
    const refused = await client.restPay(mandateId, sb.bank.audiences.rest, { payee: 'rotaia.example', amount_cents: 3000, reference: 'not allowed' });
    expect(refused.status).toBe(403);
    expect((await verifyDecisionReceipt(refused.receipt!.receipt, { trustedVerifiers })).payload).toMatchObject({ result: 'DENY', code: 'COUNTERPARTY_NOT_PERMITTED' });
    last = { receipt: paid.receipt!.receipt, disclosures: paid.receipt!.disclosures, payload: v.payload as unknown as Record<string, unknown> };
  });

  it.skipIf(!playwright)('checks a receipt in the browser, on the bank page, without sending it anywhere', async () => {
    const paid = { receipt: last!, v: { payload: last!.payload } };
    const page = await browser!.newPage();
    const sent: string[] = [];
    page.on('request', (r: { method(): string; url(): string }) => sent.push(`${r.method()} ${new URL(r.url()).pathname}`));
    await page.goto(`${sb.urls.bank}/receipts/verify`);
    await page.fill('#receipt', paid.receipt.receipt);
    await page.fill('#disclosures', paid.receipt.disclosures.join(','));
    await page.click('#go');
    await page.waitForFunction(() => document.getElementById('out')!.textContent!.length > 0);
    const shown = await page.textContent('#out');
    expect(shown).toContain('valid');
    expect(shown).toContain('lumen-energia.example');
    // A changed receipt does not verify.
    const [h, , s] = paid.receipt.receipt.split('.');
    const changed = Buffer.from(JSON.stringify({ ...paid.v.payload, amount: { value: 1, currency: 'EUR' } })).toString('base64url');
    await page.fill('#receipt', `${h}.${changed}.${s}`);
    await page.fill('#disclosures', '');
    await page.click('#go');
    await page.waitForFunction(() => document.getElementById('out')!.textContent!.includes('signature'));
    // Nothing pasted left the page: the only requests are the page itself and the bank's public keys.
    expect(sent.filter((r) => !r.endsWith('/receipts/verify') && !r.endsWith('/.well-known/plenipo-receipt-keys'))).toEqual([]);
    expect(sent.every((r) => r.startsWith('GET '))).toBe(true);
    await page.close();
  });
});
