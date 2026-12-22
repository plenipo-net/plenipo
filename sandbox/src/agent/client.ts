/**
 * What an agent runtime needs to work in the sandbox: ask the platform for a mandate, have the person
 * approve it, and call the bank's MCP tools (or REST API) with a signed invocation attached.
 * Used by the scripted scenarios and by the LLM agent.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { Amount, Mandate, MandateChain, RootAuthorization } from 'plenipo';
import { META_KEY } from 'plenipo/mcp';
import { BINDING_META_KEY, bindCall, invocationFields, isToolBinding, type ToolBinding } from '../binding.js';
import type { MandateSpec } from '../catalog.js';

export interface SandboxEndpoints {
  platform: string;
  wallet: string;
  bank: string;
  dashboard?: string;
  /** Bearer token for posting dashboard events, when the dashboard requires one. */
  dashboardToken?: string;
  /** Fields added to every dashboard event, e.g. the demo code of a public scenario run. */
  noteFields?: Record<string, unknown>;
}

export interface CallOutcome {
  decision: 'ALLOW' | 'DENY';
  /** Deny code, or the bank's error code when the call was allowed but the operation failed. */
  code?: string;
  text: string;
  isError: boolean;
  data?: Record<string, unknown>;
  /** The bank returned the stored result of an earlier attempt with the same idempotency key. */
  replay?: boolean;
}

export interface SignedCall {
  name: string;
  args: Record<string, unknown>;
  meta: { chain: MandateChain; invocation: string; confirmation?: RootAuthorization };
}

export interface ToolInfo {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
  binding: ToolBinding;
}

async function json<T>(res: Response): Promise<T> {
  const text = await res.text();
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new Error(`HTTP ${res.status}: ${text.slice(0, 200)}`);
  }
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${(body as { error?: string }).error ?? text.slice(0, 200)}`);
  return body as T;
}

export class SandboxAgentClient {
  private mcp?: Client;
  private tools?: ToolInfo[];

  constructor(readonly endpoints: SandboxEndpoints) {}

  private async post<T>(url: string, body: unknown): Promise<T> {
    return json<T>(await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal: AbortSignal.timeout(15_000) }));
  }
  private async get<T>(url: string): Promise<T> {
    return json<T>(await fetch(url, { signal: AbortSignal.timeout(15_000) }));
  }

  /** Posts a narrative event to the dashboard; never fails the caller. */
  async note(type: string, data: Record<string, unknown>): Promise<void> {
    if (!this.endpoints.dashboard) return;
    try {
      await fetch(`${this.endpoints.dashboard}/api/agent-events`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(this.endpoints.dashboardToken ? { authorization: `Bearer ${this.endpoints.dashboardToken}` } : {}) },
        body: JSON.stringify({ type, ...data, ...this.endpoints.noteFields }),
        signal: AbortSignal.timeout(3000),
      });
    } catch {
      /* the dashboard is optional */
    }
  }

  /** Creates a mandate request at the platform. */
  async requestMandate(input: { agentName: string; preset?: string; spec?: MandateSpec; ttlSeconds?: number; emandate?: boolean; agentJwk?: unknown; profile?: 'it-wallet-1' | 'it-wallet-2' }) {
    const extra = {
      ...(input.emandate ? { transaction_data_type: 'emandate' } : {}),
      ...(input.profile ? { profile: input.profile } : {}),
      ...(input.agentJwk ? { agent_jwk: input.agentJwk } : {}),
    };
    const body = input.preset
      ? { agent_name: input.agentName, preset: input.preset, ...(input.ttlSeconds ? { ttl_seconds: input.ttlSeconds } : {}), ...extra }
      : {
          agent_name: input.agentName,
          actions: input.spec!.actions,
          counterparties: input.spec!.counterparties,
          ...(input.spec!.accounts ? { accounts: input.spec!.accounts } : {}),
          limits: input.spec!.limits,
          ttl_seconds: input.ttlSeconds ?? input.spec!.ttlSeconds,
          max_depth: input.spec!.maxDepth,
          purpose: input.spec!.purpose,
          ...extra,
        };
    const r = await this.post<{ request_id: string; mandate_id: string; request_uri: string; authorization_url: string; wallet_url?: string; state: string }>(
      `${this.endpoints.platform}/api/requests`,
      body,
    );
    // A tagged run (a public scenario) names its ids so the dashboard can follow them into its feed.
    if (this.endpoints.noteFields) await this.note('mandate_request_sent', { request_id: r.request_id, mandate_id: r.mandate_id, agent: input.agentName });
    return r;
  }

  /** Plays the person: the wallet fetches the request and the person approves or refuses it. */
  async walletDecide(requestUri: string, clientId: string, person: string, decision: 'approve' | 'refuse', requestUriMethod?: 'get' | 'post') {
    const r = await this.walletOpen(requestUri, clientId, person, requestUriMethod);
    return this.walletDecideById(r.id, person, decision);
  }

  /** The person opens a request link (or scans its QR code) in the wallet. */
  async walletOpen(requestUri: string, clientId: string, person: string, requestUriMethod?: 'get' | 'post') {
    return this.post<{ id: string; state: string }>(`${this.endpoints.wallet}/api/requests`, {
      client_id: clientId,
      request_uri: requestUri,
      person,
      ...(requestUriMethod ? { request_uri_method: requestUriMethod } : {}),
    });
  }

  /** The person answers a request already open in the wallet. */
  async walletDecideById(id: string, person: string, decision: 'approve' | 'refuse') {
    return this.post<{ state: string; outcome: string }>(`${this.endpoints.wallet}/api/requests/${id}/decision`, { decision, person });
  }

  async requestState(requestId: string) {
    return this.get<{ state: string; mandate_id: string; error?: string }>(`${this.endpoints.platform}/api/requests/${requestId}`);
  }

  /** Waits until the person has answered in the wallet. */
  async waitForApproval(requestId: string, timeoutMs = 600_000, onTick?: () => void): Promise<{ state: string; mandate_id: string; error?: string }> {
    const until = Date.now() + timeoutMs;
    for (;;) {
      const s = await this.requestState(requestId);
      if (s.state !== 'pending') return s;
      if (Date.now() > until) throw new Error('timed out waiting for the wallet');
      onTick?.();
      await new Promise((r) => setTimeout(r, 500));
    }
  }

  /**
   * Asks the person to confirm one payment above the mandate's `confirm_above` and has them approve it in the
   * sandbox wallet; returns what the agent presents with that payment.
   */
  async obtainConfirmation(mandateId: string, person: string, payment: { action: string; counterparty: string; amount: { value: number; currency: string } }): Promise<RootAuthorization> {
    const req = await this.post<{ request_id: string; request_uri: string; authorization_url: string }>(`${this.endpoints.platform}/api/mandates/${mandateId}/confirmations`, payment);
    const clientId = new URL(req.authorization_url).searchParams.get('client_id')!;
    await this.walletDecide(req.request_uri, clientId, person, 'approve');
    const s = await this.waitForApproval(req.request_id, 10_000);
    if (s.state !== 'active') throw new Error(`confirmation not approved: ${s.state} ${s.error ?? ''}`);
    const view = (await this.requestState(req.request_id)) as unknown as { confirmation?: RootAuthorization };
    if (!view.confirmation) throw new Error('the platform returned no confirmation');
    return view.confirmation;
  }

  /** Requests a mandate and has the person approve it in the sandbox wallet, end to end over HTTP. */
  async obtainMandate(input: { agentName: string; person: string; preset?: string; spec?: MandateSpec; ttlSeconds?: number; emandate?: boolean; profile?: 'it-wallet-1' }): Promise<string> {
    const req = await this.requestMandate(input);
    const clientId = new URL(req.authorization_url).searchParams.get('client_id')!;
    await this.walletDecide(req.request_uri, clientId, input.person, 'approve');
    const s = await this.waitForApproval(req.request_id, 10_000);
    if (s.state !== 'active') throw new Error(`mandate not approved: ${s.state} ${s.error ?? ''}`);
    return s.mandate_id;
  }

  async delegate(parentId: string, agentName: string, spec: MandateSpec): Promise<string> {
    const r = await this.post<{ id: string }>(`${this.endpoints.platform}/api/mandates/${parentId}/delegate`, {
      agent_name: agentName,
      actions: spec.actions,
      counterparties: spec.counterparties,
      limits: spec.limits,
      ttl_seconds: spec.ttlSeconds,
      max_depth: spec.maxDepth,
      purpose: spec.purpose,
    });
    return r.id;
  }

  async setMandateState(id: string, action: 'revoke' | 'suspend' | 'reinstate') {
    return this.post(`${this.endpoints.platform}/api/mandates/${id}/${action}`, {});
  }

  async mandate(id: string): Promise<{ mandate: Mandate; state: string; principal: Record<string, unknown> }> {
    return this.get(`${this.endpoints.platform}/api/mandates/${id}`);
  }

  /** Asks the platform, which holds the agent's key, to sign an invocation. */
  async sign(mandateId: string, call: { action: string; counterparty?: string; amount?: Amount; aud: string; args: unknown; idempotency_key?: string }) {
    return this.post<{ chain: MandateChain; invocation: string }>(`${this.endpoints.platform}/api/mandates/${mandateId}/invocations`, call);
  }

  // ---- MCP ----
  async connect(): Promise<void> {
    if (this.mcp) return;
    const client = new Client({ name: 'plenipo-sandbox-agent', version: '0.1.0' });
    await client.connect(new StreamableHTTPClientTransport(new URL(`${this.endpoints.bank}/mcp`)));
    this.mcp = client;
  }

  async listTools(): Promise<ToolInfo[]> {
    if (this.tools) return this.tools;
    await this.connect();
    const { tools } = await this.mcp!.listTools();
    this.tools = tools.flatMap((t) => {
      const binding = t._meta?.[BINDING_META_KEY];
      return isToolBinding(binding) ? [{ name: t.name, description: t.description, inputSchema: t.inputSchema as Record<string, unknown>, binding }] : [];
    });
    return this.tools;
  }

  /**
   * Keeps only the arguments the tool declares: the server validates and strips the rest, and the
   * invocation is bound to the hash of exactly the arguments the server will see.
   */
  normaliseArgs(tool: ToolInfo, args: Record<string, unknown>): Record<string, unknown> {
    const props = Object.keys((tool.inputSchema.properties as Record<string, unknown>) ?? {});
    return Object.fromEntries(Object.entries(args ?? {}).filter(([k, v]) => props.includes(k) && v !== undefined));
  }

  /**
   * Builds a signed call without sending it, so a scenario can send it twice (replay). With
   * `idempotencyKey`, the invocation carries it: every attempt of one intention uses the same key.
   */
  async prepareCall(mandateId: string, name: string, rawArgs: Record<string, unknown>, opts: { idempotencyKey?: string } = {}): Promise<SignedCall> {
    const tool = (await this.listTools()).find((t) => t.name === name);
    if (!tool) throw new Error(`the bank has no tool ${name}`);
    const args = this.normaliseArgs(tool, rawArgs);
    const signed = await this.sign(mandateId, {
      ...invocationFields(bindCall(tool.binding, args)),
      aud: tool.binding.audience,
      args,
      ...(opts.idempotencyKey ? { idempotency_key: opts.idempotencyKey } : {}),
    });
    return { name, args, meta: signed };
  }

  async send(call: SignedCall): Promise<CallOutcome> {
    await this.connect();
    const res = await this.mcp!.callTool({ name: call.name, arguments: call.args, _meta: { [META_KEY]: call.meta } });
    const text = ((res.content as Array<{ type: string; text?: string }>) ?? []).map((c) => c.text ?? '').join('\n');
    const sc = (res.structuredContent ?? {}) as Record<string, unknown>;
    const plenipo = sc.plenipo as { decision: 'DENY'; code: string } | undefined;
    if (plenipo?.decision === 'DENY') return { decision: 'DENY', code: plenipo.code, text, isError: true };
    // The stored answer of an earlier attempt with the same idempotency key: the bank did not run it again.
    const replay = (res._meta as Record<string, unknown> | undefined)?.['plenipo/replay'] === true;
    return { decision: 'ALLOW', code: res.isError ? String(sc.error ?? 'error') : undefined, text, isError: Boolean(res.isError), data: sc, ...(replay ? { replay } : {}) };
  }

  async callTool(mandateId: string, name: string, args: Record<string, unknown>, opts: { idempotencyKey?: string; confirmation?: RootAuthorization } = {}): Promise<CallOutcome> {
    const call = await this.prepareCall(mandateId, name, args, opts);
    if (opts.confirmation) call.meta.confirmation = opts.confirmation;
    return this.send(call);
  }

  // ---- PSD2-like REST ----
  async restBalance(mandateId: string, aud: string) {
    const signed = await this.sign(mandateId, { action: 'account.read', aud, args: {} });
    const res = await fetch(`${this.endpoints.bank}/psd2/v1/accounts/balance`, { headers: this.restHeaders(signed) });
    return { status: res.status, body: (await res.json()) as Record<string, unknown> };
  }

  async restPay(mandateId: string, aud: string, body: { payee: string; amount_cents: number; reference: string }) {
    const signed = await this.sign(mandateId, { action: 'payments.transfer', counterparty: body.payee, amount: { value: body.amount_cents, currency: 'EUR' }, aud, args: body });
    const res = await fetch(`${this.endpoints.bank}/psd2/v1/payments`, {
      method: 'POST',
      headers: { ...this.restHeaders(signed), 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
    // Decision receipts (experimental): what the bank decided, signed by the bank, with the payee disclosure.
    const receipt = res.headers.get('plenipo-receipt') ?? undefined;
    return {
      status: res.status,
      body: (await res.json()) as Record<string, unknown>,
      ...(receipt
        ? { receipt: { receipt, disclosures: (res.headers.get('plenipo-receipt-disclosures') ?? '').split(',').filter(Boolean), outcome: res.headers.get('plenipo-outcome-receipt') ?? undefined } }
        : {}),
    };
  }

  private restHeaders(signed: { chain: MandateChain; invocation: string }): Record<string, string> {
    return { 'plenipo-chain': Buffer.from(JSON.stringify(signed.chain)).toString('base64url'), 'plenipo-invocation': signed.invocation };
  }

  async close(): Promise<void> {
    await this.mcp?.close();
    this.mcp = undefined;
    this.tools = undefined;
  }
}
