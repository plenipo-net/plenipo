/**
 * The Plenipo agent bridge, without any transport: what an MCP client such as Claude Desktop needs to act
 * at the bank under a mandate.
 *
 * - The agent key is generated here and never leaves: the platform only receives its public key ("bring
 *   your own key") and the bridge signs every invocation itself.
 * - A mandate is requested from the agent platform; the person approves it in their wallet; the bridge
 *   then keeps the approved chain.
 * - The bank's MCP tools are mirrored: each call is signed for exactly its arguments and the chain, sent
 *   with the Plenipo `_meta`, and the bank's answer (or DENY) is returned verbatim.
 * - Tools the bank marks `idempotent` get an idempotency key, saved in the state before the call goes out.
 *   When the outcome stays unknown (the bank did not answer, the host restarted), the next call to the same
 *   tool with the same arguments reuses the key, so the bank answers it instead of paying a second time.
 *
 * State goes through a `BridgeStateStore`: a file for the stdio bridge, a per-session store for a hosted
 * variant. Nothing here writes anywhere else.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { exportJWK, generateKeyPair, importJWK, type JWK } from 'jose';
import { argsHash, chainHash, createInvocation, newIdempotencyKey, peekInvocation, type Mandate, type MandateChain, type RootAuthorization } from 'plenipo';
import { META_KEY } from 'plenipo/mcp';
import { BINDING_META_KEY, bindCall, invocationFields, isToolBinding, type ToolBinding } from '../binding.js';

/** "The request expires at 15:12 UTC, in 10 minutes: ..." for an ISO time, or nothing. */
function expiryLine(iso: string | undefined): string {
  if (!iso) return '';
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return '';
  const minutes = Math.max(0, Math.ceil((t - Date.now()) / 60000));
  return `The request expires at ${new Date(t).toISOString().slice(11, 16)} UTC, in ${minutes} minutes: the person must approve before then, or you ask again. `;
}

export interface BridgeState {
  agent?: { privateJwk: JWK; publicJwk: JWK };
  /** The request waiting for the person's approval. */
  pending?: { requestId: string; mandateId: string; walletUrl?: string; authorizationUrl: string; createdAt: string; expiresAt?: string };
  /** The approved mandate and its chain. */
  mandate?: { id: string; chain: MandateChain; mandate: Mandate; approvedAt: string };
  last?: LastDecision;
  /** Payment confirmations asked for (`limits.confirm_above`), each spent by the payment it confirms. */
  confirmations?: Array<{ requestId: string; mandateId: string; payee: string; amountCents: number; authorizationUrl: string; root?: RootAuthorization }>;
  /**
   * Calls to idempotent tools whose outcome is not settled yet, by mandate, tool and arguments, each with its
   * idempotency key. An entry is written before the call is sent, so it survives a crash or a restart of the
   * host, and stays until the bank's answer settles the call: other calls in between do not touch it.
   */
  open?: Record<string, { idem: string; at: string }>;
  /** 0.5.0 drafts kept a single open call; read once and moved into `open`. */
  retry?: { tool: string; args_hash: string; idem: string; mandate_id: string; at: string };
}

/**
 * Open calls are kept this long at most, and this many at most. An open call is one whose outcome the bridge
 * never learned; the bank keeps such a key blocked until someone reconciles it, so the bridge keeps it long.
 */
const OPEN_CALL_MAX_AGE_MS = 30 * 24 * 3600_000;
const OPEN_CALL_MAX = 200;

function openCallKey(mandateId: string, tool: string, argsHashValue: string): string {
  return `${mandateId}|${tool}|${argsHashValue}`;
}

/**
 * The open calls of a state, without entries too old or too many. The single slot of the 0.5.0 drafts
 * (`retry`, hashed as `argsHash({ tool, args })`) is folded in under the key of the call it matches.
 */
function openCalls(state: BridgeState, call?: { mandateId: string; tool: string; args: Record<string, unknown> }): Record<string, { idem: string; at: string }> {
  const open = { ...(state.open ?? {}) };
  const r = state.retry;
  if (r && call && r.mandate_id === call.mandateId && r.tool === call.tool && r.args_hash === argsHash({ tool: call.tool, args: call.args })) {
    open[openCallKey(call.mandateId, call.tool, argsHash(call.args))] ??= { idem: r.idem, at: r.at };
  }
  const now = Date.now();
  const kept = Object.entries(open)
    .filter(([, v]) => now - Date.parse(v.at) < OPEN_CALL_MAX_AGE_MS)
    .sort(([, a], [, b]) => Date.parse(b.at) - Date.parse(a.at))
    .slice(0, OPEN_CALL_MAX);
  return Object.fromEntries(kept);
}

export interface LastDecision {
  at: string;
  tool: string;
  args: Record<string, unknown>;
  invocation?: { action: string; counterparty?: string; amount?: { value: number; currency: string }; aud: string; nonce: string; chain_hash?: string; idem?: string };
  decision: 'ALLOW' | 'DENY' | 'ERROR' | 'NOT_SENT';
  code?: string;
  text: string;
}

/** Where the bridge keeps its state; one per user session. */
export interface BridgeStateStore {
  load(): Promise<BridgeState>;
  save(state: BridgeState): Promise<void>;
}

export class MemoryStateStore implements BridgeStateStore {
  private state: BridgeState = {};
  async load() {
    return structuredClone(this.state);
  }
  async save(s: BridgeState) {
    this.state = structuredClone(s);
  }
}

export interface BridgeConfig {
  platformUrl: string;
  /** The platform as a person's browser or phone reaches it, when it differs from platformUrl. */
  publicPlatformUrl?: string;
  bankUrl: string;
  /** Optional: narrative events for the sandbox dashboard. */
  dashboardUrl?: string;
  /** Bearer token for posting to the dashboard, when it requires one. */
  dashboardToken?: string;
  store: BridgeStateStore;
  /** Where to log; must not be stdout for the stdio bridge. */
  log?: (line: string) => void;
  /** Fields added to every dashboard event. */
  noteFields?: Record<string, unknown>;
  /** Hosted demo: demo codes, given out with the first mandate request of a session (see agent-gateway.ts). */
  demo?: DemoCodes;
  /** How long the bank may keep using a cached status list: what a revocation waits for, in seconds. */
  statusCacheSeconds?: number;
}

/**
 * Demo codes of a hosted bridge. A code names one mandate journey and the state behind it, not a connection:
 * an MCP client may open several connections for one conversation, and a later connection can take the
 * journey over with the code.
 */
export interface DemoCodes {
  /** A new code with an empty state store. */
  open(): { code: string; store: BridgeStateStore };
  /** The state store of an existing code, or undefined. */
  adopt(code: string): BridgeStateStore | undefined;
  /** Where the person watches the journey live. */
  watchUrl(code: string): string;
}

export interface ToolText {
  text: string;
  isError?: boolean;
  data?: Record<string, unknown>;
}

export interface MirroredTool {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
  binding: ToolBinding;
}

export interface MandateRequestInput {
  payees: string[];
  per_payment_eur: number;
  total_eur: number;
  per_month_eur?: number;
  max_payments?: number;
  confirm_above_eur?: number;
  payee_accounts?: boolean;
  days: number;
  purpose: string;
  actions?: string[];
  emandate?: boolean;
}

const HOST_RE = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;
const ACTION_RE = /^[a-z0-9_-]+(\.[a-z0-9_-]+)*(\.\*)?$/;

/** Plain-language reading of the deny codes the bank returns. */
export const DENY_EXPLANATIONS: Record<string, string> = {
  LIMIT_PER_OPERATION: 'the amount is above the per-payment limit the person approved',
  LIMIT_OPERATIONS: 'the payment would exceed the number of payments the mandate allows',
  CONFIRMATION_REQUIRED: 'the person wants to confirm payments above this amount one by one: call confirm_payment with the same payee and amount, have the person approve it in the wallet, then call transfer again',
  CONFIRMATION_INVALID: 'the confirmation does not match this payment or was already used: ask for a new one with confirm_payment',
  LIMIT_PERIOD: 'this payment would go above what the person allows in this day, week or month; mandate_status shows the limits. It may pass in the next period, unless the amount alone is above the limit',
  LIMIT_TOTAL: 'this payment would take the spending under the mandate above its approved total',
  COUNTERPARTY_NOT_PERMITTED: 'the payee is not one of the payees the person approved',
  ACTION_NOT_PERMITTED: 'the mandate does not allow this kind of operation',
  REVOKED: 'the person (or the platform) revoked or suspended the mandate',
  EXPIRED: 'the mandate has expired',
  NOT_YET_VALID: 'the mandate is not valid yet',
  REPLAY: 'this exact signed call was already used once',
  PID_REVOKED: "the person's identity credential (PID) was revoked by its issuer",
  TX_DATA_MISMATCH: 'the mandate presented is not the one the person approved in the wallet',
  INVOCATION_MISMATCH: 'what was signed does not match the call the bank received',
  INVOCATION_STALE: 'the signed call is too old or from the future (clock problem)',
  STATUS_UNAVAILABLE: 'the bank could not check whether the mandate is still valid; trying again later may work',
  STATUS_UNTRUSTED: 'a status list could not be verified (origin or signer not trusted), so the bank cannot tell whether the credential is still valid',
  MALFORMED: 'the call or its authorization could not be read',
  IDEMPOTENCY_IN_PROGRESS: 'the same call is still being processed by the bank; ask again in a few seconds',
  IDEMPOTENCY_UNRESOLVED: 'the bank does not know yet whether the earlier attempt of this call was executed; it must check before anything else happens',
  IDEMPOTENCY_CONFLICT: 'this retry does not match the call it claims to repeat',
  ALREADY_EXECUTED: 'the earlier attempt of this call was already executed: nothing was paid a second time',
  DUPLICATE_SUSPECTED: 'an identical payment under this mandate was already made (or is being made): nothing was paid a second time. If the person really wants to pay it again, they approve a new mandate',
  IDEMPOTENCY_REQUIRED: 'the bank requires an idempotency key on payments',
  MANDATE_TOO_BROAD: 'the bank does not accept payments under a mandate without a payee list or a total limit; ask the person for a narrower mandate',
};

/** Plain-language reading of the errors the bank returns when it did not execute an allowed call. */
export const ERROR_EXPLANATIONS: Record<string, string> = {
  no_account:
    "the verifier allowed the call, but the bank holds no account for the person who approved the mandate: the given name, family name and birth date in their PID must match an account holder (in the sandbox, for example Maria Rossi born 1984-03-12); the bank's answer names the value that differs",
};

/**
 * Deny codes that settle a call: the earlier attempt ran, or the key belongs to another request. Any other
 * denial may come before the bank even looked at the key (a suspended mandate, a stale invocation), so the
 * call stays open and its next identical call reuses the key.
 */
const SETTLES = new Set(['ALREADY_EXECUTED', 'IDEMPOTENCY_CONFLICT', 'DUPLICATE_SUSPECTED']);

const euroToCents = (v: number) => Math.round(v * 100);

export class BridgeCore {
  private bank?: Client;
  private tools?: MirroredTool[];
  private readonly log: (line: string) => void;
  private store: BridgeStateStore;
  /** Every state write goes through this chain: MCP clients call tools in parallel. */
  private queue: Promise<unknown> = Promise.resolve();
  /** The hosted demo code of this journey, once a mandate was requested or a code adopted. */
  demoCode?: string;

  constructor(readonly config: BridgeConfig) {
    this.log = config.log ?? (() => {});
    this.store = config.store;
  }

  /** Runs `fn` after every state write queued before it. */
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => undefined);
    return run;
  }

  /**
   * Saves a state loaded earlier. The open calls are not taken from it: they change only through
   * `updateOpen`, and a stale copy must never drop one written in the meantime by a parallel call.
   */
  private saveState(state: BridgeState): Promise<void> {
    return this.serial(async () => {
      const current = await this.store.load();
      const next: BridgeState = { ...state };
      delete next.open;
      delete next.retry;
      if (current.open) next.open = current.open;
      if (current.retry) next.retry = current.retry;
      await this.store.save(next);
    });
  }

  /** Changes the open calls (and only them) in the latest state, atomically with respect to other writes. */
  private updateOpen<T>(fn: (open: Record<string, { idem: string; at: string }>, state: BridgeState) => T, call?: { mandateId: string; tool: string; args: Record<string, unknown> }): Promise<T> {
    return this.serial(async () => {
      const current = await this.store.load();
      const open = openCalls(current, call);
      const result = fn(open, current);
      if (call && current.retry?.mandate_id === call.mandateId && current.retry.tool === call.tool && current.retry.args_hash === argsHash({ tool: call.tool, args: call.args })) {
        delete current.retry;
      }
      current.open = open;
      await this.store.save(current);
      return result;
    });
  }

  /** The line that tells the person where to watch, for a hosted demo with a code. */
  private demoLine(): string {
    if (!this.config.demo || !this.demoCode) return '';
    return `\n\nThis is the public Plenipo sandbox: test identities, play money. Demo code ${this.demoCode}: the person can watch every step live at ${this.config.demo.watchUrl(this.demoCode)}`;
  }

  private async http<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
    const res = await fetch(`${this.config.platformUrl}${path}`, {
      method,
      headers: body === undefined ? {} : { 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(10_000),
    });
    const text = await res.text();
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch {
      json = { error: text.slice(0, 200) };
    }
    if (!res.ok) throw new Error(`the agent platform answered HTTP ${res.status}: ${(json as { error?: string }).error ?? ''}`);
    return json as T;
  }

  /** Posts a narrative event to the dashboard, if one is configured. Never throws. */
  async note(type: string, data: Record<string, unknown>): Promise<void> {
    if (!this.config.dashboardUrl) return;
    try {
      await fetch(`${this.config.dashboardUrl}/api/agent-events`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...(this.config.dashboardToken ? { authorization: `Bearer ${this.config.dashboardToken}` } : {}) },
        body: JSON.stringify({ type, ...data, ...this.config.noteFields, ...(this.demoCode ? { demo_code: this.demoCode } : {}) }),
        signal: AbortSignal.timeout(2000),
      });
    } catch {
      /* the dashboard is optional */
    }
  }

  /** The agent key, created on first use. The private key stays in the state store. */
  private async agent(state: BridgeState): Promise<{ privateJwk: JWK; publicJwk: JWK }> {
    if (state.agent) return state.agent;
    const { privateKey } = await generateKeyPair('ES256', { extractable: true });
    const privateJwk = await exportJWK(privateKey);
    state.agent = { privateJwk, publicJwk: { kty: 'EC', crv: 'P-256', x: privateJwk.x, y: privateJwk.y } };
    await this.saveState(state);
    this.log('generated a new agent key');
    return state.agent;
  }

  async requestMandate(input: MandateRequestInput): Promise<ToolText> {
    const payees = input.payees ?? [];
    if (!Array.isArray(payees) || payees.length === 0 || payees.length > 20 || !payees.every((p) => typeof p === 'string' && HOST_RE.test(p))) {
      return { isError: true, text: 'payees must be 1 to 20 payee ids (their domain names, e.g. acquaviva.example); call list_payees after approval to see the register' };
    }
    const actions = input.actions ?? ['payments.transfer', 'account.read'];
    if (!Array.isArray(actions) || actions.length === 0 || !actions.every((a) => typeof a === 'string' && ACTION_RE.test(a))) {
      return { isError: true, text: 'actions must be dotted names such as payments.transfer or account.read' };
    }
    for (const [k, v, max] of [
      ['per_payment_eur', input.per_payment_eur, 100_000],
      ['total_eur', input.total_eur, 1_000_000],
      ['days', input.days, 90],
    ] as const) {
      if (typeof v !== 'number' || !Number.isFinite(v) || v <= 0 || v > max) return { isError: true, text: `${k} must be a positive number up to ${max}` };
    }
    if (input.per_payment_eur > input.total_eur) return { isError: true, text: 'per_payment_eur cannot exceed total_eur' };
    if (input.confirm_above_eur !== undefined && (typeof input.confirm_above_eur !== 'number' || !Number.isFinite(input.confirm_above_eur) || input.confirm_above_eur < 0)) {
      return { isError: true, text: 'confirm_above_eur must be a non-negative amount in euro' };
    }
    if (input.per_month_eur !== undefined && (typeof input.per_month_eur !== 'number' || !Number.isFinite(input.per_month_eur) || input.per_month_eur <= 0)) {
      return { isError: true, text: 'per_month_eur must be a positive amount in euro' };
    }
    if (input.max_payments !== undefined && (!Number.isSafeInteger(input.max_payments) || input.max_payments < 1 || input.max_payments > 1000)) {
      return { isError: true, text: 'max_payments must be a whole number from 1 to 1000' };
    }
    if (typeof input.purpose !== 'string' || input.purpose.trim().length < 5) return { isError: true, text: 'purpose must say, in words the person will read, what the mandate is for' };

    if (this.config.demo && !this.demoCode) {
      const opened = this.config.demo.open();
      // Carry over what this connection already holds (its agent key), so nothing signed so far is orphaned.
      await opened.store.save(await this.store.load());
      this.store = opened.store;
      this.demoCode = opened.code;
      await this.note('session_started', { text: `An agent started a mandate journey (demo code ${opened.code})` });
    }
    const state = await this.store.load();
    const agent = await this.agent(state);
    const req = await this.http<{ request_id: string; mandate_id: string; request_uri: string; authorization_url: string; wallet_url?: string; expires_at?: string }>('POST', '/api/requests', {
      agent_name: 'Claude (MCP bridge)',
      agent_jwk: agent.publicJwk,
      actions,
      counterparties: payees,
      limits: {
        currency: 'EUR',
        per_operation: euroToCents(input.per_payment_eur),
        total: euroToCents(input.total_eur),
        ...(input.per_month_eur !== undefined ? { per_month: euroToCents(input.per_month_eur) } : {}),
        ...(input.max_payments !== undefined ? { max_operations: input.max_payments } : {}),
        ...(input.confirm_above_eur !== undefined ? { confirm_above: euroToCents(input.confirm_above_eur) } : {}),
      },
      ttl_seconds: Math.round(input.days * 24 * 3600),
      purpose: input.purpose.trim().slice(0, 300),
      ...(input.payee_accounts === true ? { payee_accounts: true } : {}),
      ...(input.emandate ? { transaction_data_type: 'emandate' } : {}),
    });
    state.pending = {
      requestId: req.request_id,
      mandateId: req.mandate_id,
      walletUrl: req.wallet_url,
      authorizationUrl: req.authorization_url,
      createdAt: new Date().toISOString(),
      ...(req.expires_at ? { expiresAt: req.expires_at } : {}),
    };
    await this.saveState(state);
    await this.note('note', { text: `Claude asked for a mandate: ${input.purpose}`, request_id: req.request_id, mandate_id: req.mandate_id });
    const link = req.wallet_url ?? req.authorization_url;
    return {
      text:
        `Mandate requested. The person must now approve it in their wallet. Ask them to open this link (it shows exactly what you will be allowed to do) and approve:\n\n${link}\n\n` +
        `A phone wallet can scan the QR code at ${this.config.publicPlatformUrl ?? this.config.platformUrl}/requests/${req.request_id}.\n\n` +
        expiryLine(req.expires_at) +
        'Tell the person plainly that approving gives you permission and pays nothing: nothing happens at the bank until they come back and tell you they approved. ' +
        'Then call mandate_status, and act only once the mandate is active.' +
        this.demoLine(),
      data: {
        request_id: req.request_id,
        mandate_id: req.mandate_id,
        wallet_url: req.wallet_url,
        authorization_url: req.authorization_url,
        request_uri: req.request_uri,
        client_id: new URL(req.authorization_url).searchParams.get('client_id'),
        ...(req.expires_at ? { expires_at: req.expires_at } : {}),
      },
    };
  }

  async mandateStatus(input: { demo_code?: string } = {}): Promise<ToolText> {
    // A new connection takes over a journey by its demo code: hosted demo only.
    if (this.config.demo && typeof input.demo_code === 'string' && input.demo_code && input.demo_code.toUpperCase() !== this.demoCode) {
      const mine = await this.store.load();
      if (mine.pending || mine.mandate) return { isError: true, text: `This connection already follows demo code ${this.demoCode}; it cannot take over another.` };
      const code = input.demo_code.toUpperCase();
      const store = this.config.demo.adopt(code);
      if (!store) return { isError: true, text: `No journey with demo code ${code} on this sandbox (codes last 24 hours, and the sandbox restarts every night).` };
      this.store = store;
      this.demoCode = code;
      this.log(`took over demo code ${code}`);
      await this.note('note', { text: 'A new connection of the agent took over this journey' });
    }
    const state = await this.store.load();
    if (state.pending) {
      const r = await this.http<{ state: string; mandate_id: string; error?: string }>('GET', `/api/requests/${encodeURIComponent(state.pending.requestId)}`);
      if (r.state === 'pending') {
        return {
          text: `Still waiting for the person to approve in the wallet: ${state.pending.walletUrl ?? state.pending.authorizationUrl}. ${expiryLine(state.pending.expiresAt)}Nothing has been paid.${this.demoLine()}`,
          data: { state: 'pending', ...(this.demoCode ? { demo_code: this.demoCode } : {}) },
        };
      }
      // A platform that recorded the approval keeps the mandate even if a later response to the same
      // request was rejected: look for it before giving up, so a second answer never loses a valid approval.
      type MandateView = { id: string; state?: string; mandate: Mandate; chain: MandateChain };
      const m =
        r.state === 'active'
          ? await this.http<MandateView>('GET', `/api/mandates/${encodeURIComponent(r.mandate_id)}`)
          : await this.http<MandateView>('GET', `/api/mandates/${encodeURIComponent(state.pending.mandateId)}`).catch(() => undefined);
      if (!m || (r.state !== 'active' && m.state !== 'active')) {
        delete state.pending;
        await this.saveState(state);
        if (r.state === 'expired') {
          return { isError: true, text: 'The mandate request expired before the person approved it. No mandate: call request_mandate again if the person still wants to.', data: { state: r.state } };
        }
        return { isError: true, text: `The mandate request ended as ${r.state}${r.error ? ` (${r.error})` : ''}. No mandate: you cannot act at the bank.`, data: { state: r.state } };
      }
      // The bridge signs under this mandate only if it names the bridge's own key.
      if (m.mandate.agent.jwk.x !== state.agent?.publicJwk.x || m.mandate.agent.jwk.y !== state.agent?.publicJwk.y) {
        return { isError: true, text: 'The approved mandate names another agent key than this bridge holds: refusing to use it.' };
      }
      state.mandate = { id: m.id, chain: m.chain, mandate: m.mandate, approvedAt: new Date().toISOString() };
      delete state.pending;
      await this.saveState(state);
      await this.note('note', { text: 'The person approved the mandate; Claude can act at the bank', mandate_id: m.id });
    }
    if (!state.mandate) return { isError: true, text: 'No mandate yet. Call request_mandate first.', data: { state: 'none' } };
    const info = await this.http<{ state: string; principal: Record<string, unknown> }>('GET', `/api/mandates/${encodeURIComponent(state.mandate.id)}`).catch(() => undefined);
    const m = state.mandate.mandate;
    const lim = m.limits;
    const who = info ? `${info.principal.given_name ?? ''} ${info.principal.family_name ?? ''}`.trim() : 'the person';
    return {
      text:
        `Mandate ${info?.state ?? 'state unknown'}, granted by ${who}.\n` +
        `Purpose: ${m.purpose ?? '-'}\nActions: ${m.actions.join(', ')}\nPayees: ${(m.counterparties ?? ['any']).join(', ')}\n` +
        (lim
          ? `Limits: ${lim.per_operation !== undefined ? `${(lim.per_operation / 100).toFixed(2)} ${lim.currency} per payment` : 'no per-payment limit'}, ${lim.total !== undefined ? `${(lim.total / 100).toFixed(2)} ${lim.currency} in total` : 'no total'}` +
            (['day', 'week', 'month'] as const).map((u) => (lim[`per_${u}`] !== undefined ? `, ${(lim[`per_${u}`]! / 100).toFixed(2)} ${lim.currency} per calendar ${u}` : '')).join('') +
            (lim.max_operations !== undefined ? `, at most ${lim.max_operations} ${lim.max_operations === 1 ? 'payment' : 'payments'}` : '') +
            '\n' +
            (lim.confirm_above !== undefined ? `Payments above ${(lim.confirm_above / 100).toFixed(2)} ${lim.currency} need the person's confirmation in the wallet, one by one (confirm_payment).\n` : '')
          : '') +
        (m.accounts?.length ? `Accounts: ${m.accounts.map((a) => `${a.name}, ${a.iban}`).join('; ')}\n` : '') +
        `Valid until ${new Date(m.exp * 1000).toISOString()}. Amounts in the bank tools are in euro cents.` +
        this.demoLine(),
      data: { state: info?.state, mandate_id: m.id, principal: who, mandate: m, ...(this.demoCode ? { demo_code: this.demoCode } : {}) },
    };
  }

  /** Asks the person to confirm one payment above the mandate's confirmation threshold. */
  async confirmPayment(input: { payee?: unknown; amount_cents?: unknown }): Promise<ToolText> {
    const state = await this.store.load();
    if (!state.mandate) return { isError: true, text: 'There is no approved mandate yet.' };
    const payee = input.payee;
    const cents = input.amount_cents;
    if (typeof payee !== 'string' || !HOST_RE.test(payee) || typeof cents !== 'number' || !Number.isSafeInteger(cents) || cents <= 0) {
      return { isError: true, text: 'payee must be a payee id and amount_cents a whole positive number of euro cents' };
    }
    const req = await this.http<{ request_id: string; request_uri: string; authorization_url: string; wallet_url?: string; expires_at?: string }>(
      'POST',
      `/api/mandates/${encodeURIComponent(state.mandate.id)}/confirmations`,
      { action: 'payments.transfer', counterparty: payee, amount: { value: cents, currency: 'EUR' } },
    );
    state.confirmations = [
      ...(state.confirmations ?? []).filter((c) => !(c.payee === payee && c.amountCents === cents)),
      { requestId: req.request_id, mandateId: state.mandate.id, payee, amountCents: cents, authorizationUrl: req.authorization_url },
    ].slice(-20);
    await this.saveState(state);
    await this.note('note', { text: `Claude asked the person to confirm a payment of ${(cents / 100).toFixed(2)} EUR to ${payee}` });
    return {
      text:
        `Ask the person to open this link and confirm this one payment of ${(cents / 100).toFixed(2)} EUR to ${payee} in their wallet:\n\n${req.wallet_url ?? req.authorization_url}\n\n` +
        expiryLine(req.expires_at) +
        'Once they say they confirmed, call transfer again with the same payee and amount: the bridge attaches the confirmation, which is good for that payment only, within a few minutes.',
      data: {
        request_id: req.request_id,
        wallet_url: req.wallet_url,
        authorization_url: req.authorization_url,
        request_uri: req.request_uri,
        client_id: new URL(req.authorization_url).searchParams.get('client_id'),
        ...(req.expires_at ? { expires_at: req.expires_at } : {}),
      },
    };
  }

  async revokeMandate(): Promise<ToolText> {
    const state = await this.store.load();
    const id = state.mandate?.id ?? state.pending?.mandateId;
    if (!state.mandate) return { isError: true, text: 'There is no approved mandate to revoke.' };
    await this.http('POST', `/api/mandates/${encodeURIComponent(id!)}/revoke`, {});
    await this.note('note', { text: 'Claude revoked its own mandate', mandate_id: id });
    const wait = this.config.statusCacheSeconds;
    return {
      text:
        `Mandate ${id} revoked at the platform. The bank refuses further calls under it once its cached status list expires` +
        (wait !== undefined ? `: within ${wait} second${wait === 1 ? '' : 's'} on this bank.` : '. That delay is set by the bank (the library default is 60 seconds).'),
    };
  }

  async explainLastDecision(): Promise<ToolText> {
    const { last } = await this.store.load();
    if (!last) return { text: 'No bank call has been made through this bridge yet.' };
    const inv = last.invocation;
    const lines = [
      `${last.decision}${last.code ? ` ${last.code}` : ''} for ${last.tool} at ${last.at}.`,
      last.code && DENY_EXPLANATIONS[last.code] ? `Why: ${DENY_EXPLANATIONS[last.code]}.` : '',
      inv
        ? `Signed invocation: action ${inv.action}${inv.counterparty ? `, payee ${inv.counterparty}` : ', no payee'}${inv.amount ? `, amount ${(inv.amount.value / 100).toFixed(2)} ${inv.amount.currency}` : ', no amount'}, audience ${inv.aud}, nonce ${inv.nonce}, chain hash ${inv.chain_hash ?? '-'}${inv.idem ? `, idempotency key ${inv.idem}` : ''}.`
        : 'Nothing was signed.',
      `Arguments: ${JSON.stringify(last.args)}`,
      `Bank answer: ${last.text}`,
    ];
    return { text: lines.filter(Boolean).join('\n'), data: last as unknown as Record<string, unknown> };
  }

  // ---- The bank's tools ----

  private async bankClient(): Promise<Client> {
    if (this.bank) return this.bank;
    const client = new Client({ name: 'plenipo-bridge', version: '0.1.0' });
    await client.connect(new StreamableHTTPClientTransport(new URL(`${this.config.bankUrl}/mcp`)));
    this.bank = client;
    return client;
  }

  /** The bank's tools with their Plenipo binding. Cached once listed; an unreachable bank gives none. */
  async bankTools(): Promise<MirroredTool[]> {
    if (this.tools) return this.tools;
    try {
      const { tools } = await (await this.bankClient()).listTools();
      this.tools = tools.flatMap((t) => {
        const binding = t._meta?.[BINDING_META_KEY];
        return isToolBinding(binding) ? [{ name: t.name, description: t.description, inputSchema: t.inputSchema as Record<string, unknown>, binding }] : [];
      });
      return this.tools;
    } catch (e) {
      this.log(`the bank at ${this.config.bankUrl} is not reachable: ${(e as Error).message}`);
      this.bank = undefined;
      return [];
    }
  }

  /** Signs the call under the mandate, for exactly these arguments and the chain, and forwards it to the bank. */
  async callBankTool(name: string, rawArgs: Record<string, unknown>): Promise<ToolText> {
    const tool = (await this.bankTools()).find((t) => t.name === name);
    if (!tool) return { isError: true, text: `The bank has no tool ${name}, or the bank is not reachable.` };
    const state = await this.store.load();
    const record = (last: Omit<LastDecision, 'at' | 'tool'>) =>
      this.serial(async () => {
        const s = await this.store.load();
        s.last = { at: new Date().toISOString(), tool: name, ...last };
        await this.store.save(s);
      });
    if (!state.mandate || !state.agent) {
      const text = state.pending
        ? 'The mandate is not approved yet. Ask the person to approve it in the wallet, then call mandate_status.'
        : 'No mandate yet. Call request_mandate, have the person approve it, then call mandate_status.';
      await record({ args: rawArgs ?? {}, decision: 'NOT_SENT', text });
      return { isError: true, text };
    }
    // The bank validates and strips arguments it does not declare; the signature covers exactly what it sees.
    const props = Object.keys((tool.inputSchema.properties as Record<string, unknown>) ?? {});
    const args = Object.fromEntries(Object.entries(rawArgs ?? {}).filter(([k, v]) => props.includes(k) && v !== undefined));
    const chain = state.mandate.chain;
    const key = await importJWK(state.agent.privateJwk, 'ES256');
    // One key per intention: a call identical to one whose outcome is still open is its retry.
    let idem: string | undefined;
    let openKey: string | undefined;
    if (tool.binding.idempotent) {
      const k = openCallKey(state.mandate.id, name, argsHash(args));
      openKey = k;
      idem = await this.updateOpen(
        (open) => {
          const key = open[k]?.idem ?? newIdempotencyKey();
          open[k] = { idem: key, at: open[k]?.at ?? new Date().toISOString() };
          return key;
        },
        { mandateId: state.mandate.id, tool: name, args },
      );
    }
    const invocation = await createInvocation(key as CryptoKey, {
      mandateId: state.mandate.id,
      ...invocationFields(bindCall(tool.binding, args)),
      aud: tool.binding.audience,
      args,
      chain,
      ...(idem ? { idempotencyKey: idem } : {}),
    });
    const inv = peekInvocation(invocation);
    const summary = {
      action: inv.action,
      counterparty: inv.counterparty,
      amount: inv.amount,
      aud: inv.aud,
      nonce: inv.nonce,
      chain_hash: inv.chain_hash ?? chainHash(chain),
      ...(inv.idem ? { idem: inv.idem } : {}),
    };
    /** Forgets the open call once the bank's answer settles it; the next identical call is a new one. */
    const settled = async () => {
      const k = openKey;
      if (!idem || !k) return;
      await this.updateOpen((open) => {
        if (open[k]?.idem === idem) delete open[k];
      });
    };
    // A confirmation the person approved for exactly this payee and amount goes with the call.
    let confirmation: NonNullable<BridgeState['confirmations']>[number] | undefined;
    if (name === 'transfer' && typeof args.payee === 'string' && typeof args.amount_cents === 'number') {
      confirmation = (await this.store.load()).confirmations?.find((c) => c.mandateId === state.mandate!.id && c.payee === args.payee && c.amountCents === args.amount_cents);
      if (confirmation && !confirmation.root) {
        const view = await this.http<{ state: string; confirmation?: RootAuthorization }>('GET', `/api/requests/${encodeURIComponent(confirmation.requestId)}`).catch(() => undefined);
        if (view?.state === 'active' && view.confirmation) confirmation.root = view.confirmation;
      }
      if (!confirmation?.root) confirmation = undefined;
    }
    await this.note('tool_call', { tool: name, args, mandate_id: state.mandate.id, ...(confirmation ? { confirmed: true } : {}) });
    let text: string;
    let isError: boolean;
    let data: Record<string, unknown> | undefined;
    let replay = false;
    try {
      const res = await (await this.bankClient()).callTool({ name, arguments: args, _meta: { [META_KEY]: { chain, invocation, ...(confirmation ? { confirmation: confirmation.root } : {}) } } });
      text = ((res.content as Array<{ type: string; text?: string }>) ?? []).map((c) => c.text ?? '').join('\n');
      isError = Boolean(res.isError);
      data = res.structuredContent as Record<string, unknown> | undefined;
      replay = (res._meta as Record<string, unknown> | undefined)?.['plenipo/replay'] === true;
    } catch (e) {
      this.bank = undefined;
      text = idem
        ? `The bank could not be reached: ${(e as Error).message}. The outcome is unknown. Calling ${name} again with the same arguments is safe: it is the same call, and the bank will not pay twice.`
        : `The bank could not be reached: ${(e as Error).message}. The outcome is unknown; check the balance before retrying.`;
      await record({ args, invocation: summary, decision: 'ERROR', text });
      return { isError: true, text };
    }
    const deny = (data?.plenipo as { decision?: string; code?: string } | undefined)?.decision === 'DENY' ? (data!.plenipo as { code: string }).code : undefined;
    // Settled: a success (the payment, or the stored answer of an earlier attempt), ALREADY_EXECUTED, or a key
    // that belongs to another request. An error from the tool may follow a payment that went out, and most
    // denials come before the bank looked at the key: the call stays open and its retry reuses the key.
    if (deny ? SETTLES.has(deny) : !isError) await settled();
    // A confirmation is spent by the payment it confirmed, and refused for good when the bank says it is invalid.
    if (confirmation && (!deny || deny === 'CONFIRMATION_INVALID')) {
      const used = confirmation.requestId;
      await this.serial(async () => {
        const s = await this.store.load();
        s.confirmations = (s.confirmations ?? []).filter((c) => c.requestId !== used);
        await this.store.save(s);
      });
    }
    if (replay) text = `This call had already been executed: the bank returned the original result instead of paying again.\n${text}`;
    await record({ args, invocation: summary, decision: deny ? 'DENY' : isError ? 'ERROR' : 'ALLOW', code: deny ?? (isError ? String(data?.error ?? '') || undefined : undefined), text });
    this.log(`${name}: ${deny ? `DENY ${deny}` : isError ? 'error' : 'ALLOW'}`);
    await this.note('tool_result', {
      tool: name,
      mandate_id: state.mandate.id,
      decision: deny ? 'DENY' : isError ? 'ERROR' : 'ALLOW',
      ...(deny ? { code: deny, why: DENY_EXPLANATIONS[deny] } : {}),
      ...(!deny && isError && typeof data?.error === 'string' ? { code: data.error, ...(ERROR_EXPLANATIONS[data.error] ? { why: ERROR_EXPLANATIONS[data.error] } : {}) } : {}),
      text: text.slice(0, 300),
    });
    return { text, isError, data };
  }

  async close(): Promise<void> {
    await this.bank?.close().catch(() => {});
    this.bank = undefined;
  }
}
