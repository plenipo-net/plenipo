/**
 * Boots the five services in dependency order and wires their configuration. The launcher passes trust
 * material (the PID trust anchor, the platform's status list key, the RP CA) as configuration, the way a
 * deployment would; at runtime the services talk to each other over HTTP only.
 */
import { readFileSync } from 'node:fs';
import type { TrustConfig, TrustedIssuer } from 'plenipo';
import { PERSONS } from './catalog.js';
import { DEFAULT_IDENTITIES, DEFAULT_PORTS, type Identities, type SandboxOptions, type ServiceName } from './config.js';
import { mappedStatusFetcher } from './fetcher.js';
import { startAgentGateway, type AgentGatewayService } from './services/agent-gateway.js';
import { McpAudit } from './services/mcp-audit.js';
import { startBank, type BankService } from './services/bank.js';
import { startDashboard, type DashboardService } from './services/dashboard.js';
import { startPidProvider, type PidProviderService } from './services/pid-provider.js';
import { loadRequestSigner, startPlatform, type PlatformService } from './services/platform.js';
import { createStores, storeOptionsFromEnv, type SandboxStores } from './services/stores.js';
import { startWallet, type WalletService } from './services/wallet.js';
import { pidListSettingsFromEnv, startPidListTrust, type PidListTrust } from './trusted-lists.js';
import { storedRpMaterial } from './rp-store.js';

export interface Sandbox {
  urls: Record<ServiceName, string>;
  /** URLs to show to a browser (public URLs when configured). */
  publicUrls: Record<ServiceName, string>;
  identities: Identities;
  pid: PidProviderService;
  wallet: WalletService;
  platform: PlatformService;
  bank: BankService;
  dashboard: DashboardService;
  /** The hosted MCP gateway, when options.agentGateway is set. */
  agentGateway?: AgentGatewayService;
  statusCacheSeconds: number;
  adminToken?: string;
  stores: SandboxStores;
  /** PID providers read from trusted lists, when PLENIPO_PID_TRUSTED_LISTS is set. */
  pidLists?: PidListTrust;
  close(): Promise<void>;
}

/** A PEM value given inline (a Fly secret) or as a file path. */
export function pemOrFile(v: string): string {
  return v.trimStart().startsWith('-----BEGIN') ? v.replace(/\\n/g, '\n') : readFileSync(v, 'utf8');
}

/** Extra PID providers trusted by key, e.g. a walt.id issuer for level 2: a JSON file of [{ iss, jwk }]. */
function extraPidIssuers(): TrustedIssuer[] | undefined {
  const file = process.env.PLENIPO_EXTRA_PID_ISSUERS_FILE;
  if (!file) return undefined;
  const list = JSON.parse(readFileSync(file, 'utf8')) as TrustedIssuer[];
  if (!Array.isArray(list) || !list.every((t) => typeof t.iss === 'string' && typeof t.jwk === 'object')) {
    throw new Error(`${file} must contain an array of { iss, jwk }`);
  }
  return list;
}

/**
 * Who may sign PID status lists hosted on another origin than the PID `iss`, e.g. the EU test issuer:
 * a JSON file { "trustAnchors": ["ca.pem", ...], "statusOrigins": ["https://..."] } (paths relative to cwd).
 */
function pidStatusTrust(): TrustConfig | undefined {
  const file = process.env.PLENIPO_PID_STATUS_TRUST_FILE;
  if (!file) return undefined;
  const raw = JSON.parse(readFileSync(file, 'utf8')) as { trustAnchors?: string[]; statusOrigins?: string[] };
  if (!Array.isArray(raw.statusOrigins) || raw.statusOrigins.some((o) => !o.startsWith('https://'))) {
    throw new Error(`${file}: statusOrigins must be a list of https origins`);
  }
  return { trustAnchors: (raw.trustAnchors ?? []).map((f) => readFileSync(f, 'utf8')), statusOrigins: raw.statusOrigins };
}

/** Extra PID trust anchors (PEM files, comma separated), e.g. the CA of a walt.id or EU test issuer. */
function extraAnchors(): string[] {
  const files = process.env.PLENIPO_EXTRA_PID_ANCHORS;
  return files ? files.split(',').filter(Boolean).map((f) => readFileSync(f.trim(), 'utf8')) : [];
}

export async function startSandbox(options: SandboxOptions = {}): Promise<Sandbox> {
  const host = options.host ?? '127.0.0.1';
  const port = (n: ServiceName) => options.ports?.[n] ?? DEFAULT_PORTS[n];
  const identities: Identities = { ...DEFAULT_IDENTITIES, ...options.identities };
  const statusCacheSeconds = options.statusCacheSeconds ?? 2;
  const started: Array<{ close(): Promise<void> }> = [];
  // Stores first: with Postgres or Redis a wrong URL should stop the start, before any port is taken.
  const stores: SandboxStores = await createStores({ ...storeOptionsFromEnv(), ...options.stores });
  started.push(stores);
  const housekeeping = setInterval(() => void stores.housekeeping().catch((e) => console.error('[stores] housekeeping failed:', (e as Error).message)), 60_000);
  housekeeping.unref();
  started.push({ close: async () => clearInterval(housekeeping) });
  const log = options.verbose ? (s: string) => console.log(s) : () => {};

  try {
    const pid = await startPidProvider({ host, port: port('pid'), iss: identities.pidIssuer, adminToken: options.adminToken });
    started.push(pid);
    log(`pid provider on ${pid.url}`);

    // The platform's status origin is known before it starts; its local address only after.
    const routes: Record<string, string> = { [new URL(identities.pidIssuer).origin]: pid.url };
    const statusFetcher = mappedStatusFetcher(routes, { allowPublicHttps: process.env.SANDBOX_ALLOW_PUBLIC_STATUS === '1' });
    const pidAnchors = [pid.anchorPem, ...extraAnchors()];
    const pidIssuers = extraPidIssuers();
    let pidStatus = pidStatusTrust();
    const listSettings = pidListSettingsFromEnv();
    let pidLists: PidListTrust | undefined;
    if (listSettings) {
      pidLists = await startPidListTrust(listSettings, pidAnchors, { statusOrigin: new URL(identities.pidIssuer).origin, anchors: [pid.anchorPem] });
      started.push({ close: async () => pidLists!.close() });
      if (pidStatus && pidLists.statusTrust) console.warn('[trusted lists] PLENIPO_PID_STATUS_TRUST_FILE is set: PLENIPO_PID_LIST_STATUS_ORIGINS is ignored');
      pidStatus ??= pidLists.statusTrust;
    }

    let requestSigner;
    const rpKey = process.env.PLATFORM_RP_KEY;
    const rpChain = process.env.PLATFORM_RP_CHAIN;
    let rpAnchors = process.env.WALLET_RP_ANCHORS ? pemOrFile(process.env.WALLET_RP_ANCHORS) : undefined;
    if (rpKey && rpChain) {
      requestSigner = await loadRequestSigner(pemOrFile(rpKey), pemOrFile(rpChain));
    } else if (process.env.SANDBOX_RP_DIR) {
      // Kept on the volume: the same certificate after every restart, so wallet builds can trust its CA.
      const stored = await storedRpMaterial(process.env.SANDBOX_RP_DIR, identities.platformOrigin);
      if (stored.created) console.log(`[rp] created a request certificate and its CA in ${process.env.SANDBOX_RP_DIR}`);
      requestSigner = await loadRequestSigner(stored.keyPem, stored.chainPem);
      rpAnchors = stored.caPem;
    }
    // The wallet's link is known only once it listens; the platform reads it lazily through this object.
    const walletRef: { url?: string } = {};
    const platform = await startPlatform({
      host,
      port: port('platform'),
      publicUrl: options.publicUrls?.platform,
      origin: identities.platformOrigin,
      pidTrustAnchors: pidAnchors,
      pidTrustedIssuers: pidIssuers,
      pidStatusTrust: pidStatus,
      statusFetcher,
      requestSigner,
      requestSignerAnchorPem: rpAnchors,
      bankHost: identities.bankHost,
      stores: stores.platform,
      get walletUrl() {
        return walletRef.url;
      },
    });
    started.push(platform);
    routes[new URL(identities.platformOrigin).origin] = platform.url;
    log(`platform on ${platform.url}`);

    const bank = await startBank({
      host,
      port: port('bank'),
      bankHost: identities.bankHost,
      pidTrustAnchors: pidAnchors,
      pidTrustedIssuers: pidIssuers,
      pidStatusTrust: pidStatus,
      platformStatusSigners: [platform.statusSigner],
      acceptedPlatforms: [platform.clientId, platform.itClientId],
      statusFetcher,
      statusCacheSeconds,
      stores: stores.bank,
      sweepSeconds: options.sweepSeconds,
      adminToken: options.adminToken,
      refillSeconds: options.refillSeconds,
      accountScope: options.accountScope,
    });
    started.push(bank);
    log(`bank on ${bank.url}`);

    const wallet = await startWallet({
      host,
      port: port('wallet'),
      pidUrl: pid.url,
      pidAdminToken: options.adminToken,
      persons: PERSONS,
      rpTrustAnchors: platform.rpAnchorPem ? [platform.rpAnchorPem] : rpAnchors ? [rpAnchors] : [],
      strictClientId: options.strictClientId,
      bankHost: identities.bankHost,
    });
    started.push(wallet);
    walletRef.url = options.publicUrls?.wallet ?? wallet.url;
    log(`wallet on ${wallet.url}`);

    const publicUrls: Record<ServiceName, string> = {
      pid: options.publicUrls?.pid ?? pid.url,
      wallet: walletRef.url,
      platform: platform.publicUrl,
      bank: options.publicUrls?.bank ?? bank.url,
      dashboard: '',
      agent: '',
    };
    const dashboard = await startDashboard({
      host,
      port: port('dashboard'),
      sources: { pid: pid.url, wallet: wallet.url, platform: platform.url, bank: bank.url },
      links: {
        wallet: { label: 'Wallet', url: publicUrls.wallet },
        platform: { label: 'Agent platform', url: publicUrls.platform },
        bank: { label: 'Bank', url: publicUrls.bank },
        pid: { label: 'PID provider', url: publicUrls.pid },
      },
      eventsToken: options.adminToken,
    });
    started.push(dashboard);
    publicUrls.dashboard = options.publicUrls?.dashboard ?? dashboard.url;

    let agentGateway: AgentGatewayService | undefined;
    if (options.agentGateway) {
      const { publicScenarios, audit: auditSettings, ...gw } = options.agentGateway;
      const auditToken = auditSettings?.token ?? options.adminToken;
      const audit = new McpAudit({
        dir: auditSettings?.dir,
        retentionDays: auditSettings?.retentionDays,
        ipMode: auditSettings?.ip,
        webhookUrl: auditSettings?.webhookUrl,
        webhookFormat: auditSettings?.webhookFormat,
        webhookEvents: auditSettings?.webhookEvents,
        webhookMute: auditSettings?.webhookMute,
        log: (line) => console.log(`[agent] ${line}`),
      });
      agentGateway = await startAgentGateway({
        ...gw,
        audit,
        auditToken,
        scenarios: publicScenarios
          ? {
              endpoints: { platform: platform.url, wallet: wallet.url, bank: bank.url, dashboard: dashboard.url, dashboardToken: options.adminToken },
              env: {
                bankHost: identities.bankHost,
                audiences: bank.audiences,
                urls: { pid: pid.url, bank: bank.url, platform: platform.url, wallet: wallet.url },
                adminToken: options.adminToken,
                statusCacheSeconds,
              },
            }
          : undefined,
        host,
        port: port('agent'),
        platformUrl: platform.url,
        publicPlatformUrl: publicUrls.platform,
        statusCacheSeconds,
        bankUrl: bank.url,
        dashboardUrl: dashboard.url,
        dashboardToken: options.adminToken,
        publicDashboardUrl: publicUrls.dashboard,
        log,
      });
      started.push(agentGateway);
      publicUrls.agent = options.publicUrls?.agent ?? agentGateway.url;
      log(`agent gateway on ${agentGateway.url}${agentGateway.mcpPath}`);
    }

    return {
      urls: { pid: pid.url, wallet: wallet.url, platform: platform.url, bank: bank.url, dashboard: dashboard.url, agent: agentGateway?.url ?? '' },
      publicUrls,
      identities,
      pid,
      wallet,
      platform,
      bank,
      dashboard,
      agentGateway,
      statusCacheSeconds,
      adminToken: options.adminToken,
      stores,
      pidLists,
      close: async () => {
        for (const s of started.reverse()) await s.close();
      },
    };
  } catch (e) {
    for (const s of started.reverse()) await s.close().catch(() => {});
    throw e;
  }
}
