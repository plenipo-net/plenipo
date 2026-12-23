/**
 * The verifier service: a reverse proxy that verifies the Plenipo headers of every request against the
 * configured routes and forwards allowed requests to the upstream API, settling the spending reservation by
 * the upstream answer. A second listener serves /healthz, /readyz and /metrics.
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { webcrypto } from 'node:crypto';
import { createGateway, httpRevocationFetcher, isExternalSigner, mirroredStatusFetcher, productionConfigProblems, toNodeListener, type Gateway, type SigningKey, type VerifyOptions } from 'plenipo';
import type { JWK } from 'jose';
import type { ServiceConfig } from './config.js';
import { Metrics } from './metrics.js';
import { toGatewayRoute } from './routes.js';
import { openStores, type Stores } from './stores.js';

/** Response headers that describe the upstream connection or an encoding fetch has already undone. */
const DROP_RESPONSE_HEADERS = ['connection', 'keep-alive', 'transfer-encoding', 'content-encoding', 'content-length'];

export interface RunningService {
  /** Base URL of the API listener. */
  url: string;
  /** Base URL of the admin listener. */
  adminUrl: string;
  gateway: Gateway;
  metrics: Metrics;
  stores: Stores;
  close(): Promise<void>;
}

export interface ServiceOptions {
  stores?: Stores;
  log?: (line: Record<string, unknown>) => void;
  fetchImpl?: typeof fetch;
  /** Signs decision receipts with a key held elsewhere (KMS, PKCS#11); takes the place of `receipts.key`. */
  receiptSigner?: SigningKey;
}

function upstreamHandler(upstream: string, fetchImpl: typeof fetch, timeoutMs = 30_000) {
  return async (request: Request): Promise<Response> => {
    const u = new URL(request.url);
    const target = upstream + u.pathname + u.search;
    const headers = new Headers(request.headers);
    headers.delete('host');
    const method = request.method;
    const body = method === 'GET' || method === 'HEAD' ? undefined : new Uint8Array(await request.arrayBuffer());
    // A timeout leaves the outcome unknown: the gateway keeps the reservation pending, as it must.
    const res = await fetchImpl(target, { method, headers, body, redirect: 'manual', signal: AbortSignal.timeout(timeoutMs) });
    const out = new Headers(res.headers);
    for (const h of DROP_RESPONSE_HEADERS) out.delete(h);
    const bytes = method === 'HEAD' || res.status === 204 || res.status === 304 ? null : new Uint8Array(await res.arrayBuffer());
    return new Response(bytes, { status: res.status, statusText: res.statusText, headers: out });
  };
}

export function verifyOptions(cfg: ServiceConfig, stores: Stores): Omit<VerifyOptions, 'expected'> {
  return {
    audience: cfg.audience,
    nonces: stores.nonces,
    ledger: stores.ledger,
    idempotency: stores.idempotency,
    ...(stores.duplicates ? { duplicates: stores.duplicates } : {}),
    revocation: stores.revocation,
    ...(cfg.certificateRevocation !== 'off' ? { certificateRevocation: { policy: cfg.certificateRevocation, fetcher: httpRevocationFetcher() } } : {}),
    ...(cfg.trust.issuers.length ? { trustedIssuers: cfg.trust.issuers } : {}),
    ...(cfg.trust.anchorsPem.length ? { trustAnchors: cfg.trust.anchorsPem } : {}),
    ...(cfg.trust.pidProvidersWithoutStatus.length ? { pidProvidersWithoutStatus: cfg.trust.pidProvidersWithoutStatus } : {}),
    ...(cfg.acceptedRootAudiences.length ? { acceptedRootAudiences: cfg.acceptedRootAudiences } : {}),
    pidStatus: cfg.pidStatus,
    ...(cfg.statusMirrors
      ? {
          statusFetcher: mirroredStatusFetcher({
            mirrors: cfg.statusMirrors.lists,
            original: cfg.statusMirrors.original,
            maxCopyAgeSeconds: cfg.statusMirrors.maxCopyAgeSeconds,
          }),
        }
      : {}),
    requireIdempotency: cfg.requireIdempotency,
    ...(cfg.strict ? { strict: cfg.stores.singleInstance ? { singleInstance: true } : true } : {}),
  };
}

async function listen(server: http.Server, host: string, port: number): Promise<string> {
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve());
  });
  const a = server.address() as AddressInfo;
  return `http://${a.family === 'IPv6' ? `[${a.address}]` : a.address}:${a.port}`;
}

export async function startService(cfg: ServiceConfig, o: ServiceOptions = {}): Promise<RunningService> {
  const log = o.log ?? ((line) => console.log(JSON.stringify({ ts: new Date().toISOString(), ...line })));
  const stores = o.stores ?? (await openStores(cfg.stores, cfg.duplicateWindowSeconds));
  const verify = verifyOptions(cfg, stores);

  const problems = productionConfigProblems(verify, { singleInstance: cfg.stores.singleInstance });
  for (const p of problems) log({ level: cfg.production ? 'error' : 'warn', msg: 'production check', ...p });
  if (cfg.production && problems.length) {
    await stores.close();
    throw new Error(`the configuration is not fit for production: ${problems.map((p) => `${p.option}: ${p.problem}`).join('; ')}`);
  }

  // Decision receipts: the signing key, and the public key to publish on the admin listener.
  let receiptSigner: SigningKey | undefined;
  let receiptKeys: Array<{ iss: string; jwk: JWK }> = [];
  if (cfg.receipts) {
    if (o.receiptSigner) {
      receiptSigner = o.receiptSigner;
      if (isExternalSigner(o.receiptSigner) && o.receiptSigner.publicJwk) receiptKeys = [{ iss: cfg.receipts.verifierId, jwk: o.receiptSigner.publicJwk }];
    } else if (cfg.receipts.privateJwk) {
      receiptSigner = (await webcrypto.subtle.importKey('jwk', cfg.receipts.privateJwk as webcrypto.JsonWebKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'])) as unknown as SigningKey;
      const { kty, crv, x, y } = cfg.receipts.privateJwk;
      receiptKeys = [{ iss: cfg.receipts.verifierId, jwk: { kty, crv, x, y } }];
    } else {
      await stores.close();
      throw new Error('receipts needs a key: receipts.key, receipts.keyFile or the receiptSigner option');
    }
  }

  const metrics = new Metrics();
  const gateway = createGateway({
    routes: cfg.routes.map(toGatewayRoute),
    verify,
    downstream: upstreamHandler(cfg.upstream, o.fetchImpl ?? fetch),
    unmatched: cfg.unmatched,
    onEvent: (e) => {
      metrics.onEvent(e);
      if (e.phase === 'decision') {
        log({
          level: 'info',
          msg: 'decision',
          method: e.request.method,
          path: e.request.path,
          decision: e.decision?.decision ?? 'DENY',
          code: e.decision?.decision === 'DENY' ? e.decision.code : e.problem?.code,
        });
      }
    },
    onError: (error, phase) => {
      metrics.errors.inc({ phase });
      log({ level: 'error', msg: 'gateway error', phase, error: error instanceof Error ? error.message : String(error) });
    },
    ...(cfg.receipts && receiptSigner
      ? {
          receipts: {
            verifierId: cfg.receipts.verifierId,
            signer: receiptSigner,
            deny: cfg.receipts.deny,
            denyPerMinute: cfg.receipts.denyPerMinute,
            counterparty: cfg.receipts.counterparty,
            ...(cfg.receipts.principalSecret ? { principalSecret: cfg.receipts.principalSecret } : {}),
          },
        }
      : {}),
  });

  const api = http.createServer({ maxHeaderSize: 80 * 1024 }, toNodeListener(gateway.handle, { origin: cfg.audience }));
  let ready = true;
  const admin = http.createServer((req, res) => {
    const path = (req.url ?? '/').split('?')[0];
    const send = (status: number, body: string, type = 'text/plain; charset=utf-8') => {
      res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' });
      res.end(body);
    };
    if (req.method !== 'GET') return send(405, 'method not allowed\n');
    if (path === '/healthz') return send(200, 'ok\n');
    if (path === '/metrics') return send(200, metrics.render(), 'text/plain; version=0.0.4; charset=utf-8');
    // The keys that verify this service's decision receipts, to publish where people and auditors find them.
    if (path === '/receipt-keys' && cfg.receipts) return send(200, `${JSON.stringify({ trustedVerifiers: receiptKeys })}\n`, 'application/json');
    if (path === '/readyz') {
      if (!ready) return send(503, 'shutting down\n');
      stores.ping().then(
        () => send(200, 'ready\n'),
        (e: unknown) => send(503, `store unavailable: ${e instanceof Error ? e.message : String(e)}\n`),
      );
      return;
    }
    send(404, 'not found\n');
  });

  let sweepTimer: NodeJS.Timeout | undefined;
  if (stores.sweep && cfg.sweepSeconds > 0) {
    const sweep = stores.sweep;
    sweepTimer = setInterval(() => {
      sweep().then(
        (n) => {
          if (n > 0) {
            metrics.swept.inc({}, n);
            log({ level: 'warn', msg: 'stale reservations counted as spent; reconcile them', count: n });
          }
        },
        (e: unknown) => {
          metrics.errors.inc({ phase: 'sweep' });
          log({ level: 'error', msg: 'ledger sweep failed', error: e instanceof Error ? e.message : String(e) });
        },
      );
    }, cfg.sweepSeconds * 1000);
    sweepTimer.unref();
  }

  const url = await listen(api, cfg.listen.host, cfg.listen.port);
  const adminUrl = await listen(admin, cfg.admin.host, cfg.admin.port);
  log({ level: 'info', msg: 'listening', api: url, admin: adminUrl, upstream: cfg.upstream, routes: cfg.routes.length, stores: cfg.stores.kind });

  return {
    url,
    adminUrl,
    gateway,
    metrics,
    stores,
    async close() {
      ready = false;
      if (sweepTimer) clearInterval(sweepTimer);
      await new Promise<void>((r) => api.close(() => r()));
      await new Promise<void>((r) => admin.close(() => r()));
      await stores.close();
    },
  };
}
