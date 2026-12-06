/**
 * Turns the declarative routes of the configuration into gateway routes. A value the request does not carry,
 * or carries with the wrong type, yields undefined, and the gateway then refuses the request: an unbound
 * payee or amount would let an agent sign one operation and send another.
 */
import type { Amount, GatewayRoute, RouteContext } from 'plenipo';
import type { RouteConfig, ValueSource } from './config.js';

/** RFC 6901: resolves a JSON pointer; undefined when the path does not exist. */
export function resolvePointer(doc: unknown, pointer: string): unknown {
  if (pointer === '') return doc;
  let cur: unknown = doc;
  for (const raw of pointer.slice(1).split('/')) {
    const key = raw.replace(/~1/g, '/').replace(/~0/g, '~');
    if (Array.isArray(cur)) {
      if (!/^(0|[1-9][0-9]*)$/.test(key)) return undefined;
      cur = cur[Number(key)];
    } else if (typeof cur === 'object' && cur !== null && Object.prototype.hasOwnProperty.call(cur, key)) {
      cur = (cur as Record<string, unknown>)[key];
    } else {
      return undefined;
    }
  }
  return cur;
}

function read(ctx: RouteContext, src: ValueSource): unknown {
  if ('const' in src) return src.const;
  if ('param' in src) return ctx.params[src.param];
  if ('query' in src) {
    const all = ctx.url.searchParams.getAll(src.query);
    // A parameter given twice is ambiguous: the API might read the other one.
    return all.length === 1 ? all[0] : undefined;
  }
  if ('header' in src) return ctx.request.headers.get(src.header) ?? undefined;
  return resolvePointer(ctx.json(), src.json);
}

function asString(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

/** Minor units: an integer in JSON, or a string of digits from a parameter, query or header. */
function asMinorUnits(v: unknown): number | undefined {
  if (typeof v === 'number') return Number.isSafeInteger(v) && v >= 0 ? v : undefined;
  if (typeof v === 'string' && /^(0|[1-9][0-9]{0,15})$/.test(v)) {
    const n = Number(v);
    return Number.isSafeInteger(n) ? n : undefined;
  }
  return undefined;
}

export function toGatewayRoute(r: RouteConfig): GatewayRoute {
  const route: GatewayRoute = {
    method: r.method,
    path: r.path,
    action: r.action,
    counterparty: r.counterparty === null ? null : (ctx) => asString(read(ctx, r.counterparty as ValueSource)),
    amount:
      r.amount === null
        ? null
        : (ctx): Amount | undefined => {
            const a = r.amount as NonNullable<RouteConfig['amount']>;
            const value = asMinorUnits(read(ctx, a.value));
            const currency = asString(read(ctx, a.currency));
            return value === undefined || currency === undefined ? undefined : { value, currency };
          },
  };
  if (r.account) {
    const src = r.account;
    route.account = (ctx) => asString(read(ctx, src));
  }
  if (r.maxStatusAgeSeconds !== undefined) route.maxStatusAgeSeconds = r.maxStatusAgeSeconds;
  return route;
}
