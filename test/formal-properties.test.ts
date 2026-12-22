/**
 * The code-level twins of the models in formal/ (see formal/README.md). The models check the rules on small
 * scopes; these properties check the functions that implement them, on random inputs:
 *
 * - the coverage of actions and payees by wildcard patterns is transitive, which attenuation relies on and
 *   the Alloy model of attenuation takes for granted by treating actions and payees as atoms;
 * - `attenuationViolations` is transitive: two links that pass give a grandchild that passes against the root;
 * - the ledgers follow the state machine of formal/ledger.als: the in-memory ledger for reserve, commit and
 *   release, and the Postgres ledger (on PGlite) for the sweep and reconciliation too. After every step the
 *   amounts each key counts, the state of each reservation and the refusals of `reserve` match the model.
 */
import { randomUUID } from 'node:crypto';
import { PGlite } from '@electric-sql/pglite';
import * as fc from 'fast-check';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  actionCovers,
  attenuationViolations,
  hostCovers,
  InMemorySpendingLedger,
  migratePostgres,
  PostgresSpendingLedger,
  type Mandate,
} from '../src/index.js';

const RUNS = { numRuns: 400 };

describe('coverage of patterns', () => {
  const segment = fc.constantFrom('a', 'b', 'pay');
  const action = fc.oneof(
    fc.constant('*'),
    fc.array(segment, { minLength: 1, maxLength: 3 }).map((s) => s.join('.')),
    fc.array(segment, { minLength: 1, maxLength: 2 }).map((s) => `${s.join('.')}.*`),
  );
  const label = fc.constantFrom('a', 'b', 'example', 'EXAMPLE');
  const host = fc.tuple(fc.boolean(), fc.array(label, { minLength: 1, maxLength: 3 })).map(([wild, l]) => `${wild ? '*.' : ''}${l.join('.')}`);

  it('actionCovers is transitive', () => {
    fc.assert(
      fc.property(action, action, action, (p, c, g) => {
        if (actionCovers(p, c) && actionCovers(c, g)) expect(actionCovers(p, g)).toBe(true);
      }),
      RUNS,
    );
  });

  it('hostCovers is transitive', () => {
    fc.assert(
      fc.property(host, host, host, (p, c, g) => {
        if (hostCovers(p, c) && hostCovers(c, g)) expect(hostCovers(p, g)).toBe(true);
      }),
      RUNS,
    );
  });
});

describe('attenuation', () => {
  // A child is drawn near its parent, each field kept, narrowed or widened at random, so that many children pass
  // and the passing ones cover narrowing through wildcards (`payments.*` to `payments.transfer`, `*.example` to
  // `lumen.example`), dropped and lowered limits, shorter windows and smaller depths.
  const ACTIONS = ['payments.transfer', 'payments.*', 'payments', 'accounts.read', '*'];
  const PAYEES = ['acquaviva.example', '*.example', 'lumen.example', '*.lumen.example', 'a.lumen.example'];
  const KINDS = ['per_operation', 'total', 'per_day', 'per_week', 'per_month', 'max_operations', 'confirm_above'] as const;
  type Shape = Pick<Mandate, 'actions' | 'counterparties' | 'limits' | 'nbf' | 'exp'> & { delegation?: { max_depth: number } };
  const near = (values: string[]) => fc.uniqueArray(fc.constantFrom(...values), { minLength: 1, maxLength: 3 });
  const root: fc.Arbitrary<Shape> = fc
    .record({
      actions: near(ACTIONS),
      counterparties: fc.option(near(PAYEES), { nil: undefined }),
      limits: fc.option(fc.dictionary(fc.constantFrom(...KINDS), fc.integer({ min: 1, max: 9 }), { minKeys: 1 }), { nil: undefined }),
      depth: fc.integer({ min: 1, max: 3 }),
    })
    .map((r) => ({
      actions: r.actions,
      ...(r.counterparties ? { counterparties: r.counterparties } : {}),
      ...(r.limits ? { limits: { currency: 'EUR', ...r.limits } } : {}),
      nbf: 100,
      exp: 200,
      delegation: { max_depth: r.depth },
    }));
  const child = (p: Shape): fc.Arbitrary<Shape> =>
    fc
      .record({
        actions: fc.oneof(fc.subarray(p.actions, { minLength: 1 }), near(ACTIONS)),
        counterparties: fc.oneof(
          fc.constant(p.counterparties),
          p.counterparties ? fc.subarray(p.counterparties, { minLength: 1 }) : near(PAYEES),
          near(PAYEES),
          fc.constant(undefined),
        ),
        limits: fc.oneof(
          { weight: 4, arbitrary: fc.array(fc.tuple(fc.constantFrom(...KINDS), fc.integer({ min: -3, max: 1 }), fc.boolean()), { maxLength: 4 }) },
          { weight: 1, arbitrary: fc.constant(null) },
        ),
        currency: fc.constantFrom('EUR', 'EUR', 'EUR', 'USD'),
        nbf: fc.integer({ min: -2, max: 20 }),
        exp: fc.integer({ min: -20, max: 2 }),
        depth: fc.integer({ min: -2, max: 0 }),
      })
      .map((r) => {
        let limits: Shape['limits'];
        if (r.limits !== null) {
          const l: Record<string, number | string> = { ...(p.limits ?? {}), currency: r.currency };
          for (const [k, delta, drop] of r.limits) {
            if (drop) delete l[k];
            else l[k] = Math.max(1, ((l[k] as number | undefined) ?? 5) + delta);
          }
          limits = Object.keys(l).length > 1 ? (l as unknown as Shape['limits']) : undefined;
        }
        const nbf = p.nbf + r.nbf;
        return {
          actions: r.actions,
          ...(r.counterparties ? { counterparties: r.counterparties } : {}),
          ...(limits ? { limits } : {}),
          nbf,
          exp: Math.max(nbf + 1, p.exp + r.exp),
          delegation: { max_depth: Math.max(0, (p.delegation?.max_depth ?? 0) - 1 + r.depth) },
        };
      });
  const chain = root.chain((r) => child(r).chain((c) => child(c).map((g) => [r, c, g] as const)));
  const violations = (p: Shape, c: Shape) => {
    const v = attenuationViolations(p as Mandate, c as Mandate);
    // The verifier also requires that the parent allows another hop (DELEGATION_NOT_ALLOWED).
    return (p.delegation?.max_depth ?? 0) >= 1 ? v : [...v, 'no further hop allowed'];
  };

  it('two links that narrow give a grandchild that narrows the root', () => {
    let passing = 0;
    fc.assert(
      fc.property(chain, ([r, c, g]) => {
        if (violations(r, c).length || violations(c, g).length) return;
        passing++;
        expect(attenuationViolations(r as Mandate, g as Mandate)).toEqual([]);
      }),
      { numRuns: 20000 },
    );
    // Not vacuous: a fair share of the drawn chains pass both links.
    expect(passing).toBeGreaterThan(150);
  });
});

// The ledger state machine of formal/ledger.als, driven by random steps. Each step is applied only when its
// guard holds, as an Alloy transition: the service commits only after the action ran and releases only once
// it did not, and a reconciliation states what happened.
type State = 'pending' | 'committed' | 'released' | 'expired_spent';
type Fate = 'open' | 'ran' | 'not_ran';
interface Model {
  totals: Record<string, number | undefined>;
  res: Array<{ id?: string; keys: string[]; amount: number; state?: State; fate: Fate }>;
}
type Step = { op: 'reserve' | 'act' | 'abandon' | 'commit' | 'release' | 'sweep' | 'reconcile'; i: number };

const KEYS = ['k1', 'k2'];
const scenario = fc.record({
  totals: fc.tuple(fc.integer({ min: 0, max: 8 }), fc.option(fc.integer({ min: 0, max: 8 }), { nil: undefined })),
  res: fc.array(fc.record({ keys: fc.subarray(KEYS, { minLength: 1 }), amount: fc.integer({ min: 1, max: 4 }) }), { minLength: 1, maxLength: 4 }),
  steps: fc.array(fc.record({ op: fc.constantFrom('reserve', 'act', 'abandon', 'commit', 'release', 'sweep', 'reconcile'), i: fc.nat(3) }), { minLength: 12, maxLength: 40 }),
});

function counted(m: Model, key: string): number {
  return m.res.filter((r) => r.state && r.state !== 'released' && r.keys.includes(key)).reduce((n, r) => n + r.amount, 0);
}
function moved(m: Model, key: string): number {
  return m.res.filter((r) => r.fate === 'ran' && r.keys.includes(key)).reduce((n, r) => n + r.amount, 0);
}

/** The settle table of the stores (src/stores/postgres.ts), on the model. */
function settle(state: State, action: 'commit' | 'release' | 'not_executed'): State {
  if (action === 'commit') return state === 'pending' || state === 'expired_spent' || state === 'released' ? 'committed' : state;
  if (action === 'release') return state === 'pending' ? 'released' : state;
  return state === 'pending' || state === 'expired_spent' ? 'released' : state;
}

interface Ledger {
  reserve(keys: string[], amount: number): Promise<string | null>;
  commit(id: string): Promise<void>;
  release(id: string): Promise<void>;
  sweep?(id: string): Promise<void>;
  reconcile?(id: string, outcome: 'executed' | 'not_executed'): Promise<void>;
  spent(key: string): Promise<number>;
  state?(id: string): Promise<string | undefined>;
}

type Scenario = typeof scenario extends fc.Arbitrary<infer T> ? T : never;

async function drive(ledger: Ledger, s: Scenario, ops: Set<Step['op']>): Promise<void> {
  const m: Model = { totals: { k1: s.totals[0], k2: s.totals[1] }, res: s.res.map((r) => ({ ...r, fate: 'open' as Fate })) };
  for (const step of s.steps) {
    if (!ops.has(step.op)) continue;
    const r = m.res[step.i % m.res.length];
    switch (step.op) {
      case 'reserve': {
        if (r.state || r.fate !== 'open') continue;
        const room = r.keys.every((k) => m.totals[k] === undefined || counted(m, k) + r.amount <= m.totals[k]!);
        const id = await ledger.reserve(r.keys, r.amount);
        expect(id !== null, 'reserve refuses exactly when a total has no room').toBe(room);
        if (id) Object.assign(r, { id, state: 'pending' });
        else r.fate = 'not_ran'; // refused: the action never runs, and the reservation is never made
        break;
      }
      case 'act':
      case 'abandon':
        if (!r.state || r.fate !== 'open') continue;
        r.fate = step.op === 'act' ? 'ran' : 'not_ran';
        break;
      case 'commit':
        if (!r.id || r.fate !== 'ran') continue;
        await ledger.commit(r.id);
        r.state = settle(r.state!, 'commit');
        break;
      case 'release':
        // Truthful once the action did not run; after the sweep it may also be stale or a guess (lateRelease).
        if (!r.id || (r.fate !== 'not_ran' && r.state !== 'expired_spent')) continue;
        await ledger.release(r.id);
        r.state = settle(r.state!, 'release');
        break;
      case 'sweep':
        if (!r.id || r.state !== 'pending') continue;
        await ledger.sweep!(r.id);
        r.state = 'expired_spent';
        break;
      case 'reconcile':
        if (!r.id || r.fate === 'open') continue;
        await ledger.reconcile!(r.id, r.fate === 'ran' ? 'executed' : 'not_executed');
        r.state = settle(r.state!, r.fate === 'ran' ? 'commit' : 'not_executed');
        break;
    }
    for (const k of KEYS) {
      expect(await ledger.spent(k), `amount counted under ${k}`).toBe(counted(m, k));
      if (m.totals[k] !== undefined) expect(moved(m, k), `money moved under ${k}`).toBeLessThanOrEqual(m.totals[k]!);
    }
    for (const x of m.res) {
      if (x.fate === 'ran') expect(x.state === 'pending' || x.state === 'committed' || x.state === 'expired_spent', 'an action that ran is counted').toBe(true);
      if (x.id && ledger.state) expect(await ledger.state(x.id)).toBe(x.state);
    }
  }
}

describe('ledger state machine (formal/ledger.als)', () => {
  it('the in-memory ledger: reserve, commit and release', async () => {
    await fc.assert(
      fc.asyncProperty(scenario, async (s) => {
        const l = new InMemorySpendingLedger();
        const totals = { k1: s.totals[0], k2: s.totals[1] } as Record<string, number | undefined>;
        await drive(
          {
            reserve: async (keys, amount) => l.reserve(keys.map((key) => ({ key, ...(totals[key] !== undefined ? { total: totals[key] } : {}) })), { value: amount, currency: 'EUR' }),
            commit: async (id) => l.commit(id),
            release: async (id) => l.release(id),
            spent: async (key) => l.spent(key, 'EUR'),
          },
          s,
          new Set(['reserve', 'act', 'abandon', 'commit', 'release']),
        );
      }),
      { numRuns: 300 },
    );
  });

  describe('the Postgres ledger on PGlite: also the sweep and reconciliation', () => {
    let db: PGlite;
    beforeAll(async () => {
      db = new PGlite();
      await migratePostgres(db);
    });
    afterAll(async () => {
      await db.close();
    });

    it('follows the model', async () => {
      await fc.assert(
        fc.asyncProperty(scenario, async (s) => {
          const ledger = new PostgresSpendingLedger(db, { pendingTtlSeconds: 3600 });
          // Fresh keys per case: the cases share the database.
          const run = randomUUID().slice(0, 8);
          const key = (k: string) => `${run}-${k}`;
          const totals = { k1: s.totals[0], k2: s.totals[1] } as Record<string, number | undefined>;
          await drive(
            {
              reserve: async (keys, amount) =>
                ledger.reserve(keys.map((k) => ({ key: key(k), ...(totals[k] !== undefined ? { total: totals[k] } : {}) })), { value: amount, currency: 'EUR' }),
              commit: async (id) => ledger.commit(id),
              release: async (id) => ledger.release(id),
              // The sweep expires what is past its TTL: move this reservation's deadline into the past first.
              sweep: async (id) => {
                await db.query(`UPDATE plenipo_reservations SET expires_at = now() - interval '1 second' WHERE id = $1::uuid`, [id]);
                await ledger.sweepExpired();
              },
              reconcile: async (id, outcome) => {
                await ledger.reconcile(id, outcome);
              },
              spent: async (k) => ledger.spent(key(k), 'EUR'),
              state: async (id) => (await ledger.reservation(id))?.state,
            },
            s,
            new Set(['reserve', 'act', 'abandon', 'commit', 'release', 'sweep', 'reconcile']),
          );
        }),
        { numRuns: 200 },
      );
    }, 300_000);
  });
});
