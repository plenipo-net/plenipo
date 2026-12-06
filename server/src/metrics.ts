/** Counters in the Prometheus text exposition format, without a client library. */
import type { GatewayEvent } from 'plenipo';

type Labels = Record<string, string>;

class Counter {
  private readonly values = new Map<string, number>();
  constructor(
    readonly name: string,
    readonly help: string,
  ) {}
  inc(labels: Labels = {}, by = 1): void {
    const key = JSON.stringify(Object.entries(labels).sort(([a], [b]) => a.localeCompare(b)));
    this.values.set(key, (this.values.get(key) ?? 0) + by);
  }
  get(labels: Labels = {}): number {
    return this.values.get(JSON.stringify(Object.entries(labels).sort(([a], [b]) => a.localeCompare(b)))) ?? 0;
  }
  render(): string {
    const lines = [`# HELP ${this.name} ${this.help}`, `# TYPE ${this.name} counter`];
    if (this.values.size === 0) lines.push(`${this.name} 0`);
    for (const [key, v] of this.values) {
      const entries = JSON.parse(key) as [string, string][];
      const l = entries.map(([k, val]) => `${k}="${val.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n')}"`).join(',');
      lines.push(`${this.name}${l ? `{${l}}` : ''} ${v}`);
    }
    return lines.join('\n');
  }
}

export class Metrics {
  readonly decisions = new Counter('plenipo_decisions_total', 'Authorization decisions by outcome and deny code (or gateway problem).');
  readonly settlements = new Counter('plenipo_settlements_total', 'Spending reservations settled after the upstream call, by outcome.');
  readonly errors = new Counter('plenipo_errors_total', 'Unexpected errors by phase.');
  readonly swept = new Counter('plenipo_reservations_swept_total', 'Stale pending reservations counted as spent by the ledger sweep.');
  private readonly started = Date.now();

  onEvent(e: GatewayEvent): void {
    if (e.phase === 'decision') {
      const route = e.request.route ? `${e.request.route.method} ${e.request.route.path}` : 'unmatched';
      if (e.decision?.decision === 'ALLOW') this.decisions.inc({ decision: 'ALLOW', code: '', route });
      else this.decisions.inc({ decision: 'DENY', code: e.decision?.decision === 'DENY' ? e.decision.code : (e.problem?.code ?? 'unknown'), route });
    } else if (e.phase === 'settlement' && e.settlement) {
      this.settlements.inc({ outcome: e.settlement });
    }
  }

  render(): string {
    const uptime = ['# HELP plenipo_uptime_seconds Seconds since the service started.', '# TYPE plenipo_uptime_seconds gauge', `plenipo_uptime_seconds ${Math.floor((Date.now() - this.started) / 1000)}`];
    return [this.decisions.render(), this.settlements.render(), this.errors.render(), this.swept.render(), uptime.join('\n')].join('\n') + '\n';
  }
}
