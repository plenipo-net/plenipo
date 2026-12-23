/**
 * The bank's page for checking a decision receipt in the browser. Everything runs in the page with WebCrypto:
 * the receipt and its disclosures are never sent anywhere. The only request is for the bank's public keys, from
 * the same origin, and a key can be pasted instead.
 */
import { page } from './layout.js';

const SCRIPT = String.raw`
const $ = (id) => document.getElementById(id);
const b64 = (s) => {
  const t = s.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(t + '='.repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0));
};
const text = (bytes) => new TextDecoder().decode(bytes);
const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const sha256 = async (s) => b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)));
const TYPES = { 'plenipo-receipt+jwt': 'Decision receipt', 'plenipo-outcome+jwt': 'Outcome receipt' };
const MEMBERS = {
  'plenipo-receipt+jwt': ['v', 'iss', 'iat', 'jti', 'service', 'result', 'code', 'at', 'invocation_hash', 'chain_hash', 'mandates', 'action', 'amount', 'counterparty', 'account', 'principal', 'reservation', 'operation_reservation', 'catalog', 'audit'],
  'plenipo-outcome+jwt': ['v', 'iss', 'iat', 'jti', 'receipt', 'outcome'],
};
/** The same shape rules as verifyDecisionReceipt and verifyOutcomeReceipt in the library, in short. */
const SERVICE_CODES = ['POLICY_DENIED', 'PLATFORM_NOT_ADMITTED', 'STEP_UP_DENIED', 'STEP_UP_EXPIRED', 'INVOCATION_MISMATCH', 'SERVICE_REFUSED'];
function shapeProblem(typ, p) {
  const v2 = p.v === '0.2' && typ === 'plenipo-receipt+jwt';
  const extra = Object.keys(p).filter((k) => !MEMBERS[typ].includes(k) && !(v2 && (k === 'by' || k === 'confirmed')));
  if (extra.length) return 'unknown member ' + extra.join(', ');
  if (p.v !== '0.1' && p.v !== '0.2') return 'unsupported version';
  if (typ === 'plenipo-outcome+jwt') return ['executed', 'not_executed', 'unknown'].includes(p.outcome) ? '' : 'unknown outcome';
  if (v2 && p.by !== 'verifier' && p.by !== 'service') return 'by must be verifier or service';
  if (v2 && p.by === 'service' && (p.result !== 'DENY' || !SERVICE_CODES.includes(p.code))) return 'a decision by the service is a DENY with a service deny code';
  if (v2 && p.by === 'verifier' && SERVICE_CODES.includes(p.code) && p.code !== 'INVOCATION_MISMATCH') return 'a service deny code needs by: service';
  if (v2 && p.confirmed !== undefined && (p.result !== 'ALLOW' || !['wallet', 'sca'].includes(p.confirmed))) return 'confirmed is wallet or sca, on an ALLOW';
  if (p.result !== 'ALLOW' && p.result !== 'DENY') return 'result must be ALLOW or DENY';
  if (p.result === 'DENY' && typeof p.code !== 'string') return 'a DENY needs a code';
  if (p.result === 'ALLOW' && (p.code !== undefined || p.at !== undefined)) return 'an ALLOW has no code';
  if (p.result === 'DENY' && (p.principal !== undefined || p.reservation !== undefined || p.operation_reservation !== undefined)) return 'a DENY has no principal or reservation';
  return '';
}

function show(ok, title, rows) {
  const out = $('out');
  out.replaceChildren();
  const h = document.createElement('p');
  h.className = 'badge ' + (ok ? 'b-allow' : 'b-deny');
  h.textContent = title;
  out.append(h);
  if (!rows) return;
  const table = document.createElement('table');
  for (const [k, v] of rows) {
    const tr = document.createElement('tr');
    const a = document.createElement('td');
    a.className = 'mono';
    a.textContent = k;
    const b = document.createElement('td');
    b.className = 'mono';
    b.textContent = typeof v === 'string' ? v : JSON.stringify(v);
    tr.append(a, b);
    table.append(tr);
  }
  out.append(table);
}

async function keys() {
  const pasted = $('key').value.trim();
  if (pasted) return JSON.parse(pasted).trustedVerifiers ?? [JSON.parse(pasted)];
  const res = await fetch('/.well-known/plenipo-receipt-keys');
  return (await res.json()).trustedVerifiers;
}

async function verify() {
  try {
    const token = $('receipt').value.trim();
    const parts = token.split('.');
    if (parts.length !== 3) return show(false, 'Not a receipt: a receipt has three parts separated by dots');
    const header = JSON.parse(text(b64(parts[0])));
    const payload = JSON.parse(text(b64(parts[1])));
    if (!TYPES[header.typ] || header.alg !== 'ES256') return show(false, 'Not a Plenipo receipt (typ ' + header.typ + ', alg ' + header.alg + ')');
    const trusted = (await keys()).filter((k) => k.iss === payload.iss);
    if (!trusted.length) return show(false, 'Signed by ' + payload.iss + ', which is not among the trusted keys');
    let valid = false;
    for (const t of trusted) {
      const { kty, crv, x, y } = t.jwk;
      const key = await crypto.subtle.importKey('jwk', { kty, crv, x, y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      if (await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, b64(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1]))) valid = true;
    }
    if (!valid) return show(false, 'The signature does not verify: the receipt was changed, or signed with another key');
    const problem = shapeProblem(header.typ, payload);
    if (problem) return show(false, 'Signed, but not a valid receipt: ' + problem);
    const rows = Object.entries(payload);
    for (const d of $('disclosures').value.split(/[\s,]+/).filter(Boolean)) {
      const [, name, value] = JSON.parse(text(b64(d)));
      if (name !== 'counterparty' && name !== 'account') return show(false, 'A disclosure names ' + name + ', which a receipt never hides');
      const slot = payload[name];
      if (!slot || slot._sd !== (await sha256(d))) return show(false, 'A disclosure does not match this receipt (' + name + ')');
      rows.push([name + ' (disclosed)', value]);
    }
    show(true, TYPES[header.typ] + ' signed by ' + payload.iss + ': valid', rows);
  } catch (e) {
    show(false, 'Cannot read the receipt: ' + e.message);
  }
}
$('go').addEventListener('click', verify);
`;

export function receiptVerifyPage(bankHost: string): string {
  return page({
    title: 'Check a receipt',
    service: 'bank',
    subtitle: `Decision receipts of ${bankHost}, checked in this page`,
    nav: [['Bank', '/'], ['Receipt keys', '/.well-known/plenipo-receipt-keys']],
    body: `<div class="card">
<p>A receipt is what the bank decided about a call of an agent, signed by the bank. Paste it with its disclosures, if you want to see the payee. The check runs in this page: nothing you paste is sent anywhere.</p>
<p><label>Receipt (<span class="mono">Plenipo-Receipt</span>, or the outcome receipt)<br><textarea id="receipt" rows="5" style="width:100%" class="mono"></textarea></label></p>
<p><label>Disclosures (<span class="mono">Plenipo-Receipt-Disclosures</span>), optional<br><textarea id="disclosures" rows="2" style="width:100%" class="mono"></textarea></label></p>
<p><label>Trusted key, optional: by default the bank's keys are read from this site<br><textarea id="key" rows="2" style="width:100%" class="mono"></textarea></label></p>
<p><button id="go" type="button">Check</button></p>
<div id="out"></div>
</div>
<script>${SCRIPT}</script>`,
  });
}
