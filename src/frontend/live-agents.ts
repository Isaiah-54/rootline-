/**
 * Live testnet agents: pure rendering of the real on chain record.
 *
 * This module is DOM free on purpose, so the rendering is unit testable
 * without a browser: it takes a LiveState (the verified snapshot in
 * app/live-state.json, or the live read when the network answers) and
 * returns HTML strings. src/frontend/app.ts renders those strings into
 * the Dashboard and the Authority graph page.
 *
 * The section shows the four real registered agents, token 1703
 * (procurement), token 1704 (research), token 1705 (price comparison)
 * and token 1754 (the live Research child of 1703), with their real
 * on chain data, plus the RegisterData anchor and the x402 payment as
 * live evidence. Nothing is invented: a token with no metadata on
 * chain is shown as pending, and the anchor provenance says plainly
 * that all four anchors were sent by the facilitator account, not by
 * the human root wallet.
 *
 * CCDScan links use the query format. CCDScan path URLs 404, so never
 * build a link as /transactions/<hash>.
 *
 * Copy rule: no hyphens or dashes in any visible copy in this module.
 * Code, URLs and file names keep theirs.
 */
export const CCDSCAN_TX =
  'https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=';

export interface LiveToken {
  tokenId: number;
  role: string;
  name: string;
  status: string;
  owner: string;
  registeredAt: string;
  registerTx: string;
  roleLinked: boolean;
  fingerprintLinked: boolean;
  fingerprint: string | null;
  fingerprintTx: string | null;
}

/**
 * RegisterData anchor state for one token. The fingerprint metadata entry
 * and the RegisterData anchor are different proofs and are kept distinct:
 * metadata links the fingerprint to the token, the anchor proves the
 * fingerprint is on chain in a finalised transaction. A pending anchor has
 * no tx hash and no fingerprint is invented for it.
 */
export interface LiveAnchor {
  tokenId: number;
  role: string;
  status: 'anchored' | 'pending';
  passportId: string | null;
  fingerprint: string | null;
  txHash: string | null;
  blockHash: string | null;
  feeCcd: string | null;
  sender: string | null;
  payloadType: string | null;
  reason?: string;
}

export interface LiveState {
  generatedAt: string;
  tokens: LiveToken[];
  anchors: LiveAnchor[];
  anchorProvenance: string;
  balances: { facilitator: string; payer: string; human: string };
  payment: {
    txHash: string;
    block: string;
    status: string;
    outcome: string;
    sender: string;
    sponsor: string;
    sponsorCost: string;
    to: string;
    amount: string;
  };
  live: boolean;
}

/** Token id number to the 16 hex char little endian wire rendering. */
export function tokenIdHex(n: number): string {
  let v = BigInt(n);
  const bytes = new Uint8Array(8);
  for (let i = 0; i < 8; i += 1) {
    bytes[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return Buffer.from(bytes).toString('hex');
}

export function shortFp(fp: string): string {
  return `${fp.slice(0, 12)}...${fp.slice(-6)}`;
}

export function esc(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function formatCcd(microCcd: string | number): string {
  const n = typeof microCcd === 'string' ? BigInt(microCcd) : BigInt(microCcd);
  if (n % 1_000_000n === 0n) return `${(n / 1_000_000n).toLocaleString('en-US')} CCD`;
  const rounded = Math.round(Number(n) / 10000) / 100;
  return `${rounded.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })} CCD`;
}

export function formatTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    timeZone: 'UTC',
    timeZoneName: 'short',
  });
}

export function badge(text: string, kind: 'ok' | 'warn' | 'bad' | 'info' = 'ok'): string {
  const cls = kind === 'ok' ? 'badge' : `badge ${kind}`;
  return `<span class="${cls}">${esc(text)}</span>`;
}

/**
 * One live agent card: token id, role, owner, status, metadata state,
 * anchor state, registration transaction. A token with no fingerprint
 * metadata on chain shows "Metadata pending" and no fingerprint is
 * invented for it.
 */
export function liveTokenCard(token: LiveToken, anchors: LiveAnchor[]): string {
  const statusBadge =
    token.status === 'Active'
      ? badge('Active', 'ok')
      : badge(token.status || 'Unknown', 'warn');
  const metaBadge = token.fingerprintLinked
    ? badge('Role and fingerprint linked', 'ok')
    : token.roleLinked
      ? badge('Role linked, fingerprint pending', 'warn')
      : badge('Metadata pending', 'warn');
  const fpLine = token.fingerprint
    ? `<p class="mono">Fingerprint ${esc(shortFp(token.fingerprint))}</p>
       <p class="small">Latest link tx <a href="${CCDSCAN_TX}${esc(token.fingerprintTx ?? '')}" target="_blank" rel="noreferrer">${esc((token.fingerprintTx ?? '').slice(0, 16))}...</a></p>`
    : '<p class="small">No fingerprint metadata on chain yet.</p>';
  const anchor = anchors.find((a) => a.tokenId === token.tokenId);
  const anchorBadge =
    anchor?.status === 'anchored'
      ? badge('RegisterData anchor on chain', 'ok')
      : badge('RegisterData anchor pending', 'warn');
  const anchorLine =
    anchor?.status === 'anchored'
      ? `<p class="small">Anchor tx <a href="${CCDSCAN_TX}${esc(anchor.txHash ?? '')}" target="_blank" rel="noreferrer">${esc((anchor.txHash ?? '').slice(0, 16))}...</a> · Block <span class="mono">${esc((anchor.blockHash ?? '').slice(0, 16))}...</span> · Fee ${esc(anchor.feeCcd ?? '')} CCD · Sent by the facilitator account, not the human wallet</p>`
      : `<p class="small">${esc(anchor?.reason ?? 'No RegisterData anchor on chain yet.')}</p>`;
  return `<div class="agent-card">
    <h3>${esc(token.name)}</h3>
    <div class="meta">${statusBadge} ${metaBadge} ${anchorBadge}</div>
    <div class="kv">
      <div class="row"><span class="k">Token id</span><span class="v mono">${token.tokenId} (${esc(tokenIdHex(token.tokenId))})</span></div>
      <div class="row"><span class="k">Role</span><span class="v">${esc(token.role)}</span></div>
      <div class="row"><span class="k">Owner</span><span class="v mono">${esc(token.owner.slice(0, 12))}...${esc(token.owner.slice(-6))}</span></div>
      <div class="row"><span class="k">Registered</span><span class="v">${esc(token.registeredAt ? formatTime(token.registeredAt) : 'Unknown')}</span></div>
    </div>
    ${fpLine}
    ${anchorLine}
    <p class="small"><a href="${CCDSCAN_TX}${esc(token.registerTx)}" target="_blank" rel="noreferrer">Registration transaction</a></p>
  </div>`;
}

/**
 * RegisterData anchor summary. The fingerprint metadata entry and the
 * anchor are different proofs and are shown separately: metadata in the
 * agent cards, anchors here. A pending anchor is shown as pending,
 * never as done. The provenance states plainly that all four anchors
 * were sent by the facilitator account, not by the human wallet, and it
 * is shown whenever at least one anchor is on chain.
 */
export function liveAnchorSummaryHtml(state: LiveState): string {
  const anchors = state.anchors ?? [];
  const anchored = anchors.filter((a) => a.status === 'anchored');
  const pending = anchors.filter((a) => a.status !== 'anchored');
  const anchorSummary =
    anchored.length > 0
      ? anchored
          .map(
            (a) =>
              `${a.role} (token ${a.tokenId}) is anchored on chain: <a href="${CCDSCAN_TX}${esc(a.txHash ?? '')}" target="_blank" rel="noreferrer">RegisterData transaction</a>, fee ${esc(a.feeCcd ?? '')} CCD, sent by the facilitator account.`,
          )
          .join(' ')
      : 'No RegisterData anchor is on chain yet.';
  const pendingSummary =
    pending.length > 0
      ? ` Pending: ${pending.map((a) => `${a.role} (token ${a.tokenId})`).join(', ')}.`
      : '';
  const provenance =
    anchored.length > 0 ? ` ${esc(state.anchorProvenance ?? '')}` : '';
  return `${anchorSummary}${pendingSummary}${provenance}`;
}

/**
 * x402 payment evidence: 1 test CCD settled on chain, with the
 * transaction link. The payer account paid; the facilitator account
 * sponsored the gas.
 */
export function livePaymentHtml(state: LiveState): string {
  const pay = state.payment;
  return `x402 payment: 1 test CCD settled on chain. <a href="${CCDSCAN_TX}${esc(pay.txHash)}" target="_blank" rel="noreferrer">Payment transaction</a>. The payer account paid, the facilitator account sponsored the gas. Status ${esc(pay.status)}, outcome ${esc(pay.outcome)}.`;
}

/**
 * The whole "Live testnet agents" section: one card per registered
 * agent, then the anchor summary and the payment evidence. Used on the
 * Dashboard and on the Authority graph page, next to the mock demo
 * chain, so a reader can see the live record beside the mock one.
 */
export function liveAgentsSectionHtml(state: LiveState): string {
  const cards = state.tokens.map((token) => liveTokenCard(token, state.anchors ?? [])).join('');
  return `${cards}
    <p>${liveAnchorSummaryHtml(state)}</p>
    <p class="small">${livePaymentHtml(state)}</p>`;
}
