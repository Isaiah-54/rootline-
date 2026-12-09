/**
 * Judges evidence page: pure data and rendering for the live chain
 * check. No DOM, no window, no network, no wallet, no seed, no saved
 * chain. src/frontend/app.ts fetches the live values and hands the
 * results to the renderers here.
 *
 * Every check reads Concordium testnet live at page load:
 *   registry entry: the agent registry indexer
 *     GET /agents/<token id>?network=testnet
 *   role and fingerprint metadata: the indexer history for the token
 *     GET /agents/<token id>/history?network=testnet
 *     The history holds every metadata set ever made, so the latest
 *     entry for each key wins. Token 1703 was linked several times
 *     before the final fingerprint stuck, so the first entry is not
 *     the live one.
 *   Agent Card badge check: the hosted registry MCP
 *     GET /v1/check-badge/<badge>?network=testnet
 *   RegisterData anchor, merchant payment, x402 settlement: the
 *     wallet proxy
 *     GET /v0/submissionStatus/<transaction hash>
 *   Contract wallet: the contract spend status endpoint
 *     GET /api/contract-spend-status?agents=1825, compared with the
 *     recorded proof state below. A state that cannot be read, or
 *     does not match the record, is FAILED with the reason.
 *
 * A check that cannot be read shows FAILED with the reason. The one
 * exception is the metadata row: when the live history does not
 * answer, or does not carry both entries, the row shows the values
 * from the on chain record, labelled Record, never LIVE. A live
 * fingerprint that does not match the record is FAILED, never
 * silently shown as the record value.
 *
 * Copy rule: no hyphens or dashes in any visible copy in this module.
 * Code, URLs, hashes and API field names keep theirs. The badge check
 * issue message arrives from the Concordium API with an em dash in
 * it, so plainIssueMessage restates it with a full stop and keeps
 * every word.
 */
import {
  CCDSCAN_TX,
  badge,
  esc,
  formatCcd,
  formatTime,
  shortFp,
} from './live-agents.js';
import type { IdentityStatusParse } from './identity.js';

export const EVIDENCE_MCP_URL = 'https://agent-registry-mcp.concordium.com';

/** Human root principal: the verified Concordium testnet account. */
export const EVIDENCE_OWNER =
  '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';

/** Facilitator account that sent the RegisterData anchors. */
export const EVIDENCE_FACILITATOR =
  '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';

/** Live merchant payment: Merchant A allowed the read, 1 test CCD. */
export const MERCHANT_PAYMENT_TX =
  '66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558';

/** x402 settlement: 1 test CCD settled on chain. */
export const X402_SETTLE_TX =
  'cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910';

/**
 * Spend wallet contract: the enforced spending control, proven live
 * on 6 Dec 2026 on a disposable test branch. Full record in
 * docs/on-chain-evidence.md and docs/contract-wallet-test-branch.json.
 * The four live demo agents were never touched by the proof.
 */
export const CONTRACT_WALLET_INDEX = 13266;
export const CONTRACT_WALLET_SUBINDEX = 0;
export const CONTRACT_WALLET_MODULE_REF =
  '1d9154722270e3160b8664ef9271216cf980e30652f3ea562fb27b35735f7b3b';
export const CONTRACT_WALLET_DEPLOY_TX =
  '0bd104eb516e875fccbbc38897a55d75a1b52b2ef5b1389ea87b02b56d85d147';
export const CONTRACT_WALLET_TEST_AGENT_TOKEN_ID = '1825';
/**
 * The verifier key the contract trusts now. The proof ended on
 * c578aae2...; on 7 Dec 2026 the key was rotated on chain to the
 * deployed endpoint's signing key so authorisations from the
 * deployed endpoint are accepted. Full record in
 * docs/on-chain-evidence.md.
 */
export const CONTRACT_WALLET_VERIFIER_PUBLIC_KEY =
  'd9717fbd2cd23c460d389df05eb7e1321c4913980bc7260efb64f41f945849d5';

/**
 * The contract state after the proof run (6 Dec 2026, balance 5 CCD),
 * the merchant purchase through the contract wallet (7 Dec 2026,
 * 1 CCD settled, balance 4 CCD) and the revocation against spending
 * demonstration (7 Dec 2026, child purchase settled 1 CCD, balance
 * 3 CCD, then both revocation layers denied the next purchase). The
 * test agent budget is the proof agent's, spent in full and revoked.
 */
export const CONTRACT_WALLET_EXPECTED = {
  paused: false,
  balanceCcd: '3',
  totalCcd: '10',
  spentCcd: '10',
  remainingCcd: '0',
  revoked: true,
};

/**
 * The on chain record for one agent: the values verified against the
 * testnet indexer, see docs/on-chain-evidence.md. The role
 * transaction for token 1703 is the last role set in its history
 * (16:49 WAT on 2026-12-03), not the fingerprint transaction the
 * evidence doc lists beside the role. The fingerprint transaction is
 * the last fingerprint set (16:49 WAT, same day).
 */
export interface EvidenceAgentRecord {
  tokenId: number;
  name: string;
  role: string;
  /** Token id of the parent agent, or null for the root agent. */
  parentTokenId: number | null;
  badge: string;
  passportId: string;
  fingerprint: string;
  registerTx: string;
  roleTx: string;
  fingerprintTx: string;
  anchorTx: string;
  anchorFeeCcd: string;
  anchorBlockHash: string;
}

export const EVIDENCE_AGENTS: EvidenceAgentRecord[] = [
  {
    tokenId: 1703,
    name: 'Procurement agent',
    role: 'procurement',
    parentTokenId: null,
    badge: 'JyP9X3D6timub2z8EBXhg',
    passportId: 'rl_14d9c8dee5a14670',
    fingerprint:
      '14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64',
    registerTx:
      'b5fdc6b706a33948dc3c82eca14e681adfe661d29797fc099f82362a4c039695',
    roleTx:
      '52edf1c44882656b7f8b475313eec4f6dd936468c364533ea6765aa8c427194d',
    fingerprintTx:
      'c1fe24af3c847d0e95769d6b921306f227cd54872ac61e8dfcc5f3e1fe818ab1',
    anchorTx:
      'e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67',
    anchorFeeCcd: '5.222906',
    anchorBlockHash:
      'e0229410e6825ab171bd3d44b90fe3f9e276688fe947eda307c91356a40812b4',
  },
  {
    tokenId: 1704,
    name: 'Research agent',
    role: 'research',
    parentTokenId: 1703,
    badge: 'JyP9X4JapkGqRADtmDW4F',
    passportId: 'rl_ed39512499a283a6',
    fingerprint:
      'ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622',
    registerTx:
      '5a8bed731fd82d00581b3ede93f94622b043a4f14fa01244d552337422a3e9e8',
    roleTx:
      '1c335c118a745532c70ef3deca9b4aab1a6242fde997a384edbb583179dd6fcd',
    fingerprintTx:
      '177e6ee53da97c4b2e142767e570a267f31462da67c521e19ecc950a9e3fd06a',
    anchorTx:
      'f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6',
    anchorFeeCcd: '5.1639',
    anchorBlockHash:
      '7eeef25f7f142364bf920946ed9e1756ae08d18b310e22711205db96be164b5f',
  },
  {
    tokenId: 1705,
    name: 'Price comparison agent',
    role: 'price comparison',
    parentTokenId: 1704,
    badge: 'JyP9X5Q4kmmmFHTkYhrqE',
    passportId: 'rl_0f157c3faa5f21c0',
    fingerprint:
      '0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b',
    registerTx:
      '3873b2c44ffa56202c85f38f3b0133ecef44b2a8b62349509423d07b2542f300',
    roleTx:
      'eb1596080eb4fda1048f443be38a5bb6b4bb85907ca5f91586b22ecdb8ab8ee1',
    fingerprintTx:
      '9c8b6ae256ddad722f73c8977dc2d0f2b7399e9cfba4ec775519a090b8792cc0',
    anchorTx:
      'd8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de',
    anchorFeeCcd: '5.1639',
    anchorBlockHash:
      'f493456bcb13e32bfa2752b3cdc3d573db0643e881bd6aa9662bd1a78215126a',
  },
  {
    tokenId: 1754,
    name: 'Research child agent',
    role: 'research',
    parentTokenId: 1703,
    badge: 'JyP9Y12fQ3DEuQ6wU3Qn1',
    passportId: 'rl_913459a0e719fcfb',
    fingerprint:
      '913459a0e719fcfb3daaeaea48540b80f77fd7c613f4655ebeaa9c400eaffffc',
    registerTx:
      'bddd4d3e0f55c8fe7d21a9fe08b24114ff1834ea6b820a3acb2984ea7702330e',
    roleTx:
      '49d203c67f91e190f5445c49dd1dbae5cdce8b5d583236e92c8d6875140bc027',
    fingerprintTx:
      '8fc913ddf8f9de7f4c88364589fe374f29039c237c10cd5e5614c4330d959e47',
    anchorTx:
      '54d42acac0466159f373bfdd5c7c0b9290054dc9265ee0049b6eb0ea92679b17',
    anchorFeeCcd: '5.218732',
    anchorBlockHash:
      'c6492eb9cab97e023ad3721cb5180f5d37dcdcb4ef82c8e276df2c657a4b8f8d',
  },
];

export type EvidenceStatus = 'live' | 'record' | 'failed';

export interface EvidenceRegistry {
  status: 'live' | 'failed';
  owner: string | null;
  agentStatus: string | null;
  agentUri: string | null;
  registeredAt: string | null;
  error: string | null;
}

export interface EvidenceMetadata {
  status: EvidenceStatus;
  role: string | null;
  fingerprint: string | null;
  roleTx: string | null;
  fingerprintTx: string | null;
  /** True when the live values did not match the on chain record. */
  mismatch: boolean;
  error: string | null;
}

export interface EvidenceBadgeIssue {
  field: string;
  message: string;
}

export interface EvidenceBadge {
  status: 'live' | 'failed';
  badgeValid: boolean | null;
  agentUri: string | null;
  owner: string | null;
  agentStatus: string | null;
  issues: EvidenceBadgeIssue[];
  error: string | null;
  /** The badge check URL that was read, so a judge can open it and reproduce the check. */
  checkUrl: string | null;
  /** The badge check response body as received, pretty printed, or null when nothing was read. */
  raw: string | null;
}

export interface EvidenceAnchor {
  status: 'live' | 'failed';
  txStatus: string | null;
  outcome: string | null;
  blockHash: string | null;
  sender: string | null;
  costMicroCcd: string | null;
  payloadPassportId: string | null;
  payloadFingerprint: string | null;
  error: string | null;
}

export interface EvidenceAgentResult {
  record: EvidenceAgentRecord;
  registry: EvidenceRegistry;
  metadata: EvidenceMetadata;
  badge: EvidenceBadge;
  anchor: EvidenceAnchor;
}

export interface EvidencePayment {
  kind: 'merchant' | 'x402';
  label: string;
  note: string;
  txHash: string;
  status: 'live' | 'failed';
  txStatus: string | null;
  outcome: string | null;
  amountMicroCcd: string | null;
  sender: string | null;
  sponsor: string | null;
  sponsorCostMicroCcd: string | null;
  to: string | null;
  blockHash: string | null;
  error: string | null;
}

/**
 * Contract wallet check: the live contract state read from the
 * contract spend status endpoint, compared with the recorded proof
 * state. A state that cannot be read, or does not match the record,
 * is failed with the reason, never a stale state shown as live.
 */
export interface EvidenceContractWallet {
  status: 'live' | 'failed';
  contractIndex: number | null;
  contractSubindex: number | null;
  paused: boolean | null;
  balanceCcd: string | null;
  verifierPublicKey: string | null;
  totalCcd: string | null;
  spentCcd: string | null;
  remainingCcd: string | null;
  revoked: boolean | null;
  error: string | null;
}

type ParseResult<T> = { ok: true; value: T } | { ok: false; error: string };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | null {
  return typeof value === 'string' ? value : null;
}

/**
 * Parse the indexer agent record:
 * GET /agents/<token id>?network=testnet
 * Shape: { agent: { owner_account, status, registered_at,
 * agent_uri } }. agent_uri is absent on the live agents, so a
 * missing field reads as null, not as an error.
 */
export function parseRegistryResponse(data: unknown): ParseResult<{
  owner: string;
  agentStatus: string;
  agentUri: string | null;
  registeredAt: string;
}> {
  if (!isRecord(data) || !isRecord(data.agent)) {
    return { ok: false, error: 'The indexer answer did not carry an agent record.' };
  }
  const agent = data.agent;
  const owner = asString(agent.owner_account);
  const agentStatus = asString(agent.status);
  const registeredAt = asString(agent.registered_at);
  if (owner === null || agentStatus === null || registeredAt === null) {
    return { ok: false, error: 'The indexer agent record is missing its owner, status or registered time.' };
  }
  const agentUri = agent.agent_uri === undefined ? null : asString(agent.agent_uri);
  if (agent.agent_uri !== undefined && agent.agent_uri !== null && agentUri === null) {
    return { ok: false, error: 'The indexer agent record carries an agent URI that is not text.' };
  }
  return { ok: true, value: { owner, agentStatus, agentUri, registeredAt } };
}

/**
 * Parse the hosted badge check:
 * GET /v1/check-badge/<badge>?network=testnet
 * Shape: { badge_valid, agent_uri, on_chain: { owner_account,
 * status, agent_uri }, issues: [{ field, message }] }.
 */
export function parseBadgeCheckResponse(data: unknown): ParseResult<{
  badgeValid: boolean;
  agentUri: string | null;
  owner: string;
  agentStatus: string;
  issues: EvidenceBadgeIssue[];
}> {
  if (!isRecord(data) || typeof data.badge_valid !== 'boolean') {
    return { ok: false, error: 'The badge check answer did not carry a badge valid value.' };
  }
  if (!isRecord(data.on_chain)) {
    return { ok: false, error: 'The badge check answer did not carry an on chain record.' };
  }
  const onChain = data.on_chain;
  const owner = asString(onChain.owner_account);
  const agentStatus = asString(onChain.status);
  if (owner === null || agentStatus === null) {
    return { ok: false, error: 'The badge check on chain record is missing its owner or status.' };
  }
  const agentUri = data.agent_uri === undefined ? null : asString(data.agent_uri);
  if (data.agent_uri !== undefined && data.agent_uri !== null && agentUri === null) {
    return { ok: false, error: 'The badge check answer carries an agent URI that is not text.' };
  }
  const issues: EvidenceBadgeIssue[] = [];
  if (Array.isArray(data.issues)) {
    for (const entry of data.issues) {
      if (!isRecord(entry)) continue;
      const field = asString(entry.field);
      const message = asString(entry.message);
      if (field !== null && message !== null) issues.push({ field, message });
    }
  }
  return {
    ok: true,
    value: { badgeValid: data.badge_valid, agentUri, owner, agentStatus, issues },
  };
}

export interface SubmissionStatusValue {
  txStatus: string;
  outcome: string | null;
  blockHash: string | null;
  sender: string | null;
  costMicroCcd: string | null;
  payloadPassportId: string | null;
  payloadFingerprint: string | null;
  amountMicroCcd: string | null;
  sponsor: string | null;
  sponsorCostMicroCcd: string | null;
  to: string | null;
}

/**
 * Parse the wallet proxy submission status:
 * GET /v0/submissionStatus/<transaction hash>
 * Shape: { status, outcome, blockHashes, sender, cost,
 * registeredData, amount, sponsor: { sponsor, cost }, to }.
 * registeredData is hex encoded JSON for RegisterData anchors:
 * { type, passportId, passportFingerprint }.
 */
export function parseSubmissionStatus(data: unknown): ParseResult<SubmissionStatusValue> {
  if (!isRecord(data)) {
    return { ok: false, error: 'The wallet proxy answer was not an object.' };
  }
  const txStatus = asString(data.status);
  if (txStatus === null) {
    return { ok: false, error: 'The wallet proxy answer did not carry a transaction status.' };
  }
  const blockHashes = Array.isArray(data.blockHashes)
    ? data.blockHashes.filter((h): h is string => typeof h === 'string')
    : [];
  let payloadPassportId: string | null = null;
  let payloadFingerprint: string | null = null;
  const registeredData = asString(data.registeredData);
  if (registeredData !== null) {
    try {
      const parsed = JSON.parse(
        new TextDecoder().decode(new Uint8Array(Buffer.from(registeredData, 'hex'))),
      ) as unknown;
      if (isRecord(parsed)) {
        payloadPassportId = asString(parsed.passportId);
        payloadFingerprint = asString(parsed.passportFingerprint);
      }
    } catch {
      // A payload that is not JSON is not a RegisterData anchor
      // payload. The status fields above still stand.
    }
  }
  const sponsor = isRecord(data.sponsor) ? data.sponsor : null;
  return {
    ok: true,
    value: {
      txStatus,
      outcome: asString(data.outcome),
      blockHash: blockHashes[0] ?? null,
      sender: asString(data.sender),
      costMicroCcd: asString(data.cost),
      payloadPassportId,
      payloadFingerprint,
      amountMicroCcd: asString(data.amount),
      sponsor: sponsor === null ? null : asString(sponsor.sponsor),
      sponsorCostMicroCcd: sponsor === null ? null : asString(sponsor.cost),
      to: asString(data.to),
    },
  };
}

/**
 * Decode one CIS-8004 setMetadata payload: key then value, each u32
 * LE length prefixed. Returns the first of the two ROOTLINE keys
 * found in the payload, or null when neither is there. A payload
 * carries one entry, so one key per event.
 */
export function decodeMetadataEvent(rawHex: string): { key: string; value: string } | null {
  try {
    const bytes = new Uint8Array(Buffer.from(rawHex, 'hex'));
    const text = new TextDecoder().decode(bytes);
    for (const key of ['rootline-passport-fingerprint', 'rootline-role']) {
      const at = text.indexOf(key);
      if (at < 0) continue;
      const lengthAt = at + key.length;
      const valueLength =
        bytes[lengthAt] |
        (bytes[lengthAt + 1] << 8) |
        (bytes[lengthAt + 2] << 16) |
        (bytes[lengthAt + 3] << 24);
      if (!Number.isFinite(valueLength) || valueLength <= 0 || valueLength > 128) continue;
      const valueStart = lengthAt + 4;
      const value = new TextDecoder().decode(
        bytes.subarray(valueStart, valueStart + valueLength),
      );
      return { key, value };
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Read the latest role and fingerprint from an indexer history
 * answer: GET /agents/<token id>/history?network=testnet
 * Shape: { events: [{ event_name, tx_hash, payload: { raw_hex } }] }.
 * The latest entry for each key wins: token 1703 was linked several
 * times, and only the last fingerprint is the live one.
 */
export function metadataFromHistory(data: unknown): {
  role: string | null;
  roleTx: string | null;
  fingerprint: string | null;
  fingerprintTx: string | null;
} {
  const found = { role: null as string | null, roleTx: null as string | null, fingerprint: null as string | null, fingerprintTx: null as string | null };
  if (!isRecord(data) || !Array.isArray(data.events)) return found;
  for (const event of data.events) {
    if (!isRecord(event) || event.event_name !== 'MetadataSet') continue;
    if (!isRecord(event.payload)) continue;
    const rawHex = asString(event.payload.raw_hex);
    const txHash = asString(event.tx_hash);
    if (rawHex === null || txHash === null) continue;
    const decoded = decodeMetadataEvent(rawHex);
    if (decoded === null) continue;
    if (decoded.key === 'rootline-role') {
      found.role = decoded.value;
      found.roleTx = txHash;
    } else if (decoded.key === 'rootline-passport-fingerprint') {
      found.fingerprint = decoded.value;
      found.fingerprintTx = txHash;
    }
  }
  return found;
}

/**
 * Restate a badge check issue message without the em dash the API
 * puts between its two clauses, keeping every word. "no agent_uri
 * set on chain — the agent has no card to check" becomes "no
 * agent_uri set on chain. The agent has no card to check".
 */
export function plainIssueMessage(message: string): string {
  const at = message.indexOf(' — ');
  if (at < 0) return message;
  const first = message.slice(0, at);
  const rest = message.slice(at + 3);
  if (rest.length === 0) return first;
  return `${first}. ${rest.charAt(0).toUpperCase()}${rest.slice(1)}`;
}

/**
 * The per agent badge line, from the live badge check. When the
 * badge is valid the card is set on chain and the line shows the
 * on chain URI; when it is not valid the line keeps the not set
 * wording. The URI is a URL, so it keeps its own form.
 */
export function badgeCardLine(
  badgeId: string,
  badgeValid: boolean | null,
  agentUri: string | null,
): string {
  if (badgeValid === true) {
    const uri =
      agentUri === null
        ? 'the card URI on chain'
        : `<a href="${esc(agentUri)}" target="_blank" rel="noreferrer">${esc(agentUri)}</a>`;
    return `<p class="small">Badge ${esc(badgeId)} · Agent Card set on chain at ${uri}. The badge is valid.</p>`;
  }
  return `<p class="small">Badge ${esc(badgeId)} · No Agent Card is claimed for this agent until a card URI is set on chain.</p>`;
}

/**
 * The Agent Card paragraph of the "What this page does not prove"
 * panel, from the live badge results for all four agents. The
 * paragraph must stay true as the cards are set: when every badge
 * read live is valid it says the cards are set, when none is valid
 * it says the cards are not set, and a mixed state names both
 * sides. A badge check that could not be read claims nothing for
 * that agent.
 */
export function evidenceCardNoteHtml(agentResults: EvidenceAgentResult[]): string {
  const live = agentResults.filter((result) => result.badge.status === 'live');
  const valid = live.filter((result) => result.badge.badgeValid === true);
  const unset = live.filter((result) => result.badge.badgeValid === false);
  const unread = agentResults.filter((result) => result.badge.status === 'failed');
  const tokens = (results: EvidenceAgentResult[]): string =>
    results.map((result) => result.record.tokenId).join(', ');
  const badgeMeaning =
    'A valid badge proves the Agent Card is set on chain and its hash matches. It proves no identity and it does not prove the agent will act well inside its authority. Identity is proven separately on the identity page, as a ZK attribute proof against a testnet identity issued without real world document verification.';
  const unreadLine =
    unread.length === 0
      ? ''
      : ` The badge check could not be read live for tokens ${tokens(unread)}, so this page claims no badge state for those agents.`;
  if (live.length === 0) {
    return `<strong>Agent Cards.</strong> The badge check could not be read live, so this page claims no badge state for any agent. ${badgeMeaning}`;
  }
  if (unset.length === 0) {
    return `<strong>Agent Cards are set.</strong> Every badge check read live returns badge valid true, with the card URI and hash matching the chain. ${badgeMeaning}${unreadLine}`;
  }
  if (valid.length === 0) {
    return `<strong>Agent Cards are not set.</strong> Every badge check returns badge valid false, with the note that no agent URI is set on chain. No Verified by Concordium badge is claimed for any live agent. Setting a card needs an owner setAgentURI call with a hosted card URL and hash, a wallet step not done yet.${unreadLine}`;
  }
  return `<strong>Agent Cards are set for tokens ${tokens(valid)}.</strong> Every badge check for those agents returns badge valid true, with the card URI and hash matching the chain. Agent Cards are not set for tokens ${tokens(unset)}: every badge check for those agents returns badge valid false, with the note that no agent URI is set on chain. Setting a card needs an owner setAgentURI call with a hosted card URL and hash. ${badgeMeaning}${unreadLine}`;
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

function checkBadge(status: EvidenceStatus): string {
  if (status === 'live') return badge('LIVE', 'ok');
  if (status === 'record') return badge('Record', 'info');
  return badge('FAILED', 'bad');
}

function txLink(txHash: string, label = 'Transaction'): string {
  return `<a href="${CCDSCAN_TX}${esc(txHash)}" target="_blank" rel="noreferrer">${esc(label)}</a>`;
}

function shortTx(txHash: string): string {
  return `${txHash.slice(0, 16)}...`;
}

/** One agent card: registry, metadata, badge check, anchor. */
export function evidenceAgentCardHtml(result: EvidenceAgentResult): string {
  const record = result.record;
  const parentLine =
    record.parentTokenId === null
      ? '<p class="small">Root agent, delegated by the human root account.</p>'
      : `<p class="small">Child of token ${record.parentTokenId}, delegated live from its parent agent.</p>`;

  // Registry entry.
  let registryHtml: string;
  if (result.registry.status === 'live') {
    const reg = result.registry;
    registryHtml = `<div class="kv">
      <div class="row"><span class="k">Owner</span><span class="v mono">${esc(reg.owner ?? '')}</span></div>
      <div class="row"><span class="k">Status</span><span class="v">${esc(reg.agentStatus ?? '')}</span></div>
      <div class="row"><span class="k">Registered</span><span class="v">${esc(reg.registeredAt ? formatTime(reg.registeredAt) : '')}</span></div>
      <div class="row"><span class="k">Agent URI</span><span class="v">${reg.agentUri === null ? 'None set on chain' : esc(reg.agentUri)}</span></div>
    </div>
    <p class="small">${txLink(record.registerTx, 'Registration transaction')}</p>`;
  } else {
    registryHtml = `<p>The registry entry could not be read live: ${esc(result.registry.error ?? 'unknown error')}</p>`;
  }

  // Role and fingerprint metadata.
  let metadataHtml: string;
  const meta = result.metadata;
  if (meta.status === 'failed') {
    metadataHtml = `<p>The live metadata does not match the on chain record: ${esc(meta.error ?? 'unknown error')}</p>
    <p class="small">Live fingerprint <span class="mono">${esc(meta.fingerprint ?? '')}</span>. Record fingerprint <span class="mono">${esc(record.fingerprint)}</span>.</p>`;
  } else {
    const sourceNote =
      meta.status === 'record'
        ? `<p class="small">These values are from the on chain record, not a live fetch. ${esc(meta.error ?? '')}</p>`
        : '';
    metadataHtml = `${sourceNote}<div class="kv">
      <div class="row"><span class="k">Role</span><span class="v">${esc(meta.role ?? '')}</span></div>
      <div class="row"><span class="k">Passport</span><span class="v mono">${esc(record.passportId)}</span></div>
      <div class="row"><span class="k">Fingerprint</span><span class="v mono">${esc(shortFp(meta.fingerprint ?? ''))}</span></div>
    </div>
    <p class="small">Fingerprint <span class="mono">${esc(meta.fingerprint ?? '')}</span></p>
    <p class="small">Role link ${meta.roleTx ? txLink(meta.roleTx, shortTx(meta.roleTx)) : 'unknown'} · Fingerprint link ${meta.fingerprintTx ? txLink(meta.fingerprintTx, shortTx(meta.fingerprintTx)) : 'unknown'}</p>`;
  }

  // Agent Card badge check.
  let badgeHtml: string;
  if (result.badge.status === 'live') {
    const bdg = result.badge;
    const issues =
      bdg.issues.length > 0
        ? `<ul>${bdg.issues.map((issue) => `<li><code>${esc(issue.field)}</code>: ${esc(plainIssueMessage(issue.message))}</li>`).join('')}</ul>`
        : '<p class="small">No issues reported.</p>';
    const checkLink =
      bdg.checkUrl === null
        ? ''
        : `<p class="small">Badge check: <a href="${esc(bdg.checkUrl)}" target="_blank" rel="noreferrer">Badge check endpoint</a></p>`;
    const rawBlock =
      bdg.raw === null
        ? ''
        : `<details><summary>Raw badge check response</summary><pre class="mono" style="white-space: pre-wrap; word-break: break-all;">${esc(bdg.raw)}</pre></details>`;
    badgeHtml = `<div class="kv">
      <div class="row"><span class="k">Badge valid</span><span class="v mono">${esc(String(bdg.badgeValid))}</span></div>
      <div class="row"><span class="k">Agent URI</span><span class="v">${bdg.agentUri === null ? 'None set on chain' : esc(bdg.agentUri)}</span></div>
      <div class="row"><span class="k">On chain owner</span><span class="v mono">${esc(bdg.owner ?? '')}</span></div>
      <div class="row"><span class="k">On chain status</span><span class="v">${esc(bdg.agentStatus ?? '')}</span></div>
    </div>
    ${issues}
    ${checkLink}
    ${rawBlock}
    ${badgeCardLine(record.badge, bdg.badgeValid, bdg.agentUri)}`;
  } else {
    const checkLink =
      result.badge.checkUrl === null
        ? ''
        : `<p class="small">Badge check: <a href="${esc(result.badge.checkUrl)}" target="_blank" rel="noreferrer">Badge check endpoint</a></p>`;
    badgeHtml = `<p>The badge check could not be read live: ${esc(result.badge.error ?? 'unknown error')}</p>
    ${checkLink}
    <p class="small">Badge ${esc(record.badge)} · No badge valid value is shown, because none was read.</p>`;
  }

  // RegisterData anchor.
  let anchorHtml: string;
  if (result.anchor.status === 'live') {
    const anc = result.anchor;
    const payloadLine =
      anc.payloadFingerprint !== null
        ? `<p class="small">Anchor payload names passport ${esc(anc.payloadPassportId ?? '')} and the fingerprint matches the metadata above.</p>`
        : '';
    anchorHtml = `<div class="kv">
      <div class="row"><span class="k">Status</span><span class="v">${esc(anc.txStatus ?? '')}</span></div>
      <div class="row"><span class="k">Outcome</span><span class="v">${esc(anc.outcome ?? '')}</span></div>
      <div class="row"><span class="k">Block</span><span class="v mono">${esc(anc.blockHash ? shortTx(anc.blockHash) : '')}</span></div>
      <div class="row"><span class="k">Sender</span><span class="v mono">${esc(anc.sender ?? '')}</span></div>
      <div class="row"><span class="k">Fee</span><span class="v">${anc.costMicroCcd === null ? '' : esc(formatCcd(anc.costMicroCcd))}</span></div>
    </div>
    ${payloadLine}
    <p class="small">${txLink(record.anchorTx, 'RegisterData transaction')} · Sent by the facilitator account, not the human wallet</p>`;
  } else {
    anchorHtml = `<p>The anchor transaction could not be read live: ${esc(result.anchor.error ?? 'unknown error')}</p>
    <p class="small">${txLink(record.anchorTx, 'RegisterData transaction')} · Record fee ${esc(record.anchorFeeCcd)} CCD</p>`;
  }

  return `<div class="agent-card">
    <h3>${esc(record.name)}</h3>
    <p class="small">Token ${record.tokenId} · Passport ${esc(record.passportId)} · Badge ${esc(record.badge)}</p>
    ${parentLine}
    <h4>Registry entry ${checkBadge(result.registry.status)}</h4>
    ${registryHtml}
    <h4>Role and fingerprint metadata ${checkBadge(meta.status)}</h4>
    ${metadataHtml}
    <h4>Agent Card badge check ${checkBadge(result.badge.status)}</h4>
    ${badgeHtml}
    <h4>RegisterData anchor ${checkBadge(result.anchor.status)}</h4>
    ${anchorHtml}
  </div>`;
}

/** One payment card: the live merchant payment or the x402 settlement. */
export function evidencePaymentCardHtml(payment: EvidencePayment): string {
  if (payment.status === 'failed') {
    return `<div class="agent-card">
    <h3>${esc(payment.label)}</h3>
    <div class="meta">${checkBadge('failed')}</div>
    <p>${esc(payment.note)}</p>
    <p>The payment transaction could not be read live: ${esc(payment.error ?? 'unknown error')}</p>
    <p class="small">${txLink(payment.txHash, 'Transaction on CCDScan')}</p>
  </div>`;
  }
  const sponsorRow =
    payment.sponsor === null
      ? ''
      : `<div class="row"><span class="k">Sponsor</span><span class="v mono">${esc(payment.sponsor)}</span></div>
      <div class="row"><span class="k">Sponsor gas</span><span class="v">${payment.sponsorCostMicroCcd === null ? '' : esc(formatCcd(payment.sponsorCostMicroCcd))}</span></div>`;
  return `<div class="agent-card">
    <h3>${esc(payment.label)}</h3>
    <div class="meta">${checkBadge('live')}</div>
    <p>${esc(payment.note)}</p>
    <div class="kv">
      <div class="row"><span class="k">Amount</span><span class="v">${payment.amountMicroCcd === null ? '' : esc(formatCcd(payment.amountMicroCcd))}</span></div>
      <div class="row"><span class="k">Status</span><span class="v">${esc(payment.txStatus ?? '')}</span></div>
      <div class="row"><span class="k">Outcome</span><span class="v">${esc(payment.outcome ?? '')}</span></div>
      <div class="row"><span class="k">Sender</span><span class="v mono">${esc(payment.sender ?? '')}</span></div>
      ${sponsorRow}
      <div class="row"><span class="k">Payee</span><span class="v mono">${esc(payment.to ?? '')}</span></div>
      <div class="row"><span class="k">Block</span><span class="v mono">${esc(payment.blockHash ? shortTx(payment.blockHash) : '')}</span></div>
    </div>
    <p class="small">${txLink(payment.txHash, 'Transaction on CCDScan')}</p>
  </div>`;
}

/** One contract wallet card: the live contract state against the recorded proof state. */
export function evidenceContractWalletHtml(result: EvidenceContractWallet): string {
  const contractLink = `https://testnet.ccdscan.io/contracts?dcount=1&dentity=contract&dcontractAddressIndex=${CONTRACT_WALLET_INDEX}&dcontractAddressSubIndex=${CONTRACT_WALLET_SUBINDEX}`;
  const recordLinks = `<p class="small">Full record, with every transaction, in <a href="https://github.com/Isaiah-54/rootline-/blob/main/docs/on-chain-evidence.md" target="_blank" rel="noreferrer">the on chain evidence document</a> and <a href="https://github.com/Isaiah-54/rootline-/blob/main/docs/contract-wallet-test-branch.json" target="_blank" rel="noreferrer">the machine readable proof record</a>.</p>`;
  if (result.status === 'failed') {
    return `<div class="agent-card">
    <h3>Contract wallet</h3>
    <div class="meta">${checkBadge('failed')}</div>
    <p>The contract state could not be read live, or it does not match the recorded proof state: ${esc(result.error ?? 'unknown error')}</p>
    <p class="small">Expected from the proof on 6 Dec 2026, the merchant purchase and the revocation demonstration on 7 Dec 2026: contract ${CONTRACT_WALLET_INDEX}, ${CONTRACT_WALLET_SUBINDEX}, test agent token ${esc(CONTRACT_WALLET_TEST_AGENT_TOKEN_ID)}, budget ${CONTRACT_WALLET_EXPECTED.totalCcd} CCD, spent ${CONTRACT_WALLET_EXPECTED.spentCcd} CCD, ${CONTRACT_WALLET_EXPECTED.remainingCcd} CCD left, revoked, balance ${CONTRACT_WALLET_EXPECTED.balanceCcd} CCD. No contract state is shown as live, because none was read.</p>
    ${recordLinks}
  </div>`;
  }
  return `<div class="agent-card">
    <h3>Contract wallet</h3>
    <div class="meta">${checkBadge('live')}</div>
    <p>19 of 19 tests passed on chain on 6 Dec 2026. On 7 Dec 2026 a merchant purchase settled through the contract wallet end to end for exactly 1 CCD. Later that day the revocation demonstration ran in one flow: a child agent bought for 1 CCD through the contract, the parent authority was revoked, and the next purchase was denied twice over. The contract rejected a pre signed authorisation on chain, and the verifier denied the chain with REVOKED_ANCESTOR and refused to sign again. No funds moved on either denied attempt. The state below was read live just now and matches the recorded state.</p>
    <div class="kv">
      <div class="row"><span class="k">Contract</span><span class="v"><a href="${contractLink}" target="_blank" rel="noreferrer">${result.contractIndex}, ${result.contractSubindex}</a></span></div>
      <div class="row"><span class="k">Module</span><span class="v mono">${esc(shortTx(CONTRACT_WALLET_MODULE_REF))}</span></div>
      <div class="row"><span class="k">Test agent</span><span class="v">Token ${esc(CONTRACT_WALLET_TEST_AGENT_TOKEN_ID)}</span></div>
      <div class="row"><span class="k">Budget</span><span class="v">${esc(result.totalCcd ?? '')} CCD</span></div>
      <div class="row"><span class="k">Spent</span><span class="v">${esc(result.spentCcd ?? '')} CCD</span></div>
      <div class="row"><span class="k">Remaining</span><span class="v">${esc(result.remainingCcd ?? '')} CCD</span></div>
      <div class="row"><span class="k">Revoked</span><span class="v">${result.revoked === null ? '' : String(result.revoked)}</span></div>
      <div class="row"><span class="k">Balance</span><span class="v">${esc(result.balanceCcd ?? '')} CCD</span></div>
      <div class="row"><span class="k">Paused</span><span class="v">${result.paused === null ? '' : String(result.paused)}</span></div>
      <div class="row"><span class="k">Verifier key</span><span class="v mono">${esc((result.verifierPublicKey ?? '').slice(0, 16))}…</span></div>
    </div>
    <p class="small">${txLink(CONTRACT_WALLET_DEPLOY_TX, 'Deploy transaction')}</p>
    ${recordLinks}
  </div>`;
}

/**
 * Summary line over all checks: four checks per agent plus the two
 * payments, plus the contract wallet check and the root identity
 * credential check when they are passed in.
 * A check is live when it was read just now, failed when the live
 * read did not answer or did not match the record, and record when
 * the metadata row fell back to the on chain record.
 */
export function evidenceSummaryHtml(
  agentResults: EvidenceAgentResult[],
  payments: EvidencePayment[],
  checkedAt: string,
  contractWallet?: EvidenceContractWallet | null,
  identity?: IdentityStatusParse | null,
): string {
  let live = 0;
  let failed = 0;
  let record = 0;
  for (const result of agentResults) {
    for (const status of [
      result.registry.status,
      result.metadata.status,
      result.badge.status,
      result.anchor.status,
    ]) {
      if (status === 'live') live += 1;
      else if (status === 'failed') failed += 1;
      else record += 1;
    }
  }
  for (const payment of payments) {
    if (payment.status === 'live') live += 1;
    else failed += 1;
  }
  if (contractWallet !== undefined && contractWallet !== null) {
    if (contractWallet.status === 'live') live += 1;
    else failed += 1;
  }
  if (identity !== undefined && identity !== null) {
    if (identity.ok) live += 1;
    else failed += 1;
  }
  const total = live + failed + record;
  const tail =
    failed > 0
      ? ' Failed checks show the reason below. No check falls back to a snapshot or to mock data.'
      : ' No check falls back to a snapshot or to mock data.';
  return `Checked at ${esc(formatTime(checkedAt))}. ${live} of ${total} checks read live, ${failed} failed, ${record} shown from the on chain record.${tail}`;
}
