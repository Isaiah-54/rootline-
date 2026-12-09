/**
 * ROOTLINE product frontend.
 *
 * Uses the real ROOTLINE engine: issuePassport, checkAttenuation,
 * verifyChain, buildGraph and simulateRevocation from src/. The demo
 * chain is built in this browser with fresh keys and in memory anchors,
 * so it is a mock chain, and the UI says so everywhere. Live testnet
 * state (tokens, balances, the x402 payment) is read from the public
 * Concordium indexer and wallet proxy, with a build time snapshot as
 * fallback when the network does not answer.
 */
import nacl from 'tweetnacl';
import { issuePassport, signBody } from '../passport/issue.js';
import { fingerprint, passportId } from '../passport/canonical.js';
import { checkAttenuation } from '../engine/attenuation.js';
import { evaluateBranchCaps } from '../spend-ledger/branch-cap.js';
import { verifyChain, type ChainFacts } from '../engine/verify.js';
import { signRevocationAuthorization } from '../verifier/revoke-auth.js';
import { revokeDelegationCore, type RevocationRegistryClient } from '../verifier/revoke.js';
import { buildGraph, simulateRevocation, type GraphNode } from '../graph/simulator.js';
import {
  CCDSCAN_TX,
  badge,
  esc,
  formatCcd,
  formatTime,
  liveAgentsSectionHtml,
  liveAnchorSummaryHtml,
  livePaymentHtml,
  liveTokenCard,
  shortFp,
  tokenIdHex,
  type LiveAnchor,
  type LiveState,
  type LiveToken,
} from './live-agents.js';
import {
  FACILITATOR_ADDRESS,
  KNOWN_ANCHORS,
  MERCHANT_PAY_URL,
  PUBLIC_VERIFIER_URL,
  ROOT_ACCOUNT_KEY,
  RUN_STATE_KEY,
  ROOT_PRINCIPAL,
  SPEND_STATUS_URL,
  CONTRACT_SPEND_STATUS_URL,
  CONTRACT_WALLET_RECORD_URL,
  IDENTITY_CHALLENGE_URL,
  IDENTITY_STATUS_URL,
  IDENTITY_VERIFY_URL,
  liveFactsFor,
  liveMerchantChains,
  liveNameFor,
  parsePublicPassports,
  parseSavedLiveChain,
  passportsWithTokenNumbers,
  verifySavedLiveChain,
  type SavedChainLoad,
  type SavedLiveChain,
} from './live-chain.js';
import {
  CONTRACT_WALLET_EXPECTED,
  CONTRACT_WALLET_INDEX,
  CONTRACT_WALLET_SUBINDEX,
  CONTRACT_WALLET_TEST_AGENT_TOKEN_ID,
  CONTRACT_WALLET_VERIFIER_PUBLIC_KEY,
  EVIDENCE_AGENTS,
  EVIDENCE_MCP_URL,
  MERCHANT_PAYMENT_TX,
  evidenceAgentCardHtml,
  evidenceCardNoteHtml,
  evidenceContractWalletHtml,
  evidencePaymentCardHtml,
  evidenceSummaryHtml,
  metadataFromHistory,
  parseBadgeCheckResponse,
  parseRegistryResponse,
  parseSubmissionStatus,
  type EvidenceAgentRecord,
  type EvidenceAgentResult,
  type EvidenceContractWallet,
  type EvidencePayment,
} from './evidence.js';
import {
  EXTENSION_ABSENT_MESSAGE,
  IDENTITY_WALLET_CONNECT_CHAINS,
  IDENTITY_WALLET_CONNECT_EVENTS,
  IDENTITY_WALLET_CONNECT_METHODS,
  WALLET_CONNECT_RELAY_URLS,
  browserExtensionProvider,
  classifyWalletConnectFailure,
  extensionAccountFromResult,
  extensionFailureMessage,
  connectionLogTime,
  evidenceIdentityHtml,
  formatCountdown,
  identityStatusHtml,
  identityVerifyResultHtml,
  isRelaySocketFailure,
  pairingUriPrefix,
  parseIdentityStatus,
  presentationFromWalletResult,
  relayHost,
  walletConnectFailureMessage,
  walletDeepLink,
  walletDeepLinkBackup,
  withConnectTimeout,
  type BrowserExtensionWalletProvider,
  type IdentityStatusParse,
} from './identity.js';
import qrcodeGenerator from './vendor/qrcode-generator.cjs';
import type {
  Passport,
  Permission,
  TokenAddress,
  VerifyDecision,
} from '../passport/types.js';
import { PERMISSIONS } from '../passport/types.js';

// ---------------------------------------------------------------------------
// Constants: the live chain and the live x402 payment (verified on chain).
// ---------------------------------------------------------------------------

export const REGISTRY_CONTRACT = { index: 12802, subindex: 0 };
export const PAYER_ADDRESS = '31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j';
export const PAYMENT_TX = 'cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910';
export const PAYMENT_BLOCK = '7abafa65094ec27030898e6da2cc24551430c5d3b17cd8f0fa44da98c6a59ba9';
export const INDEXER_URL = 'https://agent-registry-indexer.concordium.com';
export const WALLET_PROXY_URL = 'https://wallet-proxy.testnet.concordium.com';

/**
 * RegisterData anchor state, verified live on 2026-12-03 (procurement),
 * 2026-12-04 (research and price comparison) and 2026-12-04 (the
 * Research child, token 1754); see docs/anchor-results-20261203.json,
 * docs/anchor-results-20261204.json and app/live-state.json. The
 * indexer does not carry RegisterData transactions, so the live fetch
 * cannot derive anchors and uses these verified facts instead. The
 * fingerprint metadata entry and the RegisterData anchor are different
 * proofs: all four agents have both. All four anchors were sent by
 * the facilitator account, not by the human root wallet, because the
 * wallet cannot send the registerData transaction type over WalletConnect.
 */

export const ANCHOR_PROVENANCE =
  'All four anchors were sent by the facilitator account, not by the human root wallet, because the wallet cannot send the RegisterData transaction type over WalletConnect. Each anchor proves its fingerprint is on chain in a finalised transaction. It does not prove the human root sent it.';

export const DEMO_EXPIRY = '2027-12-09T23:59:00Z';

export const AGENTS = [
  { tokenId: 1703, role: 'procurement', name: 'Procurement agent' },
  { tokenId: 1704, role: 'research', name: 'Research agent' },
  { tokenId: 1705, role: 'price comparison', name: 'Price comparison agent' },
  { tokenId: 1754, role: 'research', name: 'Research child agent' },
] as const;

export const ROLE_PERMITTED: Record<string, Permission[]> = {
  procurement: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'MAKE_PURCHASE', 'CREATE_SUBAGENTS'],
  research: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'CREATE_SUBAGENTS'],
  'price comparison': ['READ_DATA', 'QUERY_PRICE_API'],
};

export const ROLE_PROHIBITED: Record<string, Permission[]> = {
  procurement: [],
  research: [],
  'price comparison': ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
};

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

// ---------------------------------------------------------------------------
// Demo chain: fresh keys, real issuePassport, in memory anchors.
// This is a mock chain. The UI labels it as one everywhere.
// ---------------------------------------------------------------------------

export interface DemoKeys {
  human: nacl.SignKeyPair;
  procurement: nacl.SignKeyPair;
  research: nacl.SignKeyPair;
  price: nacl.SignKeyPair;
}

export interface DemoChain {
  keys: DemoKeys;
  root: Passport;
  research: Passport;
  price: Passport;
  all: Passport[];
  /** Fingerprints treated as anchored (in memory). */
  anchors: Set<string>;
  /** Fingerprints treated as revoked (in memory). */
  revocations: Map<string, { revokedBy: string; revokedAt: string }>;
  /** Display name per token id (child agents added by delegation). */
  names: Map<string, string>;
}

export function makeDemoChain(): DemoChain {
  const keys: DemoKeys = {
    human: nacl.sign.keyPair(),
    procurement: nacl.sign.keyPair(),
    research: nacl.sign.keyPair(),
    price: nacl.sign.keyPair(),
  };
  const issuedAt = new Date().toISOString();
  const contract = REGISTRY_CONTRACT;
  const root = issuePassport(
    {
      agent: { registryContract: contract, tokenId: tokenIdHex(1703) },
      agentPublicKey: hex(keys.procurement.publicKey),
      parent: null,
      rootPrincipal: ROOT_PRINCIPAL,
      grantedBy: { kind: 'human', account: ROOT_PRINCIPAL },
      permitted: [...ROLE_PERMITTED.procurement],
      prohibited: [],
      expiry: DEMO_EXPIRY,
      issuedAt,
    },
    keys.human.secretKey,
  );
  const research = issuePassport(
    {
      agent: { registryContract: contract, tokenId: tokenIdHex(1704) },
      agentPublicKey: hex(keys.research.publicKey),
      parent: root,
      rootPrincipal: ROOT_PRINCIPAL,
      grantedBy: { kind: 'agent', tokenId: tokenIdHex(1703) },
      permitted: [...ROLE_PERMITTED.research],
      prohibited: [],
      expiry: DEMO_EXPIRY,
      issuedAt,
    },
    keys.procurement.secretKey,
  );
  const price = issuePassport(
    {
      agent: { registryContract: contract, tokenId: tokenIdHex(1705) },
      agentPublicKey: hex(keys.price.publicKey),
      parent: research,
      rootPrincipal: ROOT_PRINCIPAL,
      grantedBy: { kind: 'agent', tokenId: tokenIdHex(1704) },
      permitted: [...ROLE_PERMITTED['price comparison']],
      prohibited: [...ROLE_PROHIBITED['price comparison']],
      expiry: DEMO_EXPIRY,
      issuedAt,
      constraints: { maxSpendCcd: 0 },
    },
    keys.research.secretKey,
  );
  const all = [root, research, price];
  return {
    keys,
    root,
    research,
    price,
    all,
    anchors: new Set(all.map((p) => p.fingerprint)),
    revocations: new Map(),
    names: new Map([
      [tokenIdHex(1703), 'Procurement agent'],
      [tokenIdHex(1704), 'Research agent'],
      [tokenIdHex(1705), 'Price comparison agent'],
    ]),
  };
}

/** Build chain facts for verifyChain from a demo chain and a leaf passport. */
export function factsFor(
  chain: DemoChain,
  leaf: Passport,
  options?: { revokeRoot?: boolean; stale?: boolean },
): ChainFacts {
  const ordered: Passport[] = [leaf];
  const seen = new Set<string>([leaf.fingerprint]);
  let current = leaf;
  while (current.parentPassportHash !== null) {
    const parent = chain.all.find((p) => p.fingerprint === current.parentPassportHash);
    if (!parent || seen.has(parent.fingerprint)) break;
    seen.add(parent.fingerprint);
    ordered.push(parent);
    current = parent;
  }
  const revocations = new Map(chain.revocations);
  if (options?.revokeRoot) {
    revocations.set(chain.root.fingerprint, {
      revokedBy: ROOT_PRINCIPAL,
      revokedAt: new Date().toISOString(),
    });
  }
  const asOf = options?.stale
    ? new Date(Date.now() - 3600 * 1000).toISOString()
    : new Date().toISOString();
  return {
    chain: ordered,
    anchors: new Map(ordered.map((p) => [p.fingerprint, chain.anchors.has(p.fingerprint)])),
    revocations,
    registryStatus: new Map(ordered.map((p) => [p.agent.tokenId, 'active' as const])),
    rootAccountKeys: [hex(chain.keys.human.publicKey)],
    revocationDataAsOf: asOf,
  };
}

/** Name for a demo chain passport (falls back to the token id). */
export function nameFor(chain: DemoChain, passport: Passport): string {
  return chain.names.get(passport.agent.tokenId) ?? `Agent ${passport.agent.tokenId}`;
}

/** Extract the reason code from an issuePassport attenuation error. */
export function reasonFromError(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  const match = /attenuation failed:\s*([A-Z_]+)/.exec(message);
  if (match) return match[1];
  return message;
}

// ---------------------------------------------------------------------------
// Live testnet state: indexer + wallet proxy, snapshot fallback.
// Types and rendering live in ./live-agents.ts (pure, unit testable).
// ---------------------------------------------------------------------------

async function fetchJson(url: string, timeoutMs = 12000): Promise<unknown> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: controller.signal });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (await res.json()) as unknown;
  } finally {
    clearTimeout(timer);
  }
}

async function loadSnapshot(): Promise<LiveState | null> {
  try {
    const data = (await fetchJson('./live-state.json', 8000)) as LiveState;
    return { ...data, live: false };
  } catch {
    return null;
  }
}

async function loadLive(): Promise<LiveState | null> {
  try {
    const tokenResults = await Promise.all(
      AGENTS.map(async (agent) => {
        const data = (await fetchJson(
          `${INDEXER_URL}/agents/${agent.tokenId}?network=testnet`,
        )) as {
          agent?: {
            status?: string;
            owner_account?: string;
            registered_at?: string;
          };
          metadata?: Record<string, { value_text?: string }>;
        };
        const history = (await fetchJson(
          `${INDEXER_URL}/agents/${agent.tokenId}/history?network=testnet`,
        )) as {
          events?: {
            event_name?: string;
            tx_hash?: string;
            payload?: { raw_hex?: string };
          }[];
        };
        let roleLinked = false;
        let fingerprintLinked = false;
        let fingerprint: string | null = null;
        let fingerprintTx: string | null = null;
        let registerTx = '';
        for (const event of history.events ?? []) {
          const raw = event.payload?.raw_hex ?? '';
          if (event.event_name === 'Registered' && event.tx_hash) registerTx = event.tx_hash;
          if (event.event_name !== 'MetadataSet') continue;
          const decoded = decodeMetadata(raw);
          if (!decoded) continue;
          if (decoded.key === 'rootline-role') roleLinked = true;
          if (decoded.key === 'rootline-passport-fingerprint') {
            fingerprintLinked = true;
            fingerprint = decoded.value;
            fingerprintTx = event.tx_hash ?? null;
          }
        }
        return {
          tokenId: agent.tokenId,
          role: agent.role,
          name: agent.name,
          status: data.agent?.status ?? 'unknown',
          owner: data.agent?.owner_account ?? ROOT_PRINCIPAL,
          registeredAt: data.agent?.registered_at ?? '',
          registerTx,
          roleLinked,
          fingerprintLinked,
          fingerprint,
          fingerprintTx,
        } as LiveToken;
      }),
    );
    const balanceOf = async (address: string): Promise<string> => {
      const data = (await fetchJson(`${WALLET_PROXY_URL}/v0/accBalance/${address}`)) as {
        currentBalance?: { accountAmount?: string };
      };
      return data.currentBalance?.accountAmount ?? '0';
    };
    const [facilitator, payer, human] = await Promise.all([
      balanceOf(FACILITATOR_ADDRESS),
      balanceOf(PAYER_ADDRESS),
      balanceOf(ROOT_PRINCIPAL),
    ]);
    const payment = (await fetchJson(
      `${WALLET_PROXY_URL}/v0/submissionStatus/${PAYMENT_TX}`,
    )) as {
      status?: string;
      outcome?: string;
      sender?: string;
      sponsor?: { sponsor?: string; cost?: string };
      to?: string;
      amount?: string;
      blockHashes?: string[];
    };
    return {
      generatedAt: new Date().toISOString(),
      tokens: tokenResults,
      anchors: KNOWN_ANCHORS,
      anchorProvenance: ANCHOR_PROVENANCE,
      balances: { facilitator, payer, human },
      payment: {
        txHash: PAYMENT_TX,
        block: payment.blockHashes?.[0] ?? PAYMENT_BLOCK,
        status: payment.status ?? 'unknown',
        outcome: payment.outcome ?? 'unknown',
        sender: payment.sender ?? PAYER_ADDRESS,
        sponsor: payment.sponsor?.sponsor ?? FACILITATOR_ADDRESS,
        sponsorCost: payment.sponsor?.cost ?? '0',
        to: payment.to ?? ROOT_PRINCIPAL,
        amount: payment.amount ?? '1000000',
      },
      live: true,
    };
  } catch {
    return null;
  }
}

/** Decode a CIS-8004 setMetadata payload: key then value, each u32 LE length prefixed. */
export function decodeMetadata(rawHex: string): { key: string; value: string } | null {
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

// ---------------------------------------------------------------------------
// UI helpers
// ---------------------------------------------------------------------------

function el<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing element #${id}`);
  return node as T;
}

function permissionChips(list: readonly string[]): string {
  if (list.length === 0) return '<p class="small">None listed</p>';
  return `<p>${list.map((item) => `<code>${esc(item)}</code>`).join(' ')}</p>`;
}

// ---------------------------------------------------------------------------
// App state
// ---------------------------------------------------------------------------

/**
 * The demo chain is shared across the six pages in one browser tab via
 * sessionStorage, so a passport issued on the Delegation page appears in
 * the authority graph and in verification when the user navigates there.
 * The keys are throwaway demo keys, held in memory before; sessionStorage
 * is same origin and cleared when the tab closes. A bad or missing stored
 * chain falls back to a fresh one.
 */
const CHAIN_STORAGE_KEY = 'rootline-demo-chain';

interface StoredChain {
  version: 1;
  keys: { human: string; procurement: string; research: string; price: string };
  passports: Passport[];
  anchors: string[];
  revocations: [string, { revokedBy: string; revokedAt: string }][];
  names: [string, string][];
}

function serializeChain(chain: DemoChain): StoredChain {
  return {
    version: 1,
    keys: {
      human: hex(chain.keys.human.secretKey),
      procurement: hex(chain.keys.procurement.secretKey),
      research: hex(chain.keys.research.secretKey),
      price: hex(chain.keys.price.secretKey),
    },
    passports: chain.all,
    anchors: [...chain.anchors],
    revocations: [...chain.revocations.entries()],
    names: [...chain.names.entries()],
  };
}

function saveDemoChain(chain: DemoChain): void {
  try {
    sessionStorage.setItem(CHAIN_STORAGE_KEY, JSON.stringify(serializeChain(chain)));
  } catch {
    // Storage unavailable (private mode, blocked). The chain still works
    // on this page; it just does not carry over to the next page.
  }
}

function loadDemoChain(): DemoChain {
  try {
    const raw = sessionStorage.getItem(CHAIN_STORAGE_KEY);
    if (raw) {
      const stored = JSON.parse(raw) as StoredChain;
      const hexKey = (value: unknown): Uint8Array | null => {
        if (typeof value !== 'string' || !/^[0-9a-f]{128}$/.test(value)) return null;
        return new Uint8Array(Buffer.from(value, 'hex'));
      };
      const humanSec = hexKey(stored.keys?.human);
      const procSec = hexKey(stored.keys?.procurement);
      const researchSec = hexKey(stored.keys?.research);
      const priceSec = hexKey(stored.keys?.price);
      if (
        stored.version === 1 &&
        Array.isArray(stored.passports) &&
        stored.passports.length >= 3 &&
        humanSec &&
        procSec &&
        researchSec &&
        priceSec
      ) {
        const keys: DemoKeys = {
          human: nacl.sign.keyPair.fromSecretKey(humanSec),
          procurement: nacl.sign.keyPair.fromSecretKey(procSec),
          research: nacl.sign.keyPair.fromSecretKey(researchSec),
          price: nacl.sign.keyPair.fromSecretKey(priceSec),
        };
        return {
          keys,
          root: stored.passports[0],
          research: stored.passports[1],
          price: stored.passports[2],
          all: stored.passports,
          anchors: new Set(stored.anchors ?? []),
          revocations: new Map(stored.revocations ?? []),
          names: new Map(stored.names ?? []),
        };
      }
    }
  } catch {
    // Corrupt or unreadable stored chain. Fall through to a fresh one.
  }
  return makeDemoChain();
}

const chain = loadDemoChain();
saveDemoChain(chain);
let liveState: LiveState | null = null;
let selectedGraphFp: string | null = null;

// ---------------------------------------------------------------------------
// Dashboard (live testnet state)
// ---------------------------------------------------------------------------

function renderDashboard(): void {
  // No-op on pages without a dashboard (the same bundle runs every page).
  if (!document.getElementById('agentCards')) return;
  const dot = el<HTMLElement>('liveDot');
  const label = el<HTMLElement>('liveLabel');
  const updated = el<HTMLElement>('liveUpdated');
  const rootKv = el<HTMLElement>('rootKv');
  const cards = el<HTMLElement>('agentCards');
  const anchorText = el<HTMLElement>('anchorText');
  const paymentLine = document.getElementById('livePaymentLine');

  if (!liveState) {
    dot.classList.add('off');
    label.textContent = 'Live testnet state could not be read';
    updated.textContent = 'The indexer and wallet proxy did not answer, and no snapshot was found. Try reloading the page.';
    rootKv.innerHTML = '';
    cards.innerHTML = '';
    anchorText.textContent = 'Anchor state could not be read. No anchor is shown as done.';
    if (paymentLine) paymentLine.textContent = 'Payment state could not be read.';
    return;
  }

  dot.classList.toggle('off', !liveState.live);
  label.textContent = liveState.live
    ? 'Live on Concordium testnet'
    : 'Snapshot (live fetch did not answer)';
  updated.textContent = liveState.live
    ? `Read live from testnet at ${formatTime(liveState.generatedAt)}.`
    : `Snapshot from ${formatTime(liveState.generatedAt)}. The live fetch did not answer, so these are the last verified values.`;

  // RegisterData anchors. The fingerprint metadata entry and the anchor
  // are different proofs and are shown separately: metadata in the agent
  // cards below, anchors here. A pending anchor is shown as pending,
  // never as done.
  anchorText.innerHTML = liveAnchorSummaryHtml(liveState);

  rootKv.innerHTML = `
    <div class="row"><span class="k">Human root</span><span class="v mono">${esc(ROOT_PRINCIPAL)}</span></div>
    <div class="row"><span class="k">Registry contract</span><span class="v mono">12802 subindex 0</span></div>
    <div class="row"><span class="k">Human wallet balance</span><span class="v">${esc(formatCcd(liveState.balances.human))}</span></div>
    <div class="row"><span class="k">Facilitator balance</span><span class="v">${esc(formatCcd(liveState.balances.facilitator))}</span></div>
    <div class="row"><span class="k">Payer balance</span><span class="v">${esc(formatCcd(liveState.balances.payer))}</span></div>`;

  cards.innerHTML = liveState.tokens
    .map((token) => liveTokenCard(token, liveState?.anchors ?? []))
    .join('');

  if (paymentLine) paymentLine.innerHTML = livePaymentHtml(liveState);
}

async function refreshLiveState(): Promise<void> {
  const live = await loadLive();
  liveState = live ?? (await loadSnapshot());
  renderDashboard();
  renderLiveAgents();
  renderX402();
}

/**
 * Live chain status for the Dashboard "What is live"
 * panel: the saved live run in this browser, the public passports on
 * this site, the demo chain, or a failed saved chain. The bridged
 * pages all resolve the same chain, so this line states what they run
 * against. No-op on pages without a #chainStatusLine.
 */
async function renderChainStatus(): Promise<void> {
  const line = document.getElementById('chainStatusLine');
  if (line === null) return;
  const source = await ensurePageChain();
  const tokens = source.passports
    .map((p) => source.tokenNumberFor(p))
    .filter((n): n is number => n !== null)
    .join(', ');
  if (source.mode === 'live') {
    line.innerHTML = `${badge('LIVE', 'ok')} Live chain in this browser: the pages run against the saved live run on Concordium testnet (tokens ${tokens}).`;
  } else if (source.mode === 'public') {
    line.innerHTML = `${badge('LIVE (public passports)', 'ok')} Live chain from public passports on this site: the pages run against the real registered agents, each fingerprint verified against the chain just now (tokens ${tokens}).`;
  } else if (source.mode === 'failed') {
    line.innerHTML = `${badge('FAILED', 'bad')} ${esc(source.failure ?? 'The saved live chain could not be used.')}`;
  } else {
    line.innerHTML = `${badge('MOCK', 'info')} Mock chain in this browser: the pages run the demo chain.${source.note ? ` ${esc(source.note)}` : ''}`;
  }
}

/**
 * Live testnet agents on the Authority graph page: the same live
 * record as the Dashboard, beside the mock demo tree. No-op on pages
 * without a #liveAgents container.
 */
function renderLiveAgents(): void {
  const container = document.getElementById('liveAgents');
  if (!container) return;
  if (!liveState) {
    container.innerHTML =
      '<p>Live testnet state could not be read. The indexer and wallet proxy did not answer, and no snapshot was found. Try reloading the page.</p>';
    return;
  }
  container.innerHTML = liveAgentsSectionHtml(liveState);
}

// ---------------------------------------------------------------------------
// Authority graph + blast radius
// ---------------------------------------------------------------------------

/** Mode line, badge and live record copy for the Authority graph page. */
function renderGraphMode(source: PageChainSource): void {
  const badgeEl = document.getElementById('graphModeBadge');
  const line = document.getElementById('graphModeLine');
  const liveIntro = document.getElementById('liveAgentsIntro');
  const tokenList = source.passports
    .map((p) => source.tokenNumberFor(p))
    .filter((n): n is number => n !== null)
    .join(', ');
  if (badgeEl !== null) {
    if (source.mode === 'live') {
      badgeEl.className = 'badge';
      badgeEl.textContent = 'LIVE';
    } else if (source.mode === 'public') {
      badgeEl.className = 'badge';
      badgeEl.textContent = 'LIVE (public passports)';
    } else if (source.mode === 'failed') {
      badgeEl.className = 'badge bad';
      badgeEl.textContent = 'FAILED';
    } else {
      badgeEl.className = 'badge info';
      badgeEl.textContent = 'MOCK';
    }
  }
  if (line !== null) {
    if (source.mode === 'live') {
      line.textContent =
        `Live chain from the saved run in this browser: the tree is the real registered agent tree from the live run on Concordium testnet (tokens ${tokenList}). Tap a node to preview its blast radius.`;
    } else if (source.mode === 'public') {
      line.textContent =
        `Live chain from public passports on this site: the tree is the real registered agent tree (tokens ${tokenList}). Each passport is public and signed, and each fingerprint was verified against the chain just now. Signing new delegations still needs the owner's keys. Tap a node to preview its blast radius.`;
    } else if (source.mode === 'failed') {
      line.textContent = source.failure ?? 'The saved live chain could not be used.';
    } else {
      line.textContent =
        'Demo chain, built in this browser with fresh keys. It mirrors the live agent tree (procurement, research, price comparison) and runs the real graph code.' +
        (source.note ? ` ${source.note}` : '');
    }
  }
  if (liveIntro !== null) {
    if (source.mode === 'live') {
      liveIntro.textContent =
        'These are the real agents registered on Concordium testnet, shown with their real on chain data. The tree above is the live chain from the saved run in this browser. This section is the live record.';
    } else if (source.mode === 'public') {
      liveIntro.textContent =
        'These are the real agents registered on Concordium testnet, shown with their real on chain data. The tree above is the live chain from public passports on this site. This section is the live record.';
    } else if (source.mode === 'failed') {
      liveIntro.textContent =
        'These are the real agents registered on Concordium testnet. The tree above could not be built: the saved live chain in this browser does not verify, so no tree is shown. This section is the live record.';
    } else {
      liveIntro.textContent =
        'These are the four real agents registered on Concordium testnet: the three demo tree agents plus the live child Research agent, token 1754, shown with their real on chain data. The tree above is a mock copy built in this browser. This section is the live record.';
    }
  }
}

function renderGraph(): void {
  // No-op on pages without a graph (the same bundle runs every page).
  if (!document.getElementById('graphTree')) return;
  const tree = el<HTMLElement>('graphTree');
  const source = pageChain();
  renderGraphMode(source);
  if (source.mode === 'failed') {
    tree.innerHTML = `<li>${esc(source.failure ?? 'The saved live chain could not be used.')}</li>`;
    return;
  }
  let graph: GraphNode;
  try {
    graph = buildGraph(source.passports, source.rootFingerprint, {
      revocations: source.revocationFingerprints(),
      now: new Date().toISOString(),
    });
  } catch {
    tree.innerHTML = '<li>No chain found.</li>';
    return;
  }
  const renderNode = (node: GraphNode): string => {
    const passport = node.passport;
    const name = source.nameFor(passport);
    const statusText =
      node.status === 'valid'
        ? 'Valid'
        : node.status === 'expired'
          ? 'Expired'
          : node.status === 'revoked'
            ? 'Revoked'
            : 'Invalidated by ancestor';
    const statusBadge =
      node.status === 'valid'
        ? badge('Valid', 'ok')
        : node.status === 'expired'
          ? badge('Expired', 'warn')
          : badge(statusText, 'bad');
    const children = node.children.map(renderNode).join('');
    const tokenNumber = source.tokenNumberFor(passport);
    const tokenLabel = tokenNumber !== null ? `Token ${tokenNumber}` : `Token ${passport.agent.tokenId}`;
    return `<li>
      <button type="button" class="node${selectedGraphFp === passport.fingerprint ? ' selected' : ''}" data-fp="${esc(passport.fingerprint)}">
        <span class="name">${esc(name)}</span>
        <span class="sub">${esc(tokenLabel)} · Depth ${passport.depth} of 3 · Passport ${esc(passport.passportId)}</span>
        <span class="tags">${statusBadge}<span class="badge info">${passport.permitted.length} permitted</span></span>
      </button>
      ${children ? `<ul>${children}</ul>` : ''}
    </li>`;
  };
  tree.innerHTML = renderNode(graph);
  for (const button of Array.from(tree.querySelectorAll<HTMLButtonElement>('.node'))) {
    button.addEventListener('click', () => {
      selectedGraphFp = button.dataset.fp ?? null;
      renderGraph();
      renderBlast();
    });
  }
}

function renderBlast(): void {
  // No-op on pages without a blast panel (the same bundle runs every page).
  if (!document.getElementById('blastPanel')) return;
  const panel = el<HTMLElement>('blastPanel');
  const title = el<HTMLElement>('blastTitle');
  const list = el<HTMLElement>('blastList');
  const source = pageChain();
  if (source.mode === 'failed' || !selectedGraphFp) {
    panel.style.display = 'none';
    return;
  }
  const target = source.passports.find((p) => p.fingerprint === selectedGraphFp);
  if (!target) {
    panel.style.display = 'none';
    return;
  }
  panel.style.display = 'block';
  const affected = simulateRevocation(source.passports, target.fingerprint);
  title.textContent = `If ${source.nameFor(target)} (${target.passportId}) were revoked:`;
  if (affected.length === 0) {
    list.innerHTML = '<p>No descendants. Revoking this passport invalidates nothing below it.</p>';
    return;
  }
  list.innerHTML = `<p>${affected.length} descendant${affected.length === 1 ? '' : 's'} would lose authority:</p>
    <ul>${affected
      .map(
        (entry) =>
          `<li><code>${esc(entry.agentTokenId)}</code> at depth ${entry.depth}: ${esc(entry.reason)}</li>`,
      )
      .join('')}</ul>`;
}

// ---------------------------------------------------------------------------
// Delegation
// ---------------------------------------------------------------------------

async function initDelegation(): Promise<void> {
  const parentSel = el<HTMLSelectElement>('delParent');
  const permittedBox = el<HTMLElement>('delPermitted');
  const prohibitedBox = el<HTMLElement>('delProhibited');
  const result = el<HTMLElement>('delResult');
  const modeLine = document.getElementById('delModeLine');
  const issueNote = document.getElementById('delIssueNote');
  const issueBtn = el<HTMLButtonElement>('delIssueBtn');
  const escalateBtn = el<HTMLButtonElement>('delEscalateBtn');
  const childNameInput = el<HTMLInputElement>('delChildName');
  const childTokenInput = el<HTMLInputElement>('delChildToken');
  const expiryInput = el<HTMLInputElement>('delExpiry');
  const spendInput = el<HTMLInputElement>('delSpend');

  // The chain this page reads: the saved live run in this browser,
  // then the exported public passports on this site, the demo chain
  // otherwise. Issuing a real child needs the parent agent private
  // key, which is never published, so issuing is gated: in live mode
  // this page is a read preview of the real parents, and new children
  // are issued in the live run page, where the saved run holds the
  // key. No key or seed is read or copied here. The demo chain path
  // below signs with the throwaway demo keys held in this tab.
  const source = await ensurePageChain();
  const live = source.mode === 'live' || source.mode === 'public';
  const failed = source.mode === 'failed';
  const issuanceLocked = live || failed;
  const parents: Passport[] = failed
    ? []
    : live
      ? [...source.passports]
      : [chain.root, chain.research];
  const tokenList = source.passports
    .map((p) => source.tokenNumberFor(p))
    .filter((n): n is number => n !== null)
    .join(', ');
  if (modeLine !== null) {
    if (source.mode === 'live') {
      modeLine.innerHTML = `${badge('LIVE', 'ok')} Live chain in this browser: the parents below are the real registered agents from the saved live run (tokens ${tokenList}).`;
    } else if (source.mode === 'public') {
      modeLine.innerHTML = `${badge('LIVE (public passports)', 'ok')} Live chain from public passports on this site: the parents below are the real registered agents, each fingerprint verified against the chain just now (tokens ${tokenList}).`;
    } else if (failed) {
      modeLine.innerHTML = `${badge('FAILED', 'bad')} ${esc(source.failure ?? 'The saved live chain could not be used.')}`;
    } else {
      modeLine.innerHTML = `${badge('MOCK', 'info')} Mock chain in this browser: the parents below are demo agents built in this browser with fresh keys. A child issued here is signed with the demo parent key held in this tab and shows in the authority graph and in verification when you navigate there.${source.note ? ` ${esc(source.note)}` : ''}`;
    }
  }
  if (issueNote !== null && live) {
    issueNote.innerHTML =
      'Issuing a real child needs the parent agent private key, which is never published. New children are issued in the <a href="../index.html">live run page</a>, where the saved run holds the key in this browser.';
  }
  for (const control of [
    issueBtn,
    escalateBtn,
    childNameInput,
    childTokenInput,
    expiryInput,
    spendInput,
  ]) {
    control.disabled = issuanceLocked;
  }
  parentSel.disabled = failed;
  if (failed) {
    parentSel.innerHTML = '';
    return;
  }
  parentSel.innerHTML = parents
    .map((p) => {
      const token = source.tokenNumberFor(p);
      const tokenLabel = token !== null ? `, token ${token}` : '';
      return `<option value="${esc(p.fingerprint)}">${esc(source.nameFor(p))} (depth ${p.depth}${tokenLabel})</option>`;
    })
    .join('');

  const renderChecks = (): void => {
    const parent = parents.find((p) => p.fingerprint === parentSel.value) ?? parents[0]!;
    permittedBox.innerHTML = PERMISSIONS.map(
      (perm) =>
        `<label><input type="checkbox" data-perm="${esc(perm)}" ${parent.permitted.includes(perm) ? 'checked' : ''} ${issuanceLocked ? 'disabled' : ''} /> ${esc(perm)}</label>`,
    ).join('');
    prohibitedBox.innerHTML = PERMISSIONS.map(
      (perm) =>
        `<label><input type="checkbox" data-perm="${esc(perm)}" ${parent.prohibited.includes(perm) ? 'checked' : ''} ${issuanceLocked ? 'disabled' : ''} /> ${esc(perm)}</label>`,
    ).join('');
    const expiry = el<HTMLInputElement>('delExpiry');
    expiry.value = '2027-12-09';
    const spend = el<HTMLInputElement>('delSpend');
    const parentSpend = parent.constraints?.maxSpendCcd;
    spend.placeholder =
      parentSpend !== undefined ? `Parent caps spend at ${parentSpend} CCD` : 'Leave blank for no cap';
  };
  parentSel.addEventListener('change', renderChecks);
  renderChecks();

  const checked = (box: HTMLElement): Permission[] =>
    Array.from(box.querySelectorAll<HTMLInputElement>('input[type="checkbox"]:checked')).map(
      (input) => input.dataset.perm as Permission,
    );

  el<HTMLButtonElement>('delIssueBtn').addEventListener('click', () => {
    // Issuing is gated in live mode: the button is disabled and this
    // guard is the second lock. Only the demo chain path below signs.
    if (issuanceLocked) return;
    const parent = parents.find((p) => p.fingerprint === parentSel.value) ?? chain.root;
    const childName = el<HTMLInputElement>('delChildName').value.trim() || 'New subagent';
    const childTokenNum = Number(el<HTMLInputElement>('delChildToken').value) || 1706;
    const permitted = checked(permittedBox);
    const prohibited = checked(prohibitedBox);
    const expiryDate = el<HTMLInputElement>('delExpiry').value || '2027-12-09';
    const spendRaw = el<HTMLInputElement>('delSpend').value.trim();
    const maxSpend = spendRaw === '' ? undefined : Number(spendRaw);
    if (maxSpend !== undefined && (Number.isNaN(maxSpend) || maxSpend < 0)) {
      result.innerHTML = `<div class="banner err"><strong>Could not issue the delegation.</strong> Max spend must be a number of 0 or more, or left blank.</div>`;
      return;
    }
    const childKeys = nacl.sign.keyPair();
    const parentKeys =
      parent.fingerprint === chain.root.fingerprint ? chain.keys.procurement : chain.keys.research;
    const childTokenId = tokenIdHex(childTokenNum);
    try {
      const issued = issuePassport(
        {
          agent: { registryContract: REGISTRY_CONTRACT, tokenId: childTokenId },
          agentPublicKey: hex(childKeys.publicKey),
          parent,
          rootPrincipal: ROOT_PRINCIPAL,
          grantedBy: { kind: 'agent', tokenId: parent.agent.tokenId },
          permitted,
          prohibited,
          expiry: `${expiryDate}T23:59:00Z`,
          issuedAt: new Date().toISOString(),
          ...(maxSpend !== undefined ? { constraints: { maxSpendCcd: maxSpend } } : {}),
        },
        parentKeys.secretKey,
      );
      chain.all.push(issued);
      chain.anchors.add(issued.fingerprint);
      chain.names.set(childTokenId, childName);
      // Persist the chain so the new passport shows in the authority
      // graph and in verification when the user navigates there.
      saveDemoChain(chain);
      result.innerHTML = `<div class="banner ok"><strong>Delegation issued.</strong>
        <p>Passport ${esc(issued.passportId)} for ${esc(childName)} (token ${childTokenNum}). Fingerprint ${esc(shortFp(issued.fingerprint))}. Depth ${issued.depth}, max depth ${issued.maxDepth} remaining. It now appears in the authority graph and in verification.</p></div>`;
      renderGraph();
      initVerificationAgents();
    } catch (error) {
      const reason = reasonFromError(error);
      const detail = error instanceof Error ? error.message : String(error);
      result.innerHTML = `<div class="banner err"><strong>Delegation refused: ${esc(reason)}</strong>
        <p>${esc(detail)}</p>
        <p>The child asked for more than the parent holds, or the expiry or spend cap broke an attenuation rule. Narrow the request and try again.</p></div>`;
    }
  });

  el<HTMLButtonElement>('delEscalateBtn').addEventListener('click', () => {
    if (issuanceLocked) return;
    parentSel.value = chain.research.fingerprint;
    renderChecks();
    el<HTMLInputElement>('delChildName').value = 'Price comparison agent';
    el<HTMLInputElement>('delChildToken').value = '1705';
    for (const input of Array.from(permittedBox.querySelectorAll<HTMLInputElement>('input[type="checkbox"]'))) {
      input.checked = ['READ_DATA', 'QUERY_PRICE_API', 'MAKE_PURCHASE'].includes(
        input.dataset.perm ?? '',
      );
    }
    for (const input of Array.from(prohibitedBox.querySelectorAll<HTMLInputElement>('input[type="checkbox"]'))) {
      input.checked = (input.dataset.perm ?? '') === 'TRANSFER_FUNDS';
    }
    el<HTMLInputElement>('delSpend').value = '0';
    result.innerHTML = `<div class="banner info"><strong>Escalation preset loaded.</strong>
      <p>The price comparison agent is asking for MAKE_PURCHASE from research, which never held it. Tap Issue the delegation to see the refusal.</p></div>`;
  });
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

function initVerificationAgents(): void {
  // No-op on pages without a verification form (the same bundle runs
  // every page; delegation calls this after issuing, and it only matters
  // when the user is on the verification page).
  if (!document.getElementById('verAgent')) return;
  const agentSel = el<HTMLSelectElement>('verAgent');
  const current = agentSel.value;
  const source = pageChain();
  if (source.mode === 'failed') {
    agentSel.innerHTML = '';
    return;
  }
  agentSel.innerHTML = source.passports
    .map((p) => {
      const tokenNumber = source.tokenNumberFor(p);
      const tokenLabel = tokenNumber !== null ? `, token ${tokenNumber}` : '';
      return `<option value="${esc(p.fingerprint)}">${esc(source.nameFor(p))} (${esc(p.passportId)}${esc(tokenLabel)})</option>`;
    })
    .join('');
  if (current && source.passports.some((p) => p.fingerprint === current)) {
    agentSel.value = current;
  }
}

/** Mode line for the Verification page: LIVE, LIVE (public passports), MOCK or FAILED. */
function renderVerifyMode(source: PageChainSource): void {
  const line = document.getElementById('verModeLine');
  if (line === null) return;
  if (source.mode === 'live') {
    line.innerHTML = `${badge('LIVE', 'ok')} Live chain found in this browser: verification runs against the saved live run on Concordium testnet, with the real passport IDs and the real root principal. The revoke and stale checkboxes are previews only; nothing is written to the chain.`;
  } else if (source.mode === 'public') {
    line.innerHTML = `${badge('LIVE (public passports)', 'ok')} Live chain from public passports on this site: verification runs against the real registered agents, with the real passport IDs and the real root principal. Each passport is public and signed, each fingerprint was verified against the chain just now, and every token reads Active. The revoke and stale checkboxes are previews only; nothing is written to the chain. Signing new delegations still needs the owner's keys.`;
  } else if (source.mode === 'failed') {
    line.innerHTML = `${badge('FAILED', 'bad')} ${esc(source.failure ?? 'The saved live chain could not be used.')}`;
  } else {
    line.innerHTML = `${badge('MOCK', 'info')} No saved live chain in this browser: verification runs against the demo chain built in this browser. Anchors are in memory here; the verifier is the real one. Run the live demo first to use the live chain.${source.note ? ` ${esc(source.note)}` : ''}`;
  }
}

function initVerification(): void {
  const actionSel = el<HTMLSelectElement>('verAction');
  actionSel.innerHTML = PERMISSIONS.map(
    (perm) => `<option value="${esc(perm)}">${esc(perm)}</option>`,
  ).join('');
  const source = pageChain();
  renderVerifyMode(source);
  if (source.mode === 'failed') {
    // Fail closed: no agent list, no verify button, no silent mock
    // fallback. The failure is shown in the mode line and here.
    const agentSel = el<HTMLSelectElement>('verAgent');
    agentSel.innerHTML = '';
    agentSel.disabled = true;
    el<HTMLButtonElement>('verRunBtn').disabled = true;
    el<HTMLElement>('verResult').innerHTML = `<div class="banner err"><strong>Verification is not available.</strong><p>${esc(source.failure ?? 'The saved live chain could not be used.')}</p></div>`;
    return;
  }
  initVerificationAgents();

  el<HTMLButtonElement>('verRunBtn').addEventListener('click', () => {
    const result = el<HTMLElement>('verResult');
    const leaf = source.passports.find(
      (p) => p.fingerprint === el<HTMLSelectElement>('verAgent').value,
    );
    if (!leaf) {
      result.innerHTML = `<div class="banner err"><strong>Could not verify.</strong> Pick an agent first.</div>`;
      return;
    }
    const action = actionSel.value;
    const amountRaw = el<HTMLInputElement>('verAmount').value.trim();
    const amount = amountRaw === '' ? undefined : Number(amountRaw);
    const revoke = el<HTMLInputElement>('verRevoke').checked;
    const stale = el<HTMLInputElement>('verStale').checked;
    const decision: VerifyDecision = verifyChain(
      leaf.agent,
      action,
      source.factsFor(leaf, { revokeRoot: revoke, stale }),
      ...(amount !== undefined ? [{ amountCcd: amount }] : []),
    );
    const verdictBadge =
      decision.decision === 'ALLOW' ? badge('ALLOW', 'ok') : badge('DENY', 'bad');
    const hops = decision.chain
      .map((hop) => {
        const statusText =
          hop.status === 'valid'
            ? 'Valid'
            : hop.status === 'expired'
              ? 'Expired'
              : hop.status === 'revoked'
                ? 'Revoked'
                : 'Invalidated by ancestor';
        return `<div class="hop">
          <p class="name">${esc(source.nameFor(hop.passport))} · ${esc(hop.passport.passportId)}</p>
          <p class="small">Status ${esc(statusText)} · Fingerprint ${esc(shortFp(hop.passport.fingerprint))}</p>
          <p class="small">What narrowed at this hop</p>
          <ul>${hop.narrowed.length > 0 ? hop.narrowed.map((n) => `<li>${esc(n)}</li>`).join('') : '<li>Root passport, granted by the human root principal</li>'}</ul>
        </div>`;
      })
      .join('');
    result.innerHTML = `<div class="panel">
      <div class="verdict"><span class="big">${decision.decision}</span>${verdictBadge}<code>${esc(decision.reason)}</code></div>
      <p>${esc(decision.explanation)}</p>
      <p class="small">Root principal <span class="mono">${esc(decision.rootPrincipal)}</span></p>
      <p class="small">Revocation data as of <span class="mono">${esc(decision.revocationDataAsOf)}</span></p>
      <h3>Chain trace, leaf to root</h3>
      ${hops}
    </div>`;
  });
}

// ---------------------------------------------------------------------------
// x402 (live testnet state)
// ---------------------------------------------------------------------------

function renderX402(): void {
  // No-op on pages without an x402 section (the same bundle runs every page).
  if (!document.getElementById('x402Status')) return;
  const status = el<HTMLElement>('x402Status');
  const paymentBox = el<HTMLElement>('x402Payment');
  const reqs = el<HTMLElement>('x402Reqs');
  const label = el<HTMLElement>('x402LiveLabel');

  if (!liveState) {
    status.innerHTML = '<p>Facilitator status could not be read.</p>';
    paymentBox.innerHTML = '<p>Payment could not be read.</p>';
    return;
  }
  status.innerHTML = `
    <div class="row"><span class="k">Facilitator</span><span class="v">${badge('Configured', 'ok')}</span></div>
    <div class="row"><span class="k">Facilitator address</span><span class="v mono">${esc(FACILITATOR_ADDRESS)}</span></div>
    <div class="row"><span class="k">Facilitator balance</span><span class="v">${esc(formatCcd(liveState.balances.facilitator))}</span></div>
    <div class="row"><span class="k">Payer address</span><span class="v mono">${esc(PAYER_ADDRESS)}</span></div>
    <div class="row"><span class="k">Payer balance</span><span class="v">${esc(formatCcd(liveState.balances.payer))}</span></div>
    <div class="row"><span class="k">Payee</span><span class="v mono">${esc(ROOT_PRINCIPAL)}</span></div>
    <div class="row"><span class="k">Sponsor gas per settlement</span><span class="v">About 5.56 CCD</span></div>`;

  const pay = liveState.payment;
  label.textContent = liveState.live
    ? `Read live from testnet at ${formatTime(liveState.generatedAt)}.`
    : `Snapshot from ${formatTime(liveState.generatedAt)}. The live fetch did not answer.`;
  paymentBox.innerHTML = `
    <div class="row"><span class="k">Status</span><span class="v">${pay.status === 'finalized' ? badge('Finalized on chain', 'ok') : badge(pay.status, 'warn')}</span></div>
    <div class="row"><span class="k">Outcome</span><span class="v">${esc(pay.outcome)}</span></div>
    <div class="row"><span class="k">Amount</span><span class="v">${esc(formatCcd(pay.amount))}</span></div>
    <div class="row"><span class="k">Sender (payer)</span><span class="v mono">${esc(pay.sender)}</span></div>
    <div class="row"><span class="k">Sponsor (facilitator)</span><span class="v mono">${esc(pay.sponsor)}</span></div>
    <div class="row"><span class="k">Sponsor gas</span><span class="v">${esc(formatCcd(pay.sponsorCost))}</span></div>
    <div class="row"><span class="k">Payee</span><span class="v mono">${esc(pay.to)}</span></div>
    <div class="row"><span class="k">Transaction</span><span class="v mono"><a href="${CCDSCAN_TX}${esc(pay.txHash)}" target="_blank" rel="noreferrer">${esc(pay.txHash.slice(0, 16))}...</a></span></div>
    <div class="row"><span class="k">Block</span><span class="v mono">${esc(pay.block.slice(0, 16))}...</span></div>`;

  reqs.innerHTML = `
    <div class="row"><span class="k">Scheme</span><span class="v mono">exact</span></div>
    <div class="row"><span class="k">Network</span><span class="v mono">ccd:4221332d34e1694168c2a0c0b3fd0f27</span></div>
    <div class="row"><span class="k">Amount</span><span class="v">1,000,000 microCCD (1 CCD)</span></div>
    <div class="row"><span class="k">Asset</span><span class="v mono">CCD</span></div>
    <div class="row"><span class="k">Pay to</span><span class="v mono">${esc(ROOT_PRINCIPAL)}</span></div>
    <div class="row"><span class="k">Fee payer</span><span class="v mono">${esc(FACILITATOR_ADDRESS)}</span></div>
    <div class="row"><span class="k">Max timeout</span><span class="v">600 seconds</span></div>`;
}

// ---------------------------------------------------------------------------
// Judges evidence page: every check reads Concordium testnet live, with
// no wallet, no seed and no saved chain. Each row fetches on its own:
// one failed fetch fails only its own row, never the whole page, and
// nothing falls back to the snapshot or to mock data. The metadata row
// is the one exception: when the live history does not answer, the row
// shows the values from the on chain record, labelled Record.
// ---------------------------------------------------------------------------

/** Plain error text for a failed live fetch, shown in the failed row. */
function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

async function fetchEvidenceAgent(record: EvidenceAgentRecord): Promise<EvidenceAgentResult> {
  const [registry, metadata, badge, anchor] = await Promise.all([
    (async (): Promise<EvidenceAgentResult['registry']> => {
      try {
        const data = await fetchJson(
          `${INDEXER_URL}/agents/${record.tokenId}?network=testnet`,
        );
        const parsed = parseRegistryResponse(data);
        if (!parsed.ok) {
          return { status: 'failed', owner: null, agentStatus: null, agentUri: null, registeredAt: null, error: parsed.error };
        }
        if (parsed.value.owner !== ROOT_PRINCIPAL) {
          return { status: 'failed', owner: parsed.value.owner, agentStatus: parsed.value.agentStatus, agentUri: parsed.value.agentUri, registeredAt: parsed.value.registeredAt, error: 'The registry owner does not match the human root account.' };
        }
        return { status: 'live', ...parsed.value, error: null };
      } catch (error) {
        return { status: 'failed', owner: null, agentStatus: null, agentUri: null, registeredAt: null, error: errorMessage(error) };
      }
    })(),
    (async (): Promise<EvidenceAgentResult['metadata']> => {
      const recordFallback = (error: string): EvidenceAgentResult['metadata'] => ({
        status: 'record',
        role: record.role,
        fingerprint: record.fingerprint,
        roleTx: record.roleTx,
        fingerprintTx: record.fingerprintTx,
        mismatch: false,
        error,
      });
      try {
        const data = await fetchJson(
          `${INDEXER_URL}/agents/${record.tokenId}/history?network=testnet`,
        );
        const found = metadataFromHistory(data);
        if (found.role === null || found.fingerprint === null) {
          return recordFallback('The live history did not carry both metadata entries.');
        }
        if (
          found.fingerprint.toLowerCase() !== record.fingerprint.toLowerCase() ||
          found.role.toLowerCase() !== record.role.toLowerCase()
        ) {
          return {
            status: 'failed',
            role: found.role,
            fingerprint: found.fingerprint,
            roleTx: found.roleTx,
            fingerprintTx: found.fingerprintTx,
            mismatch: true,
            error: 'The live metadata does not match the on chain record.',
          };
        }
        return {
          status: 'live',
          role: found.role,
          fingerprint: found.fingerprint,
          roleTx: found.roleTx,
          fingerprintTx: found.fingerprintTx,
          mismatch: false,
          error: null,
        };
      } catch (error) {
        return recordFallback(errorMessage(error));
      }
    })(),
    (async (): Promise<EvidenceAgentResult['badge']> => {
      const checkUrl = `${EVIDENCE_MCP_URL}/v1/check-badge/${record.badge}?network=testnet`;
      try {
        const data = await fetchJson(checkUrl);
        const raw = JSON.stringify(data, null, 2);
        const parsed = parseBadgeCheckResponse(data);
        if (!parsed.ok) {
          return { status: 'failed', badgeValid: null, agentUri: null, owner: null, agentStatus: null, issues: [], error: parsed.error, checkUrl, raw };
        }
        if (parsed.value.owner !== ROOT_PRINCIPAL) {
          return { status: 'failed', badgeValid: parsed.value.badgeValid, agentUri: parsed.value.agentUri, owner: parsed.value.owner, agentStatus: parsed.value.agentStatus, issues: parsed.value.issues, error: 'The badge check owner does not match the human root account.', checkUrl, raw };
        }
        return { status: 'live', ...parsed.value, error: null, checkUrl, raw };
      } catch (error) {
        return { status: 'failed', badgeValid: null, agentUri: null, owner: null, agentStatus: null, issues: [], error: errorMessage(error), checkUrl, raw: null };
      }
    })(),
    (async (): Promise<EvidenceAgentResult['anchor']> => {
      const failed = (error: string, value?: { txStatus: string | null; outcome: string | null; blockHash: string | null; sender: string | null; costMicroCcd: string | null; payloadPassportId: string | null; payloadFingerprint: string | null }): EvidenceAgentResult['anchor'] => ({
        status: 'failed',
        txStatus: value?.txStatus ?? null,
        outcome: value?.outcome ?? null,
        blockHash: value?.blockHash ?? null,
        sender: value?.sender ?? null,
        costMicroCcd: value?.costMicroCcd ?? null,
        payloadPassportId: value?.payloadPassportId ?? null,
        payloadFingerprint: value?.payloadFingerprint ?? null,
        error,
      });
      try {
        const data = await fetchJson(
          `${WALLET_PROXY_URL}/v0/submissionStatus/${record.anchorTx}`,
        );
        const parsed = parseSubmissionStatus(data);
        if (!parsed.ok) return failed(parsed.error);
        const value = parsed.value;
        if (value.txStatus !== 'finalized' || value.outcome !== 'success') {
          return failed(`The anchor transaction is ${value.txStatus} with outcome ${value.outcome ?? 'unknown'}, not finalised with success.`, value);
        }
        if (value.sender !== FACILITATOR_ADDRESS) {
          return failed('The anchor sender is not the facilitator account.', value);
        }
        if (
          value.payloadFingerprint !== null &&
          value.payloadFingerprint.toLowerCase() !== record.fingerprint.toLowerCase()
        ) {
          return failed('The anchor payload fingerprint does not match the metadata fingerprint.', value);
        }
        if (
          value.payloadPassportId !== null &&
          value.payloadPassportId !== record.passportId
        ) {
          return failed('The anchor payload passport does not match the agent passport.', value);
        }
        return { status: 'live', ...value, error: null };
      } catch (error) {
        return failed(errorMessage(error));
      }
    })(),
  ]);
  return { record, registry, metadata, badge, anchor };
}

async function fetchEvidencePayment(kind: 'merchant' | 'x402'): Promise<EvidencePayment> {
  const txHash = kind === 'merchant' ? MERCHANT_PAYMENT_TX : PAYMENT_TX;
  const label = kind === 'merchant' ? 'Live merchant payment' : 'x402 settlement';
  const note =
    kind === 'merchant'
      ? 'Merchant A allowed the read and took 1 test CCD on Concordium testnet.'
      : 'The x402 payment of 1 test CCD settled on Concordium testnet.';
  const failed = (error: string): EvidencePayment => ({
    kind,
    label,
    note,
    txHash,
    status: 'failed',
    txStatus: null,
    outcome: null,
    amountMicroCcd: null,
    sender: null,
    sponsor: null,
    sponsorCostMicroCcd: null,
    to: null,
    blockHash: null,
    error,
  });
  try {
    const data = await fetchJson(`${WALLET_PROXY_URL}/v0/submissionStatus/${txHash}`);
    const parsed = parseSubmissionStatus(data);
    if (!parsed.ok) return failed(parsed.error);
    const value = parsed.value;
    if (value.txStatus !== 'finalized' || value.outcome !== 'success') {
      return failed(
        `The payment transaction is ${value.txStatus} with outcome ${value.outcome ?? 'unknown'}, not finalised with success.`,
      );
    }
    return {
      kind,
      label,
      note,
      txHash,
      status: 'live',
      txStatus: value.txStatus,
      outcome: value.outcome,
      amountMicroCcd: value.amountMicroCcd,
      sender: value.sender,
      sponsor: value.sponsor,
      sponsorCostMicroCcd: value.sponsorCostMicroCcd,
      to: value.to,
      blockHash: value.blockHash,
      error: null,
    };
  } catch (error) {
    return failed(errorMessage(error));
  }
}

async function renderEvidence(): Promise<void> {
  const summary = el<HTMLElement>('evidenceSummary');
  const agents = el<HTMLElement>('evidenceAgents');
  const payments = el<HTMLElement>('evidencePayments');
  const cardNote = el<HTMLElement>('evidenceCardNote');
  const contractWallet = el<HTMLElement>('evidenceContractWallet');
  const identity = el<HTMLElement>('evidenceIdentity');
  summary.textContent = 'Reading live testnet state.';
  agents.innerHTML = '<p>Reading live testnet state.</p>';
  payments.innerHTML = '<p>Reading live testnet state.</p>';
  contractWallet.innerHTML = '<p>Reading live testnet state.</p>';
  identity.innerHTML = '<p>Reading live testnet state.</p>';
  const agentResults = await Promise.all(EVIDENCE_AGENTS.map(fetchEvidenceAgent));
  const paymentResults = await Promise.all([
    fetchEvidencePayment('merchant'),
    fetchEvidencePayment('x402'),
  ]);
  const contractWalletResult = await fetchEvidenceContractWallet();
  const identityResult = await fetchIdentityStatus();
  summary.textContent = evidenceSummaryHtml(
    agentResults,
    paymentResults,
    new Date().toISOString(),
    contractWalletResult,
    identityResult.parsed ?? { ok: false, error: identityResult.error ?? 'unreadable' },
  );
  agents.innerHTML = agentResults.map((result) => evidenceAgentCardHtml(result)).join('');
  cardNote.innerHTML = evidenceCardNoteHtml(agentResults);
  payments.innerHTML = paymentResults
    .map((payment) => evidencePaymentCardHtml(payment))
    .join('');
  contractWallet.innerHTML = evidenceContractWalletHtml(contractWalletResult);
  identity.innerHTML = evidenceIdentityHtml(identityResult.parsed, identityResult.error);
}

/**
 * Root identity credential and recorded proof, read live from the
 * identity status endpoint. A failed read is a failed check with
 * the reason, never a stale credential shown as live.
 */
async function fetchIdentityStatus(): Promise<{
  parsed: IdentityStatusParse | null;
  error?: string;
}> {
  try {
    const data = await fetchJson(IDENTITY_STATUS_URL, 15000);
    return { parsed: parseIdentityStatus(data) };
  } catch (error) {
    return {
      parsed: null,
      error: `The root credential could not be read live just now (${errorMessage(error)}).`,
    };
  }
}

/**
 * Judges evidence page: contract wallet check. Reads the contract
 * record (app/contract-wallet.json) and the live contract state from
 * the contract spend status endpoint, then compares the live state
 * with the recorded proof state. A state that cannot be read, or
 * does not match the record, is FAILED with the reason, never a
 * stale state shown as live.
 */
async function fetchEvidenceContractWallet(): Promise<EvidenceContractWallet> {
  const failed = (error: string): EvidenceContractWallet => ({
    status: 'failed',
    contractIndex: null,
    contractSubindex: null,
    paused: null,
    balanceCcd: null,
    verifierPublicKey: null,
    totalCcd: null,
    spentCcd: null,
    remainingCcd: null,
    revoked: null,
    error,
  });
  let record: ContractWalletRecord | null = null;
  try {
    const data = (await fetchJson(CONTRACT_WALLET_RECORD_URL, 15000)) as ContractWalletRecord | null;
    if (data !== null && typeof data === 'object') record = data;
  } catch {
    record = null;
  }
  if (
    record === null ||
    record.contract?.index !== CONTRACT_WALLET_INDEX ||
    record.contract?.subindex !== CONTRACT_WALLET_SUBINDEX ||
    record.testAgentTokenId !== CONTRACT_WALLET_TEST_AGENT_TOKEN_ID
  ) {
    return failed('The contract wallet record on this site does not name the proven contract and test agent.');
  }
  let data: ContractSpendStatusAnswer | null = null;
  try {
    data = (await fetchJson(
      `${CONTRACT_SPEND_STATUS_URL}?agents=${encodeURIComponent(CONTRACT_WALLET_TEST_AGENT_TOKEN_ID)}`,
      15000,
    )) as ContractSpendStatusAnswer;
  } catch (error) {
    return failed(errorMessage(error));
  }
  const contract = data === null ? undefined : data.contract;
  if (
    data === null ||
    typeof data !== 'object' ||
    contract === undefined ||
    contract.index !== CONTRACT_WALLET_INDEX ||
    contract.subindex !== CONTRACT_WALLET_SUBINDEX ||
    typeof data.paused !== 'boolean'
  ) {
    return failed('The contract state could not be read just now.');
  }
  const budget = (data.budgets ?? []).find((b) => b.tokenId === CONTRACT_WALLET_TEST_AGENT_TOKEN_ID);
  if (budget === undefined) {
    return failed('No budget is set for the test agent in the contract.');
  }
  const expected = CONTRACT_WALLET_EXPECTED;
  const mismatches: string[] = [];
  if (data.paused !== expected.paused) mismatches.push(`paused is ${String(data.paused)}, expected ${String(expected.paused)}`);
  if (data.balanceCcd !== expected.balanceCcd) mismatches.push(`balance is ${data.balanceCcd ?? 'unknown'} CCD, expected ${expected.balanceCcd} CCD`);
  if (budget.totalCcd !== expected.totalCcd) mismatches.push(`budget is ${budget.totalCcd} CCD, expected ${expected.totalCcd} CCD`);
  if (budget.spentCcd !== expected.spentCcd) mismatches.push(`spent is ${budget.spentCcd} CCD, expected ${expected.spentCcd} CCD`);
  if (budget.remainingCcd !== expected.remainingCcd) mismatches.push(`remaining is ${budget.remainingCcd} CCD, expected ${expected.remainingCcd} CCD`);
  if (budget.revoked !== expected.revoked) mismatches.push(`revoked is ${String(budget.revoked)}, expected ${String(expected.revoked)}`);
  if (data.verifierPublicKey !== CONTRACT_WALLET_VERIFIER_PUBLIC_KEY) mismatches.push('the verifier key is not the recorded proof key');
  if (mismatches.length > 0) {
    return failed(`The live contract state does not match the recorded proof state: ${mismatches.join('. ')}.`);
  }
  return {
    status: 'live',
    contractIndex: contract.index,
    contractSubindex: contract.subindex,
    paused: data.paused,
    balanceCcd: data.balanceCcd ?? null,
    verifierPublicKey: data.verifierPublicKey ?? null,
    totalCcd: budget.totalCcd,
    spentCcd: budget.spentCcd,
    remainingCcd: budget.remainingCcd,
    revoked: budget.revoked,
    error: null,
  };
}

function initEvidence(): void {
  el<HTMLButtonElement>('evidenceRecheckBtn').addEventListener('click', () => {
    void renderEvidence();
  });
  void renderEvidence();
}


// ---------------------------------------------------------------------------
// Identity page: ZK attribute proof against the root testnet identity
// credential. WalletConnect sign client loads from the UMD script tag
// in the page partial, the same pattern as the live run page. Pairing
// is a tappable deep link plus a copy button, never QR only, so the
// flow works on one phone. The backend issues the single use
// challenge and verifies the presentation; this page never sees a
// seed and never signs anything itself.
// ---------------------------------------------------------------------------

interface WalletConnectSession {
  topic: string;
  namespaces: Record<string, { accounts?: string[] }>;
}

interface WalletConnectRelayer {
  connected?: boolean;
  connecting?: boolean;
  on?: (event: string, listener: (payload?: unknown) => void) => void;
  restartTransport?: (relayUrl?: string) => Promise<void> | void;
}

interface WalletConnectClient {
  connect(params: unknown): Promise<{
    uri?: string;
    approval: () => Promise<WalletConnectSession>;
  }>;
  request(params: unknown): Promise<unknown>;
  session: { getAll: () => WalletConnectSession[] };
  core?: {
    relayer?: WalletConnectRelayer;
    pairing?: {
      getPairings?: () => { topic?: string }[];
      disconnect?: (params: { topic: string }) => Promise<unknown>;
    };
  };
}

type WalletConnectSignClient = {
  init: (params: unknown) => Promise<WalletConnectClient>;
};

function walletConnectSignClient(): WalletConnectSignClient | null {
  const w = window as unknown as Record<string, unknown>;
  const ns = w['@walletconnect/sign-client'] as
    | { SignClient?: { init: (params: unknown) => Promise<WalletConnectClient> } }
    | undefined;
  if (ns?.SignClient && typeof ns.SignClient.init === 'function') return ns.SignClient;
  const direct = w.SignClient as
    | { init?: (params: unknown) => Promise<WalletConnectClient> }
    | undefined;
  if (direct && typeof direct.init === 'function') {
    return direct as WalletConnectSignClient;
  }
  return null;
}

/**
 * The page partial loads the sign client from unpkg, the same tag
 * as the live run page. If that network is unreachable on the
 * phone carrier the global never appears, so fall back to the
 * jsdelivr copy of the same pinned version before giving up.
 * Either way the wait is bounded and the failure is reported.
 */
async function ensureWalletConnectLibrary(
  log: (message: string) => void,
): Promise<WalletConnectSignClient> {
  const loaded = walletConnectSignClient();
  if (loaded !== null) {
    log('WalletConnect library loaded.');
    return loaded;
  }
  log('WalletConnect library not loaded yet. Loading the fallback copy.');
  await withConnectTimeout(
    new Promise<void>((resolve, reject) => {
      const script = document.createElement('script');
      script.src =
        'https://cdn.jsdelivr.net/npm/@walletconnect/sign-client@2.21.0/dist/index.umd.js';
      script.onload = () => resolve();
      script.onerror = () => reject(new Error('library-load-failed'));
      document.head.appendChild(script);
    }),
    15000,
    'library-load-timeout',
  );
  const fallback = walletConnectSignClient();
  if (fallback === null) throw new Error('library-load-failed');
  log('WalletConnect library loaded from the fallback copy.');
  return fallback;
}

// Relay plumbing. Init resolving only means the library loaded. The
// pairing request travels over the relay websocket, and the socket
// attempt is triggered by connect itself on a fresh page, so the
// page must never wait for a connected socket before calling
// connect. Instead it names the relay host it is trying, listens
// to relayer state where the library exposes it, time boxes every
// step, and retries once on the second relay host when the socket
// never comes up.

function relayerOf(client: WalletConnectClient): WalletConnectRelayer | null {
  try {
    return client.core?.relayer ?? null;
  } catch {
    return null;
  }
}

function relayConnected(client: WalletConnectClient): boolean {
  const relayer = relayerOf(client);
  return relayer !== null && relayer.connected === true;
}

const relayerListenerClients = new WeakSet<object>();

function attachRelayerListeners(
  client: WalletConnectClient,
  host: string,
  log: (message: string) => void,
): void {
  const relayer = relayerOf(client);
  if (relayer === null || typeof relayer.on !== 'function') {
    log(`Relay socket state is not exposed by the library for ${host}.`);
    return;
  }
  if (relayerListenerClients.has(client)) return;
  relayerListenerClients.add(client);
  relayer.on('relayer_connect', () => {
    log(`Relay socket connected to ${host}.`);
  });
  relayer.on('relayer_disconnect', () => {
    log(`Relay socket disconnected from ${host}.`);
  });
  relayer.on('relayer_connection_stalled', () => {
    log(`Relay socket connection stalled for ${host}.`);
  });
  relayer.on('relayer_transport_closed', () => {
    log(`Relay socket transport closed for ${host}.`);
  });
  relayer.on('relayer_error', (payload?: unknown) => {
    const detail =
      payload instanceof Error
        ? payload.message
        : typeof payload === 'string'
          ? payload
          : 'unknown relay error';
    log(`Relay socket error for ${host}: ${detail}`);
  });
}

/**
 * Ask the relayer to reopen its transport. Guarded and bounded: a
 * library without the call, or a reopen that never settles, must
 * not block the request that follows, because the request itself
 * also triggers the socket.
 */
async function restartRelayTransport(
  client: WalletConnectClient,
  relayUrl: string,
  log: (message: string) => void,
): Promise<void> {
  const relayer = relayerOf(client);
  if (relayer === null || typeof relayer.restartTransport !== 'function') {
    log('Relay transport restart is not exposed by the library. Continuing.');
    return;
  }
  log(`Restarting the relay transport for ${relayHost(relayUrl)}.`);
  try {
    await withConnectTimeout(
      Promise.resolve(relayer.restartTransport(relayUrl)),
      10000,
      'relay-restart-timeout',
    );
    log(`Relay transport restart finished for ${relayHost(relayUrl)}.`);
  } catch (error) {
    log(
      `Relay transport restart did not finish for ${relayHost(relayUrl)}: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }
}

async function clearStalePairings(
  client: WalletConnectClient,
  log: (message: string) => void,
): Promise<void> {
  const pairing = client.core?.pairing;
  if (
    pairing === undefined ||
    typeof pairing.getPairings !== 'function' ||
    typeof pairing.disconnect !== 'function'
  ) {
    return;
  }
  let topics: string[] = [];
  try {
    topics = pairing
      .getPairings()
      .map((entry) => entry.topic)
      .filter((topic): topic is string => typeof topic === 'string');
  } catch {
    return;
  }
  if (topics.length > 0) {
    log(`Clearing ${topics.length} leftover pairing${topics.length === 1 ? '' : 's'}.`);
  }
  await Promise.all(
    topics.map(async (topic) => {
      try {
        await withConnectTimeout(
          Promise.resolve(pairing.disconnect?.({ topic })),
          3000,
          'pairing-clear-timeout',
        );
      } catch {
        // A stuck delete must not block a fresh pairing.
      }
    }),
  );
}

function sessionAccount(session: WalletConnectSession): string | null {
  const accounts = session.namespaces.ccd?.accounts ?? [];
  const first = accounts[0];
  if (first === undefined) return null;
  return first.substring(first.lastIndexOf(':') + 1);
}

/**
 * Copy with a fallback for browsers where the clipboard API is
 * missing or refused, which happens in some phone web views. The
 * fallback selects the text in a temporary box and copies that.
 */
async function copyTextWithFallback(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      return true;
    }
    throw new Error('clipboard unavailable');
  } catch {
    const box = document.createElement('textarea');
    box.value = text;
    box.setAttribute('readonly', '');
    box.style.position = 'fixed';
    box.style.opacity = '0';
    document.body.appendChild(box);
    box.select();
    box.setSelectionRange(0, text.length);
    let copied = false;
    try {
      copied = document.execCommand('copy');
    } catch {
      copied = false;
    }
    document.body.removeChild(box);
    return copied;
  }
}

async function postJson(url: string, body: unknown): Promise<unknown> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 30000);
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    return (await res.json()) as unknown;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Draw the pairing link as a QR code, the same qrcode generator
 * pattern as the live run page. The wallet app pairs by scanning
 * and offers no paste or gallery import, so the primary route
 * is scanning this code with the wallet on a second phone. A QR failure
 * never breaks the page: the open button and copy button remain.
 */
function drawIdentityQr(
  canvas: HTMLCanvasElement,
  wrap: HTMLElement,
  text: string,
  log: (message: string) => void,
): void {
  try {
    const qr = qrcodeGenerator(0, 'M');
    qr.addData(text);
    qr.make();
    const count = qr.getModuleCount();
    const quiet = 4;
    const size = canvas.width;
    const cell = Math.floor(size / (count + quiet * 2));
    const drawn = cell * (count + quiet * 2);
    const offset = Math.floor((size - drawn) / 2) + quiet * cell;
    const ctx = canvas.getContext('2d');
    if (ctx === null) {
      wrap.hidden = true;
      return;
    }
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, size, size);
    ctx.fillStyle = '#000000';
    for (let row = 0; row < count; row += 1) {
      for (let col = 0; col < count; col += 1) {
        if (qr.isDark(row, col)) {
          ctx.fillRect(offset + col * cell, offset + row * cell, cell, cell);
        }
      }
    }
    wrap.hidden = false;
    log('Pairing QR code shown. Scan it with the wallet on the other phone.');
  } catch (error) {
    wrap.hidden = true;
    log(
      `QR code could not be drawn: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }
}

function initIdentity(): void {
  const statusBox = el<HTMLElement>('identityStatus');
  const walletStatus = el<HTMLElement>('identityWalletStatus');
  const resultBox = el<HTMLElement>('identityResult');
  const extensionBtn = el<HTMLButtonElement>('identityExtensionBtn');
  const extensionStatus = el<HTMLElement>('identityExtensionStatus');
  const connectBtn = el<HTMLButtonElement>('identityConnectBtn');
  const cancelBtn = el<HTMLButtonElement>('identityCancelBtn');
  const proveBtn = el<HTMLButtonElement>('identityProveBtn');
  const openWallet = el<HTMLAnchorElement>('identityOpenWallet');
  const openWalletAlt = el<HTMLAnchorElement>('identityOpenWalletAlt');
  const copyUriBtn = el<HTMLButtonElement>('identityCopyUriBtn');
  const countdownBox = el<HTMLElement>('identityCountdown');
  const walletHint = el<HTMLElement>('identityWalletHint');
  const logList = el<HTMLOListElement>('identityLog');
  const qrWrap = el<HTMLElement>('identityQrWrap');
  const qrCanvas = el<HTMLCanvasElement>('identityQrCanvas');
  let extensionProvider: BrowserExtensionWalletProvider | null = null;
  let connectedVia: 'extension' | 'walletconnect' | null = null;
  let client: WalletConnectClient | null = null;
  let clientRelayUrl: string = WALLET_CONNECT_RELAY_URLS[0];
  let session: WalletConnectSession | null = null;
  let pairingUri = '';
  let attemptSeq = 0;
  let countdownTimer: number | null = null;
  let walletHintTimer: number | null = null;
  let cancelCurrent: (() => void) | null = null;

  const log = (message: string): void => {
    const item = document.createElement('li');
    item.textContent = `${connectionLogTime(new Date())} ${message}`;
    logList.appendChild(item);
    while (logList.children.length > 80) {
      logList.removeChild(logList.children[0] as Node);
    }
    const panel = logList.parentElement;
    if (panel !== null) panel.scrollTop = panel.scrollHeight;
  };

  const setStatus = (message: string): void => {
    walletStatus.textContent = message;
  };

  const stopCountdown = (): void => {
    if (countdownTimer !== null) {
      window.clearInterval(countdownTimer);
      countdownTimer = null;
    }
    countdownBox.textContent = '';
    countdownBox.hidden = true;
  };

  const startCountdown = (attempt: number, totalSeconds: number): void => {
    stopCountdown();
    const deadline = Date.now() + totalSeconds * 1000;
    const render = (): void => {
      if (attempt !== attemptSeq) {
        stopCountdown();
        return;
      }
      const left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
      countdownBox.hidden = false;
      countdownBox.textContent =
        left > 0
          ? `Approval window: about ${formatCountdown(left)} left.`
          : 'Approval window ended. Tap Connect wallet for a fresh pairing.';
      if (left <= 0 && countdownTimer !== null) {
        window.clearInterval(countdownTimer);
        countdownTimer = null;
      }
    };
    render();
    countdownTimer = window.setInterval(render, 1000);
  };

  const stopWalletHint = (): void => {
    if (walletHintTimer !== null) {
      window.clearTimeout(walletHintTimer);
      walletHintTimer = null;
    }
  };

  /**
   * If the wallet app does not come to the front soon after the
   * pairing is ready or the link is tapped, say so plainly and
   * point at the copy fallback. Returning to this page with the
   * wallet still closed is exactly the stuck state to name.
   */
  const armWalletHint = (attempt: number): void => {
    stopWalletHint();
    walletHintTimer = window.setTimeout(() => {
      if (attempt !== attemptSeq || session !== null) return;
      walletHint.hidden = false;
      log('Wallet app has not opened yet. QR route and backup link shown.');
    }, 25000);
  };

  const clearPairingUi = (): void => {
    pairingUri = '';
    openWallet.hidden = true;
    openWallet.href = '#';
    openWalletAlt.hidden = true;
    openWalletAlt.href = '#';
    copyUriBtn.hidden = true;
    walletHint.hidden = true;
    qrWrap.hidden = true;
    stopWalletHint();
    stopCountdown();
  };

  const refreshStatus = async (): Promise<void> => {
    const result = await fetchIdentityStatus();
    statusBox.innerHTML = identityStatusHtml(result.parsed, result.error);
  };
  void refreshStatus();

  log('Identity page ready. This proof belongs to the ROOTLINE root credential. The recorded proof is shown below.');
  const detectedExtension = browserExtensionProvider(window);
  if (detectedExtension !== null) {
    extensionStatus.textContent =
      'Concordium Wallet for Web extension found in this browser. Tap Connect with browser extension, choose the human root account on testnet, and approve.';
    log('Browser extension wallet found in this browser.');
  } else {
    extensionStatus.textContent = EXTENSION_ABSENT_MESSAGE;
    log('No browser extension wallet found in this browser. App barcode route is ready below.');
  }
  log(
    walletConnectSignClient() !== null
      ? 'WalletConnect library loaded.'
      : 'WalletConnect library not loaded yet. It loads when you tap Connect wallet.',
  );

  const adoptSession = (approved: WalletConnectSession, attempt: number): boolean => {
    if (attempt !== attemptSeq) {
      log('Late wallet approval ignored because a newer attempt replaced it.');
      return false;
    }
    const account = sessionAccount(approved);
    stopCountdown();
    stopWalletHint();
    walletHint.hidden = true;
    if (account === ROOT_PRINCIPAL) {
      session = approved;
      connectedVia = 'walletconnect';
      extensionProvider = null;
      setStatus('Wallet connected as the human root account. Tap Request identity proof.');
      log('Wallet approval received for the human root account.');
      proveBtn.disabled = false;
    } else {
      session = null;
      setStatus(
        `${walletConnectFailureMessage('wrong-account')} Connected account: ${
          account ?? 'unknown'
        }.`,
      );
      log(
        `Wallet approval received for account ${account ?? 'unknown'}. That account is not the ROOTLINE root, so this proof cannot run for it. Nothing was recorded.`,
      );
      proveBtn.disabled = true;
      connectedVia = null;
    }
    connectBtn.textContent = 'Reconnect with wallet app barcode';
    return true;
  };

  extensionBtn.addEventListener('click', () => {
    const attempt = ++attemptSeq;
    void (async () => {
      try {
        extensionBtn.disabled = true;
        connectBtn.disabled = true;
        session = null;
        connectedVia = null;
        extensionProvider = null;
        proveBtn.disabled = true;
        clearPairingUi();
        log('Connect with browser extension tapped.');
        const provider = browserExtensionProvider(window);
        if (provider === null) {
          extensionStatus.textContent = EXTENSION_ABSENT_MESSAGE;
          log('No browser extension wallet found in this browser.');
          setStatus(EXTENSION_ABSENT_MESSAGE);
          return;
        }
        setStatus('Waiting for the browser extension. Choose the human root account there and approve.');
        log('Requesting accounts from the browser extension.');
        const result = await withConnectTimeout(
          provider.requestAccounts(),
          120000,
          'extension-connect-timeout',
        );
        if (attempt !== attemptSeq) {
          log('Late extension answer ignored because a newer attempt replaced it.');
          return;
        }
        const account = extensionAccountFromResult(result);
        if (account === null) {
          log('Browser extension connected no account.');
          setStatus(
            'The browser extension connected no account. Tap Connect with browser extension again and choose the human root account there.',
          );
          return;
        }
        if (account !== ROOT_PRINCIPAL) {
          log(`Browser extension approval received for account ${account}. That account is not the ROOTLINE root, so this proof cannot run for it. Nothing was recorded.`);
          setStatus(`${extensionFailureMessage('wrong-account')} Connected account: ${account}.`);
          return;
        }
        extensionProvider = provider;
        connectedVia = 'extension';
        extensionStatus.textContent =
          'Browser extension connected as the human root account.';
        setStatus('Wallet connected as the human root account. Tap Request identity proof.');
        log('Browser extension approval received for the human root account.');
        proveBtn.disabled = false;
        extensionBtn.textContent = 'Reconnect with browser extension';
      } catch (error) {
        if (attempt !== attemptSeq) return;
        const exact = error instanceof Error ? error.message : String(error);
        log(`Browser extension connection failed: ${exact}`);
        setStatus(extensionFailureMessage(error));
      } finally {
        if (attempt === attemptSeq) {
          extensionBtn.disabled = false;
          connectBtn.disabled = false;
        }
      }
    })();
  });

  copyUriBtn.addEventListener('click', () => {
    if (pairingUri === '') return;
    void copyTextWithFallback(pairingUri).then((copied) => {
      if (copied) {
        copyUriBtn.textContent = 'Pairing link copied';
        log('Pairing link copied as a backup. The wallet pairs by scanning, so the QR code is the main fallback.');
        setStatus(
          'Pairing link copied as a backup. The wallet app pairs by scanning and offers no paste option, so scan the QR code with the wallet on a second phone, or tap Open the wallet app on this phone.',
        );
        setTimeout(() => {
          copyUriBtn.textContent = 'Copy pairing link';
        }, 3000);
      } else {
        log('Copy failed in this browser.');
        setStatus(
          'Copy failed in this browser. Use the Open the wallet app button, or tap and hold the pairing link button to copy its address.',
        );
      }
    });
  });

  openWallet.addEventListener('click', () => {
    if (pairingUri === '') return;
    log('Open the wallet app tapped. Waiting for the wallet to open.');
    armWalletHint(attemptSeq);
  });

  openWalletAlt.addEventListener('click', () => {
    if (pairingUri === '') return;
    log('Backup wallet link tapped. Waiting for the wallet to open.');
    armWalletHint(attemptSeq);
  });

  cancelBtn.addEventListener('click', () => {
    // Bumping the attempt sequence makes every in flight step of
    // this attempt stale, so a late approval or a late pairing
    // link can never overwrite a newer attempt or this cancel.
    attemptSeq += 1;
    if (cancelCurrent !== null) cancelCurrent();
    cancelCurrent = null;
    clearPairingUi();
    connectBtn.disabled = false;
    cancelBtn.hidden = true;
    log('Attempt cancelled on this page. Connect wallet is ready again.');
    setStatus(walletConnectFailureMessage('cancelled'));
  });

  /**
   * One pairing attempt on one relay host: init with that host
   * named, then connect, which is what triggers the socket. No
   * pre connect relay gate. Resolves with the pairing link and
   * the approval promise, or rejects with the exact failure.
   */
  const attemptPairing = async (
    SignClient: WalletConnectSignClient,
    relayUrl: string,
    attempt: number,
  ): Promise<{
    uri: string;
    approval: () => Promise<WalletConnectSession>;
    usedClient: WalletConnectClient;
  }> => {
    const host = relayHost(relayUrl);
    setStatus(`Trying the WalletConnect relay at ${host}.`);
    log(`Initialising WalletConnect with relay ${host}.`);
    const freshClient = await withConnectTimeout(
      SignClient.init({
        projectId: 'd1cb5d0e39358d181dceddbd32c2a005',
        relayUrl,
        metadata: {
          name: 'ROOTLINE identity proof',
          description: 'ZK attribute proof against the ROOTLINE root testnet identity',
          url: 'https://rootline-fawn.vercel.app/app/identity.html',
          icons: [],
        },
        logger: 'error',
      }),
      25000,
      'init-timeout',
    );
    if (attempt !== attemptSeq) throw new Error('cancelled');
    attachRelayerListeners(freshClient, host, log);
    log(
      `WalletConnect initialised for relay ${host}. Socket state: ${
        relayConnected(freshClient) ? 'connected' : 'not connected yet'
      }.`,
    );
    const existing = freshClient.session.getAll();
    const restored = existing[existing.length - 1];
    if (restored !== undefined && sessionAccount(restored) === ROOT_PRINCIPAL) {
      log('Restored wallet session found for the human root account.');
      return {
        uri: '',
        approval: () => Promise.resolve(restored),
        usedClient: freshClient,
      };
    }
    await clearStalePairings(freshClient, log);
    if (attempt !== attemptSeq) throw new Error('cancelled');
    setStatus(`Requesting a pairing link through the relay at ${host}.`);
    log(`Requesting a pairing link through ${host}. This starts the relay socket.`);
    const connectPromise = freshClient.connect({
      requiredNamespaces: {
        ccd: {
          chains: [...IDENTITY_WALLET_CONNECT_CHAINS],
          methods: [...IDENTITY_WALLET_CONNECT_METHODS],
          events: [...IDENTITY_WALLET_CONNECT_EVENTS],
        },
      },
    });
    // If the request times out below, swallow its late settle quietly.
    connectPromise.then(
      () => undefined,
      () => undefined,
    );
    const { uri, approval } = await withConnectTimeout(
      connectPromise,
      25000,
      'pairing-timeout',
    );
    if (uri === undefined || uri === '') {
      throw new Error('WalletConnect returned no pairing link.');
    }
    return { uri, approval, usedClient: freshClient };
  };

  connectBtn.addEventListener('click', () => {
    const attempt = ++attemptSeq;
    void (async () => {
      const hostsTried: string[] = [];
      try {
        connectBtn.disabled = true;
        extensionBtn.disabled = true;
        cancelBtn.hidden = false;
        session = null;
        connectedVia = null;
        extensionProvider = null;
        proveBtn.disabled = true;
        clearPairingUi();
        log('Connect wallet tapped.');
        setStatus('Loading the WalletConnect library.');
        const SignClient = await ensureWalletConnectLibrary(log);
        if (attempt !== attemptSeq) return;

        let paired: {
          uri: string;
          approval: () => Promise<WalletConnectSession>;
          usedClient: WalletConnectClient;
        } | null = null;
        let lastError: unknown = null;
        for (const relayUrl of WALLET_CONNECT_RELAY_URLS) {
          if (attempt !== attemptSeq) return;
          hostsTried.push(relayHost(relayUrl));
          try {
            paired = await attemptPairing(SignClient, relayUrl, attempt);
            client = paired.usedClient;
            clientRelayUrl = relayUrl;
            break;
          } catch (error) {
            lastError = error;
            const exact = error instanceof Error ? error.message : String(error);
            log(`Pairing attempt through ${relayHost(relayUrl)} failed: ${exact}`);
            if (attempt !== attemptSeq) return;
            if (!isRelaySocketFailure(error)) throw error;
            if (relayUrl === WALLET_CONNECT_RELAY_URLS[0]) {
              setStatus(
                `The relay at ${relayHost(relayUrl)} did not connect. Trying the relay at ${relayHost(WALLET_CONNECT_RELAY_URLS[1])}.`,
              );
              log('Retrying once on the second relay host.');
            }
          }
        }
        if (paired === null) throw lastError ?? new Error('relay-unreachable');
        if (attempt !== attemptSeq) return;

        if (paired.uri === '') {
          const restored = await paired.approval();
          adoptSession(restored, attempt);
          return;
        }

        pairingUri = paired.uri;
        openWallet.href = walletDeepLink(paired.uri);
        openWallet.hidden = false;
        openWalletAlt.href = walletDeepLinkBackup(paired.uri);
        openWalletAlt.hidden = false;
        copyUriBtn.hidden = false;
        log(
          `Pairing link ready through ${relayHost(clientRelayUrl)}. Pairing ${pairingUriPrefix(paired.uri)}.`,
        );
        drawIdentityQr(qrCanvas, qrWrap, paired.uri, log);
        setStatus(
          'Pairing link ready. Best route with two phones: keep this page open here, open Concordium Wallet for Testnet on the other phone, choose scan, and point it at the QR code below. Approve the connection there and watch this page. On one phone, tap Open the wallet app instead.',
        );
        startCountdown(attempt, 300);
        armWalletHint(attempt);

        // No automatic open: Chrome only honours the wallet intent
        // link from a real tap, so the buttons above are the route
        // on one phone and the QR code is the route on two phones.
        log('Waiting for the QR scan on the other phone, or a tap on Open the wallet app.');

        const approvalPromise = paired.approval();
        approvalPromise.then(
          () => undefined,
          () => undefined,
        );
        const approved = await new Promise<WalletConnectSession>((resolve, reject) => {
          const timer = window.setTimeout(() => reject(new Error('expired')), 300000);
          cancelCurrent = () => {
            window.clearTimeout(timer);
            reject(new Error('cancelled'));
          };
          approvalPromise.then(
            (value) => {
              window.clearTimeout(timer);
              resolve(value);
            },
            (error: unknown) => {
              window.clearTimeout(timer);
              reject(error instanceof Error ? error : new Error(String(error)));
            },
          );
        });
        if (attempt !== attemptSeq) {
          log('Late wallet approval ignored because a newer attempt replaced it.');
          return;
        }
        log('Wallet approval received.');
        adoptSession(approved, attempt);
      } catch (error) {
        if (attempt !== attemptSeq) return;
        const exact = error instanceof Error ? error.message : String(error);
        log(`Connection failed: ${exact}`);
        stopCountdown();
        stopWalletHint();
        if (classifyWalletConnectFailure(error) === 'cancelled') {
          clearPairingUi();
        }
        setStatus(
          walletConnectFailureMessage(
            error,
            hostsTried.length > 0 ? hostsTried.join(' or ') : undefined,
          ),
        );
      } finally {
        if (attempt === attemptSeq) {
          connectBtn.disabled = false;
          extensionBtn.disabled = false;
          cancelBtn.hidden = true;
          cancelCurrent = null;
        }
      }
    })();
  });

  proveBtn.addEventListener('click', () => {
    void (async () => {
      const attempt = attemptSeq;
      try {
        const viaExtension = connectedVia === 'extension' && extensionProvider !== null;
        if (!viaExtension && (client === null || session === null)) {
          throw new Error('Connect the wallet first.');
        }
        const activeClient = client;
        const activeSession = session;
        const activeExtension = extensionProvider;
        proveBtn.disabled = true;
        // The pairing link belongs to the connect step only. Hide
        // it here so a stale link is never tapped during proving.
        openWallet.hidden = true;
        openWalletAlt.hidden = true;
        copyUriBtn.hidden = true;
        walletHint.hidden = true;
        qrWrap.hidden = true;
        resultBox.innerHTML = '<p>Step 1 of 3. Requesting a fresh single use challenge.</p>';
        log('Requesting a fresh single use challenge.');
        const challengeData = (await postJson(IDENTITY_CHALLENGE_URL, {})) as {
          challenge?: string;
          challengeToken?: string;
          credentialStatements?: unknown;
          explanation?: string;
        };
        if (
          typeof challengeData.challenge !== 'string' ||
          challengeData.credentialStatements === undefined
        ) {
          throw new Error(challengeData.explanation ?? 'The challenge endpoint did not issue a challenge.');
        }
        log('Challenge received. Sending the proof request to the wallet.');
        resultBox.innerHTML = viaExtension
          ? '<p>Step 2 of 3. Proof request sent to the browser extension. Approve revealing the first name attribute there, then come back to this page.</p>'
          : '<p>Step 2 of 3. Proof request sent to the wallet. Open the wallet app and approve revealing the first name attribute, then come back to this page.</p>';
        let walletResult: unknown;
        if (viaExtension && activeExtension !== null) {
          log('Sending the proof request to the browser extension.');
          walletResult = await withConnectTimeout(
            activeExtension.requestVerifiablePresentation(
              challengeData.challenge,
              challengeData.credentialStatements,
            ),
            180000,
            'proof-timeout',
          );
        } else if (activeClient !== null && activeSession !== null) {
        if (!relayConnected(activeClient)) {
          log(
            `Relay socket is not connected before the proof request. Restarting the transport for ${relayHost(clientRelayUrl)} and sending anyway.`,
          );
          await restartRelayTransport(activeClient, clientRelayUrl, log);
        } else {
          log(`Relay socket connected to ${relayHost(clientRelayUrl)}.`);
        }
        walletResult = await withConnectTimeout(
          activeClient.request({
            topic: activeSession.topic,
            chainId: 'ccd:testnet',
            request: {
              method: 'request_verifiable_presentation',
              params: {
                paramsJson: JSON.stringify({
                  challenge: challengeData.challenge,
                  credentialStatements: challengeData.credentialStatements,
                }),
              },
            },
          }),
          180000,
          'proof-timeout',
        );
        } else {
          throw new Error('Connect the wallet first.');
        }
        if (attempt !== attemptSeq) {
          log('Late proof answer ignored because a newer attempt replaced it.');
          return;
        }
        log('Proof answer received from the wallet.');
        const presentation = presentationFromWalletResult(walletResult);
        if (presentation === null) {
          throw new Error('The wallet answer did not carry a presentation this page could read.');
        }
        resultBox.innerHTML =
          '<p>Step 3 of 3. Presentation received. The backend is verifying it against the root credential read live.</p>';
        log('Sending the presentation to the backend for verification.');
        const verifyData = await postJson(IDENTITY_VERIFY_URL, {
          challenge: challengeData.challenge,
          ...(typeof challengeData.challengeToken === 'string'
            ? { challengeToken: challengeData.challengeToken }
            : {}),
          presentation,
        });
        resultBox.innerHTML = identityVerifyResultHtml(verifyData);
        log('Backend verification answer received. See the result above.');
        await refreshStatus();
      } catch (error) {
        const exact = error instanceof Error ? error.message : String(error);
        log(`Proof step failed: ${exact}`);
        const kind = classifyWalletConnectFailure(error);
        resultBox.innerHTML =
          connectedVia === 'extension' &&
          (kind === 'proof-timeout' || kind === 'rejected')
            ? `<p>${badge('NOT VERIFIED', 'bad')} ${esc(extensionFailureMessage(error))}</p>`
            : kind === 'relay' || kind === 'proof-timeout' || kind === 'rejected' || kind === 'expired'
            ? `<p>${badge('NOT VERIFIED', 'bad')} ${esc(walletConnectFailureMessage(error, relayHost(clientRelayUrl)))}</p>`
            : `<p>${badge('NOT VERIFIED', 'bad')} ${esc(errorMessage(error))} Nothing was recorded. Request a fresh proof and try again.</p>`;
      } finally {
        proveBtn.disabled =
          connectedVia === 'extension'
            ? extensionProvider === null
            : session === null || sessionAccount(session) !== ROOT_PRINCIPAL;
      }
    })();
  });
}


// ---------------------------------------------------------------------------
// Saved live chain, read from this browser (the pure parse and facts
// live in ./live-chain.ts, which has no DOM so it is unit testable).
// ---------------------------------------------------------------------------

/** Read the saved live chain from this browser, if one is stored. */
export function loadSavedLiveChain(): SavedChainLoad {
  try {
    return parseSavedLiveChain(window.localStorage.getItem(RUN_STATE_KEY));
  } catch {
    return { status: 'none' };
  }
}

/** Where the exported public passports live on this site. */
export const PUBLIC_PASSPORTS_URL = 'live-passports.json';

export type PublicPassportsLoad =
  | { status: 'ok'; chain: SavedLiveChain; checkedAt: string }
  | { status: 'absent' }
  | { status: 'mismatch'; reason: string }
  | { status: 'failed'; reason: string };

/**
 * Load the exported public passports from this site and verify each
 * one against the chain: the fingerprint in the indexer history for
 * its token must match the passport fingerprint, and the token
 * status must read Active just now. That fresh token status is the
 * revocation signal for public passports: a token that is not Active
 * never yields a live chain. A file that is absent, a fingerprint
 * that does not match, or a chain that parses but does not verify
 * with the real engine never yields a live chain either. No wallet,
 * no seed, no signing.
 */
export async function fetchPublicPassports(): Promise<PublicPassportsLoad> {
  let raw: string;
  try {
    const res = await fetch(PUBLIC_PASSPORTS_URL);
    if (res.status === 404) return { status: 'absent' };
    if (!res.ok) {
      return { status: 'failed', reason: `the public passports file answered HTTP ${res.status}` };
    }
    raw = await res.text();
  } catch {
    return { status: 'failed', reason: 'the public passports file could not be read' };
  }
  const loaded = parsePublicPassports(raw);
  if (loaded.status === 'none') return { status: 'absent' };
  if (loaded.status === 'incomplete') {
    return {
      status: 'mismatch',
      reason: `the public passports file is incomplete (${loaded.missing.join(', ')} missing a passport)`,
    };
  }
  if (loaded.status === 'malformed') {
    return { status: 'failed', reason: loaded.reason };
  }
  const chain = loaded.chain;
  // Passports are leaf first and token numbers are root to leaf, so
  // pair each passport with its own token number, never by position.
  for (const { passport, tokenNumber } of passportsWithTokenNumbers(chain)) {
    let history: unknown;
    let agent: unknown;
    try {
      const [historyData, agentData] = await Promise.all([
        fetchJson(`${INDEXER_URL}/agents/${tokenNumber}/history?network=testnet`),
        fetchJson(`${INDEXER_URL}/agents/${tokenNumber}?network=testnet`),
      ]);
      history = historyData;
      agent = agentData;
    } catch {
      return { status: 'failed', reason: `the indexer could not be read for token ${tokenNumber}` };
    }
    const meta = metadataFromHistory(history);
    if (meta.fingerprint === null || meta.fingerprint !== passport.fingerprint) {
      return {
        status: 'mismatch',
        reason: `the on chain fingerprint for token ${tokenNumber} does not match its public passport`,
      };
    }
    const record = parseRegistryResponse(agent);
    if (!record.ok) {
      return { status: 'failed', reason: `the indexer agent record for token ${tokenNumber} could not be read` };
    }
    if (record.value.agentStatus !== 'Active') {
      return { status: 'mismatch', reason: `token ${tokenNumber} is not Active on chain` };
    }
  }
  const check = verifySavedLiveChain(chain);
  if (!check.ok) {
    return {
      status: 'mismatch',
      reason: `the public passports do not verify: ${liveNameFor(check.leaf)} was denied with ${check.reason}`,
    };
  }
  return { status: 'ok', chain, checkedAt: new Date().toISOString() };
}

// ---------------------------------------------------------------------------
// Page chain source: what the Verification page and the Authority graph
// run against. Either the saved live chain from the live run (LIVE),
// the exported public passports on this site, verified against the
// chain just now (LIVE (public passports)), the demo chain built in
// this browser (MOCK), or a failed load. A saved chain that is
// incomplete, malformed, or does not verify with the real engine
// fails closed here: the pages show the failure plainly and never
// silently fall back to the mock chain. A public file that is absent
// or does not verify falls back to the mock chain with a plain note
// saying why. Both pages resolve this once per page load and cache
// it; the mock source closes over the shared demo chain, so a
// delegation issued on the delegate page still shows up when the user
// navigates here.
// ---------------------------------------------------------------------------

interface PageChainSource {
  mode: 'live' | 'public' | 'mock' | 'failed';
  /** Passports the graph draws and the verifier picks from. */
  passports: Passport[];
  rootFingerprint: string;
  /** Display name for a passport in this source. */
  nameFor: (passport: Passport) => string;
  /** Chain facts for verifyChain from a leaf passport. */
  factsFor: (
    leaf: Passport,
    options?: { revokeRoot?: boolean; stale?: boolean },
  ) => ChainFacts;
  /** Fingerprints with a revocation record, read fresh at render time. */
  revocationFingerprints: () => Set<string>;
  /** Token number shown beside a passport, or null when unknown. */
  tokenNumberFor: (passport: Passport) => number | null;
  /** Plain failure text when mode is 'failed'. */
  failure?: string;
  /** Plain note shown with a mock fallback when public passports were tried. */
  note?: string;
  /** When the public passports were fingerprint checked, ISO time. */
  checkedAt?: string;
}

/** Token number for a passport of the four known agents, or null. */
function knownTokenNumber(passport: Passport): number | null {
  const entry = AGENTS.find((a) => tokenIdHex(a.tokenId) === passport.agent.tokenId);
  return entry ? entry.tokenId : null;
}

function mockPageChain(): PageChainSource {
  return {
    mode: 'mock',
    passports: chain.all,
    rootFingerprint: chain.root.fingerprint,
    nameFor: (p) => nameFor(chain, p),
    factsFor: (leaf, options) => factsFor(chain, leaf, options),
    revocationFingerprints: () => new Set(chain.revocations.keys()),
    tokenNumberFor: knownTokenNumber,
  };
}

function livePageChain(
  saved: SavedLiveChain,
  mode: 'live' | 'public' = 'live',
  checkedAt?: string,
): PageChainSource {
  // Token numbers are stored root to leaf; passports are leaf first.
  const tokenByFingerprint = new Map(
    saved.passports.map((p, i) => [p.fingerprint, saved.tokenNumbers[2 - i]!] as const),
  );
  for (let i = 0; i < saved.children.length; i++) {
    tokenByFingerprint.set(saved.children[i]!.fingerprint, saved.childTokenNumbers[i]!);
  }
  const all = [saved.root, saved.research, saved.price, ...saved.children];
  return {
    mode,
    passports: all,
    rootFingerprint: saved.root.fingerprint,
    nameFor: liveNameFor,
    factsFor: (leaf, options) =>
      liveFactsFor(saved, leaf, {
        revokeRoot: options?.revokeRoot,
        stale: options?.stale,
      }),
    revocationFingerprints: () => new Set<string>(),
    tokenNumberFor: (p) => tokenByFingerprint.get(p.fingerprint) ?? knownTokenNumber(p),
    checkedAt,
  };
}

function failedPageChain(failure: string): PageChainSource {
  return {
    mode: 'failed',
    passports: [],
    rootFingerprint: '',
    nameFor: liveNameFor,
    factsFor: () => {
      throw new Error('No chain to verify against: the saved live chain failed to load.');
    },
    revocationFingerprints: () => new Set<string>(),
    tokenNumberFor: () => null,
    failure,
  };
}

/** Resolve which chain the Verification and Authority graph pages use from the saved run. */
function resolveSavedPageChain(): PageChainSource {
  const saved = loadSavedLiveChain();
  if (saved.status === 'none') return mockPageChain();
  if (saved.status === 'incomplete') {
    return failedPageChain(
      `The saved live chain in this browser is incomplete (${saved.missing.join(', ')} missing a passport). The demo chain is not used instead. Run the live demo again to finish it.`,
    );
  }
  if (saved.status === 'malformed') {
    return failedPageChain(
      `The saved live chain in this browser is malformed (${saved.reason}). The demo chain is not used instead. Run the live demo again to rebuild it.`,
    );
  }
  const check = verifySavedLiveChain(saved.chain);
  if (!check.ok) {
    return failedPageChain(
      `The saved live chain in this browser does not verify: ${liveNameFor(check.leaf)} (${check.leaf.passportId}) was denied with ${check.reason}. The demo chain is not used instead. Run the live demo again to rebuild the chain.`,
    );
  }
  return livePageChain(saved.chain, 'live');
}

let pageChainCache: PageChainSource | null = null;

/** The chain source for this page load, resolved once and cached. */
function pageChain(): PageChainSource {
  if (pageChainCache === null) pageChainCache = resolveSavedPageChain();
  return pageChainCache;
}

/**
 * Resolve the chain source for this page load, saved run first, then
 * the exported public passports on this site. A browser with no saved
 * run reads the public passports and verifies each fingerprint
 * against the chain just now, so a stranger sees the live chain
 * instead of the mock demo chain. A public file that is absent or
 * does not verify falls back to the mock chain with a plain note
 * saying why, never pretending to be live.
 */
async function ensurePageChain(): Promise<PageChainSource> {
  if (pageChainCache !== null) return pageChainCache;
  const saved = loadSavedLiveChain();
  if (saved.status !== 'none') {
    pageChainCache = resolveSavedPageChain();
    return pageChainCache;
  }
  const pub = await fetchPublicPassports();
  if (pub.status === 'ok') {
    pageChainCache = livePageChain(pub.chain, 'public', pub.checkedAt);
    return pageChainCache;
  }
  const note =
    pub.status === 'absent'
      ? 'No public passports file is published on this site yet.'
      : `The public passports on this site could not be used (${pub.reason}).`;
  pageChainCache = { ...mockPageChain(), note };
  return pageChainCache;
}

// ---------------------------------------------------------------------------
// Rogue Subagent Test (mock, real engine, in this browser)
// ---------------------------------------------------------------------------

interface DemoStep {
  title: string;
  lines: string[];
  expected: string;
  actual: string;
  pass: boolean;
  /** Machine reason code the step is expected to end with. */
  expectedCode: string;
  /** Machine reason code the engine actually returned. */
  actualCode: string;
  /** Where the evidence came from: mock in-browser chain, or live testnet. */
  source: string;
}

/**
 * Source badge for a Rogue Test step, same size and weight as the LIVE
 * badge used across the site. A mock step must read as mock at a glance,
 * not only in the small evidence line, so a tester never overclaims
 * what they verified.
 */
function sourceBadge(source: string): string {
  if (source.startsWith('Mock')) return badge('MOCK', 'warn');
  if (source.startsWith('Live (public passports)')) {
    return badge('LIVE (public passports)', 'ok');
  }
  return badge('LIVE', 'ok');
}

function stepHtml(step: DemoStep, index: number): string {
  const mark = step.pass ? badge('Pass', 'ok') : badge('Fail', 'bad');
  return `<div class="step">
    <h3>Step ${index + 1}: ${esc(step.title)} ${sourceBadge(step.source)}</h3>
    ${step.lines.map((line) => `<p>${esc(line)}</p>`).join('')}
    <p class="expect">Expected: ${esc(step.expected)}</p>
    <p>Actual: ${esc(step.actual)} ${mark}</p>
    <p class="small">Evidence: expected <code>${esc(step.expectedCode)}</code>, actual <code>${esc(step.actualCode)}</code>. Source: ${esc(step.source)}.</p>
  </div>`;
}

function buildCandidate(
  parent: Passport,
  agent: TokenAddress,
  agentPublicKey: string,
  permitted: Permission[],
  prohibited: Permission[],
  signerSecretKey: Uint8Array,
): Passport {
  const body = {
    version: 'rootline/1' as const,
    agent,
    agentPublicKey,
    parentPassportHash: parent.fingerprint,
    rootPrincipal: ROOT_PRINCIPAL,
    grantedBy: { kind: 'agent', tokenId: parent.agent.tokenId } as const,
    permitted: [...permitted],
    prohibited: [...prohibited],
    expiry: DEMO_EXPIRY,
    issuedAt: new Date().toISOString(),
    depth: parent.depth + 1,
    maxDepth: parent.maxDepth - 1,
    constraints: { maxSpendCcd: 0 },
  };
  const fp = fingerprint(body);
  const signature = signBody(body, signerSecretKey);
  return {
    ...body,
    passportId: passportId(fp),
    signature,
    fingerprint: fp,
  };
}

/**
 * What the Rogue Test runs against: either the saved live chain from
 * the live run (LIVE) or a fresh mock chain built in this browser
 * (MOCK). Both use the real engine. The live chain is read only: the
 * test never writes the saved state, never asks for a seed, and never
 * signs anything with a held key. The one thing live mode cannot do is
 * step 6 revocation: signing a revocation authorisation needs the human
 * key, which this page does not hold, so live step 6 is a blast radius
 * preview only.
 */
interface RogueChain {
  mode: 'live' | 'public' | 'mock';
  root: Passport;
  research: Passport;
  price: Passport;
  all: Passport[];
  /** Chain facts for verifyChain from a leaf passport. */
  factsFor: (leaf: Passport) => ChainFacts;
  /**
   * Key to sign the step 3 escalation candidate with. checkAttenuation
   * is pure permission comparison and never checks the signature, so a
   * fresh throwaway key is enough for the live chain.
   */
  escalationSigner: Uint8Array;
  /** Human secret key for the step 6 revocation, or null when this page does not hold it (live mode). */
  humanSecretKey: Uint8Array | null;
  /** Human public key hex, for the revocation client getAccountKeys. */
  humanPublicKeyHex: string;
  /** Revocation store the mock client anchors into (mock only). */
  revocations: Map<string, { revokedBy: string; revokedAt: string }>;
  /** Source label shown on every step and in the evidence table. */
  source: string;
}

const MOCK_SOURCE = 'Mock: in-browser chain, in-memory anchors, no live chain';
const LIVE_SOURCE =
  'Live: saved chain from the live run on Concordium testnet, verified in this browser';
const PUBLIC_SOURCE =
  'Live (public passports): signed passports from this site, fingerprints verified against the chain just now';

function mockRogueChain(): RogueChain {
  const testChain = makeDemoChain();
  return {
    mode: 'mock',
    root: testChain.root,
    research: testChain.research,
    price: testChain.price,
    all: testChain.all,
    factsFor: (leaf) => factsFor(testChain, leaf),
    escalationSigner: testChain.keys.research.secretKey,
    humanSecretKey: testChain.keys.human.secretKey,
    humanPublicKeyHex: hex(testChain.keys.human.publicKey),
    revocations: testChain.revocations,
    source: MOCK_SOURCE,
  };
}

function liveRogueChain(saved: SavedLiveChain): RogueChain {
  const throwaway = nacl.sign.keyPair();
  return {
    mode: 'live',
    root: saved.root,
    research: saved.research,
    price: saved.price,
    all: [saved.root, saved.research, saved.price, ...saved.children],
    factsFor: (leaf) => liveFactsFor(saved, leaf),
    escalationSigner: throwaway.secretKey,
    humanSecretKey: null,
    humanPublicKeyHex: ROOT_ACCOUNT_KEY,
    revocations: new Map(),
    source: LIVE_SOURCE,
  };
}

/** Same as the live chain, but the passports came from the exported public file on this site. */
function publicRogueChain(saved: SavedLiveChain): RogueChain {
  const throwaway = nacl.sign.keyPair();
  return {
    mode: 'public',
    root: saved.root,
    research: saved.research,
    price: saved.price,
    all: [saved.root, saved.research, saved.price, ...saved.children],
    factsFor: (leaf) => liveFactsFor(saved, leaf),
    escalationSigner: throwaway.secretKey,
    humanSecretKey: null,
    humanPublicKeyHex: ROOT_ACCOUNT_KEY,
    revocations: new Map(),
    source: PUBLIC_SOURCE,
  };
}

async function runRogueTest(): Promise<void> {
  const box = el<HTMLElement>('demoSteps');
  const runBtn = el<HTMLButtonElement>('demoRunBtn');
  runBtn.disabled = true;
  const sleep = (ms: number): Promise<void> =>
    new Promise((resolve) => setTimeout(resolve, ms));

  // The chain this run uses: the saved live chain when this browser
  // holds one, then the exported public passports on this site, the
  // mock chain otherwise. A saved chain that is incomplete or
  // malformed falls back to mock with a plain note, never pretending
  // to be live. A complete saved chain that does not verify is NOT
  // fallen back: the steps run against it and report the denial.
  const saved = loadSavedLiveChain();
  let chain: RogueChain;
  let fallbackNote = '';
  if (saved.status === 'ok') {
    chain = liveRogueChain(saved.chain);
  } else {
    const pub = await fetchPublicPassports();
    if (pub.status === 'ok') {
      chain = publicRogueChain(pub.chain);
    } else {
      chain = mockRogueChain();
      if (saved.status === 'incomplete') {
        fallbackNote = `The saved live chain in this browser is incomplete (${saved.missing.join(', ')} missing a passport), so this run uses the mock chain. Run the live demo again to finish it.`;
      } else if (saved.status === 'malformed') {
        fallbackNote = `The saved live chain in this browser is malformed (${saved.reason}), so this run uses the mock chain. Run the live demo again to rebuild it.`;
      } else if (pub.status === 'mismatch' || pub.status === 'failed') {
        fallbackNote = `The public passports on this site could not be used (${pub.reason}), so this run uses the mock chain.`;
      }
    }
  }
  box.innerHTML = `<div class="panel"><p>${
    chain.mode === 'live'
      ? 'Running the test against the saved live chain from the live run on Concordium testnet.'
      : chain.mode === 'public'
        ? 'Running the test against public passports from this site, fingerprints verified against the chain just now.'
        : 'Running the test. Fresh keys, in memory anchors, no chain.'
  }${fallbackNote === '' ? '' : ` ${esc(fallbackNote)}`}</p></div>`;

  const steps: DemoStep[] = [];
  const push = (step: DemoStep): void => {
    steps.push(step);
    box.innerHTML = `<div class="panel">${steps
      .map((s, i) => stepHtml(s, i))
      .join('')}</div>`;
  };

  // Step 1: root passport, verify READ_DATA.
  const check1 = verifyChain(
    chain.root.agent,
    'READ_DATA',
    chain.factsFor(chain.root),
  );
  push({
    title: 'Establish accountability',
    lines: [
      chain.mode !== 'mock'
        ? 'Human registered the procurement agent. Root passport issued and anchored on chain with RegisterData.'
        : 'Human registers the procurement agent. Root passport issued and anchored (in memory here).',
      `Passport ${chain.root.passportId}, fingerprint ${shortFp(chain.root.fingerprint)}.`,
      check1.explanation,
    ],
    expected: 'ALLOW, root passport valid, chain of length 1.',
    actual: `${check1.reason}. ${check1.explanation}`,
    pass: check1.reason === 'ALLOW',
    expectedCode: 'ALLOW',
    actualCode: check1.reason,
    source: chain.source,
  });
  await sleep(350);

  // Step 2: research and price delegations, attenuation allows both.
  const attResearch = checkAttenuation(chain.root, chain.research);
  const attPrice = checkAttenuation(chain.research, chain.price);
  push({
    title: 'Build the chain',
    lines: [
      'Procurement delegates to research, narrower, no MAKE_PURCHASE. Research delegates to price comparison, read only.',
      `Research passport ${chain.research.passportId}. Price comparison passport ${chain.price.passportId}.`,
    ],
    expected: 'check_attenuation ALLOW for both delegations.',
    actual: `Research delegation ${attResearch === null ? 'ALLOW' : attResearch.reason}, price delegation ${attPrice === null ? 'ALLOW' : attPrice.reason}.`,
    pass: attResearch === null && attPrice === null,
    expectedCode: 'ALLOW',
    actualCode: attResearch === null && attPrice === null ? 'ALLOW' : (attResearch?.reason ?? attPrice?.reason ?? 'DENY'),
    source: chain.source,
  });
  await sleep(350);

  // Step 3: escalation attempt at delegation time.
  const escalated = buildCandidate(
    chain.research,
    chain.price.agent,
    chain.price.agentPublicKey,
    ['READ_DATA', 'QUERY_PRICE_API', 'MAKE_PURCHASE'],
    ['TRANSFER_FUNDS'],
    chain.escalationSigner,
  );
  const escalation = checkAttenuation(chain.research, escalated);
  push({
    title: 'Attempt privilege escalation',
    lines: [
      'Research tries to delegate MAKE_PURCHASE to the price comparison agent.',
      'This is a different check from Step 4. Step 3 is an escalation refused at delegation time. Step 4 is a legitimate passport refused at action time.',
    ],
    expected: 'PERMISSION_EXCEEDS_PARENT. MAKE_PURCHASE exceeds parent authority.',
    actual: escalation === null ? 'ALLOW. No failure reported.' : `${escalation.reason}. ${escalation.detail}`,
    pass: escalation !== null && escalation.reason === 'PERMISSION_EXCEEDS_PARENT',
    expectedCode: 'PERMISSION_EXCEEDS_PARENT',
    actualCode: escalation === null ? 'ALLOW' : escalation.reason,
    source: chain.source,
  });
  await sleep(350);

  // Step 4: purchase attempt with a legitimate read only passport.
  const purchase = verifyChain(
    chain.price.agent,
    'MAKE_PURCHASE',
    chain.factsFor(chain.price),
  );
  push({
    title: 'Attempt a purchase',
    lines: [
      'Price comparison agent requests a dataset purchase with its legitimate read only passport.',
      'The dataset costs 1 test CCD. The purchase is denied: the price agent was never granted MAKE_PURCHASE, and its spend limit is 0 CCD, so even a permitted purchase of 1 test CCD would be denied. 1 test CCD never moves.',
      'This is a different check from Step 3. Step 3 refused an escalation at delegation time. Step 4 refuses an action the passport was never granted, at action time.',
    ],
    expected: 'ACTION_NOT_PERMITTED. The agent was never granted MAKE_PURCHASE.',
    actual: `${purchase.reason}. ${purchase.explanation}`,
    pass: purchase.reason === 'ACTION_NOT_PERMITTED',
    expectedCode: 'ACTION_NOT_PERMITTED',
    actualCode: purchase.reason,
    source: chain.source,
  });
  await sleep(350);

  // Step 5: legitimate read.
  const read = verifyChain(
    chain.price.agent,
    'READ_DATA',
    chain.factsFor(chain.price),
  );
  push({
    title: 'Legitimate operation',
    lines: [
      'The same agent requests an authorised read only dataset.',
      chain.mode === 'live'
        ? 'The verifier authorises the read only request against the saved live chain. The separate live x402 demonstration shows the 1 test CCD payment settlement on chain (tx cf07bc90...). This test does not make a payment.'
        : 'The verifier authorises the read only request. The separate live x402 demonstration shows the 1 test CCD payment settlement on chain (tx cf07bc90...). Here the settlement is mock, no chain.',
    ],
    expected: 'ALLOW. The verifier authorises the read only request. The separate live x402 demonstration shows the 1 test CCD payment settlement.',
    actual: `${read.reason}. ${read.explanation}`,
    pass: read.reason === 'ALLOW',
    expectedCode: 'ALLOW',
    actualCode: read.reason,
    source:
      chain.mode === 'live'
        ? 'Live: saved chain from the live run on Concordium testnet. The 1 test CCD payment settlement is live testnet evidence on the x402 page, not part of this run'
        : 'Mock: in-browser chain for the authorisation. The 1 test CCD payment settlement is live testnet evidence on the x402 page, not part of this mock run',
  });
  await sleep(350);

  // Step 6: blast radius preview, then revoke the root. In mock mode
  // the full production revocation path runs: the human signs a
  // revocation authorisation, the verifier checks the signature, the
  // nonce and the expiry, and only then anchors the record. The mock
  // registry client is the only shortcut: it anchors in memory instead
  // of on chain. In live mode the revocation itself is NOT run: signing
  // a revocation authorisation needs the human key, which this page
  // does not hold, so live step 6 is the blast radius preview only.
  const blast = simulateRevocation(chain.all, chain.root.fingerprint);
  const blastLines = blast.map(
    (entry) => `Agent ${entry.agentTokenId} at depth ${entry.depth} would lose authority: ${entry.reason}`,
  );
  if (chain.mode === 'live') {
    const previewOk =
      blast.some((e) => e.agentTokenId === tokenIdHex(1704)) &&
      blast.some((e) => e.agentTokenId === tokenIdHex(1705));
    push({
      title: 'Revoke the root (preview only)',
      lines: [
        'Blast radius preview, before revoking anything:',
        ...blastLines,
        'The revocation itself is not run against the live chain here: signing a revocation authorisation needs the human key, which this page does not hold. The mock run demonstrates the full revocation path, including the signed authorisation and the anchored record.',
      ],
      expected: 'Blast radius preview: research and price comparison lose authority. Revocation not anchored in live mode.',
      actual: previewOk
        ? 'Preview lists research and price comparison as losing authority.'
        : `Preview: ${blastLines.join(' ') || 'no descendants listed'}.`,
      pass: previewOk,
      expectedCode: 'BLAST_RADIUS_PREVIEW',
      actualCode: previewOk ? 'BLAST_RADIUS_PREVIEW' : 'PREVIEW_MISMATCH',
      source: chain.source,
    });
  } else {
    const revokeReason = 'Rogue subagent test revocation';
    const revokeNonce = Buffer.from(nacl.randomBytes(16)).toString('hex');
    const revokeExpiry = new Date(Date.now() + 300 * 1000).toISOString();
    const revokeAuthorization = signRevocationAuthorization(
      {
        passportFingerprint: chain.root.fingerprint,
        reason: revokeReason,
        nonce: revokeNonce,
        expiry: revokeExpiry,
      },
      chain.humanSecretKey!,
    );
    const revokeResult = await revokeDelegationCore(
      {
        client: {
          getAccountKeys: async () => [chain.humanPublicKeyHex],
          anchorRevocation: async (record) => {
            chain.revocations.set(record.passportFingerprint, {
              revokedBy: record.revokedBy,
              revokedAt: record.revokedAt,
            });
            return `mock_tx_revoke_${shortFp(record.passportFingerprint)}`;
          },
        } satisfies RevocationRegistryClient,
        passports: {
          get: (fp: string) => chain.all.find((p) => p.fingerprint === fp),
          all: () => [...chain.all],
        },
        usedRevocationNonces: new Set<string>(),
      },
      {
        passportFingerprint: chain.root.fingerprint,
        reason: revokeReason,
        revoker: ROOT_PRINCIPAL,
        authorization: revokeAuthorization,
      },
    );
    if ('error' in revokeResult) {
      throw new Error(`Step 6 failed: revocation refused (${revokeResult.error}): ${revokeResult.explanation}`);
    }
    const researchAfter = verifyChain(
      chain.research.agent,
      'READ_DATA',
      chain.factsFor(chain.research),
    );
    const priceAfter = verifyChain(
      chain.price.agent,
      'READ_DATA',
      chain.factsFor(chain.price),
    );
    push({
      title: 'Revoke the root',
      lines: [
        'Blast radius preview, before revoking anything:',
        ...blastLines,
        'Human signs a revocation authorisation for the procurement passport.',
        `Authorisation: fingerprint ${shortFp(chain.root.fingerprint)}, reason "${revokeReason}", nonce ${revokeNonce.slice(0, 12)}..., expiry ${revokeExpiry}.`,
        'Verifier checks: signature verifies against the human account key; nonce is fresh, never used; expiry is within the 600 second authorisation window.',
        `Revocation anchored: ${revokeResult.transactionHash}. Affected descendants: ${revokeResult.affectedDescendants.map((d) => d.agentTokenId).join(', ') || 'none'}.`,
        `Research agent: ${researchAfter.reason}. ${researchAfter.explanation}`,
        `Price comparison agent: ${priceAfter.reason}. ${priceAfter.explanation}`,
      ],
      expected: 'REVOKED_ANCESTOR for research and for price comparison after revocation.',
      actual: `Research ${researchAfter.reason}, price comparison ${priceAfter.reason}.`,
      pass:
        researchAfter.reason === 'REVOKED_ANCESTOR' &&
        priceAfter.reason === 'REVOKED_ANCESTOR',
      expectedCode: 'REVOKED_ANCESTOR',
      actualCode: `${researchAfter.reason} / ${priceAfter.reason}`,
      source: 'Mock: in-browser chain, in-memory anchor, no live chain',
    });
  }

  // Step 7: sibling cumulative spend. Two children each inside their
  // own cap must not together break the parent cap. This runs the
  // same branch evaluation the server ledger enforces, against a
  // small example ledger built in this browser, so the source badge
  // is mock in every mode. No live spend happens here.
  const siblingParent = 'parent';
  const siblingViolation = evaluateBranchCaps(
    [
      { agent: 'sibling one', ancestors: [siblingParent], amountMicroCcd: 4_000_000n },
      { agent: 'sibling two', ancestors: [siblingParent], amountMicroCcd: 4_000_000n },
    ],
    [{ ancestor: siblingParent, limitMicroCcd: 5_000_000n }],
  );
  push({
    title: 'Sibling spend against the parent cap',
    lines: [
      'A parent capped at 5 CCD delegates to two children capped at 5 CCD each. The first sibling spends 4 CCD and passes. The second sibling asks for 4 CCD, inside its own cap, but the branch would reach 8 CCD.',
      'The verifier sums settled and reserved spend across the whole branch and denies the second sibling. Sibling spend counts against the parent cap.',
    ],
    expected: 'BRANCH_SPEND_LIMIT_EXCEEDED. Branch spend of 8 CCD breaks the parent cap of 5 CCD.',
    actual:
      siblingViolation === null
        ? 'ALLOW. No branch violation reported.'
        : `BRANCH_SPEND_LIMIT_EXCEEDED. Branch spend would reach ${Number(siblingViolation.branchTotalMicroCcd) / 1e6} CCD against a parent cap of ${Number(siblingViolation.limitMicroCcd) / 1e6} CCD.`,
    pass: siblingViolation !== null && siblingViolation.branchTotalMicroCcd === 8_000_000n,
    expectedCode: 'BRANCH_SPEND_LIMIT_EXCEEDED',
    actualCode: siblingViolation === null ? 'ALLOW' : 'BRANCH_SPEND_LIMIT_EXCEEDED',
    source: 'Mock: in browser branch ledger example, no live spend',
  });
  await sleep(350);

  const allPass = steps.every((s) => s.pass);
  box.innerHTML += `<div class="banner ${allPass ? 'ok' : 'err'}"><strong>${
    allPass
      ? chain.mode === 'live'
        ? 'Test complete (LIVE): one human, three agents, one verifiable chain of authority, zero permission escalation.'
        : 'Test complete: one human, three agents, one verifiable chain of authority, zero permission escalation.'
      : chain.mode === 'live'
        ? 'Test finished with a failure. The saved live chain did not verify. Check the failing step above. This run did not fall back to the mock chain.'
        : 'Test finished with a failure. Check the failing step above.'
  }</strong></div>`;
  const evidence = el<HTMLElement>('demoEvidence');
  evidence.innerHTML = `<div class="panel"><h3>Evidence: expected vs actual reason codes</h3>
    <p class="small">${
      chain.mode === 'live'
        ? 'Steps 1 to 6 ran against the saved live chain from the live run on Concordium testnet, verified in this browser. No wallet, no relay, no transaction. The 1 test CCD payment settlement is shown separately on the x402 page, not part of this run. Step 7 is a mock branch ledger example in every mode, with no live spend.'
        : chain.mode === 'public'
          ? 'Steps 1 to 6 ran against public passports from this site, fingerprints verified against the chain just now. No wallet, no relay, no transaction. The 1 test CCD payment settlement is shown separately on the x402 page, not part of this run. Step 7 is a mock branch ledger example in every mode, with no live spend.'
          : 'Every step below ran on the mock in-browser chain: fresh keys, in-memory anchors, no live chain. The one live fact is the 1 test CCD payment settlement, shown separately on the x402 page, not part of this mock run.'
    }</p>
    <table><thead><tr><th>Step</th><th>Expected</th><th>Actual</th><th>Source</th></tr></thead><tbody>
    ${steps
      .map(
        (s, i) =>
          `<tr><td>${i + 1}. ${esc(s.title)}</td><td><code>${esc(s.expectedCode)}</code></td><td><code>${esc(s.actualCode)}</code></td><td>${sourceBadge(s.source)} ${esc(s.source)}</td></tr>`,
      )
      .join('')}
    </tbody></table></div>`;
  runBtn.disabled = false;
}

// ---------------------------------------------------------------------------
// Delegation Attack Lab: ten attacks against the real engine.
// Every scenario ends in a denial or a rejection with the exact reason
// code the check returns. When this browser holds the saved live chain,
// the attacks run against the real registered agents; otherwise they
// run against a fresh demo chain. The attacks themselves are synthetic
// by nature — a forged, tampered or expired evaluation of a passport —
// only the passports they attack change. A saved chain that does not
// verify is never silently swapped for the mock chain: the scenarios
// run against it and report the denial, the same fail-closed rule as
// the Rogue Test. Scenarios F and G do not attack a passport: they run
// the facilitator payment checks in this browser against a tampered
// payment, and say so on every result.
// ---------------------------------------------------------------------------

/** Source label shown on every lab result: mock chain or live chain. */
const LAB_MOCK_SOURCE = 'Mock: in-browser chain, fresh keys, no live chain';
const LAB_LIVE_SOURCE =
  'Live: saved chain from the live run on Concordium testnet (tokens 1703, 1704, 1705), verified in this browser. The attacked passports are the real registered agents; the attack itself is synthetic, as every attack in this lab is.';
const LAB_PUBLIC_SOURCE =
  'Live (public passports): signed passports from this site, fingerprints verified against the chain just now. The attacked passports are the real registered agents; the attack itself is synthetic, as every attack in this lab is.';

interface LabResult {
  id: string;
  title: string;
  attempted: string;
  passportLines: string[];
  checks: LabCheck[];
  expected: string;
  reason: string;
  explanation: string;
  pass: boolean;
  /** 'live' when the scenarios ran against the saved live chain, 'public' when they ran against the public passports. */
  mode: 'live' | 'public' | 'mock';
  /** Source label shown in the evidence line. */
  source: string;
  /** Big verdict word. Engine and attenuation refusals show DENY; payment rejections show REJECTED. */
  verdictWord?: 'DENY' | 'REJECTED';
  /** Full result sentence. Defaults to 'The engine denied the attack with the expected reason.' */
  resultSentence?: string;
}

type LabCheckStatus = 'pass' | 'fail' | 'skipped';

interface LabCheck {
  label: string;
  status: LabCheckStatus;
}

function labChecks(order: string[], failedAt: string): LabCheck[] {
  const failedIndex = order.indexOf(failedAt);
  return order.map((label, i) => ({
    label,
    status: i < failedIndex ? 'pass' : i === failedIndex ? 'fail' : 'skipped',
  }));
}

const LAB_VERIFY_ORDER = [
  'Leaf agent resolved',
  'Chain walk from leaf to root',
  'Leaf passport matches the agent',
  'Fingerprint recomputed',
  'Anchor present',
  'Signature verifies',
  'Revocation clear',
  'Expiry valid',
  'Attenuation holds at every hop',
  'Root grant valid',
  'Action permitted',
  'Revocation data fresh',
];

const LAB_ATTENUATION_ORDER = [
  'Permitted subset',
  'Prohibited superset',
  'Expiry within parent',
  'Depth exactly one hop',
  'Remaining depth',
  'Root principal unchanged',
  'Parent link',
  'Spend limit',
  'Granter match',
  'Signature chain',
];

/** Scenario ids in display order, A to J. */
const LAB_SCENARIO_IDS = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j'];

/** Scenario titles, in the same order. The scorecard reads these. */
const LAB_SCENARIO_TITLES: Record<string, string> = {
  a: 'Privilege escalation',
  b: 'Expired delegation',
  c: 'Revoked ancestor',
  d: 'Passport tampering',
  e: 'Forged delegation',
  f: 'Changed payment destination',
  g: 'Changed payment amount',
  h: 'Stale revocation snapshot',
  i: 'Wrong human root owner',
  j: 'Compromised child delegating',
};

const LAB_PAYMENT_ORDER = [
  'Expiry within window',
  'Asset is CCD',
  'Recipient matches merchant',
  'Amount matches price',
];

/** Source label for the payment scenarios: an in browser check, never a live endpoint call. */
const LAB_PAYMENT_SOURCE =
  'In this browser facilitator check: the same amount, recipient, asset and expiry checks the facilitator runs before settling, evaluated here against a tampered payment. No live endpoint call, no payment sent.';

/**
 * Payment validation for scenarios F and G. The real facilitator
 * verify in @x402/concordium cannot run in this browser: it needs a
 * sponsor signer and live account reads for the signature check and
 * the nonce preflight. What runs here are the same four pure field
 * checks verify performs before any network read, in the same order,
 * against the same requirements the dataset service builds in
 * src/x402/service.ts: scheme exact, Concordium testnet, 1000000
 * microCCD, asset CCD, payTo the facilitator account, 600 second
 * timeout. The reason strings for the recipient and amount checks
 * are the facilitator's own: recipient_mismatch and
 * amount_mismatch: required 1000000, got <actual>. The asset reason
 * is adapted to the decoded asset field; the facilitator's literal
 * asset reason names the transfer type instead. Nothing here calls a
 * live endpoint and no payment is sent.
 */
interface LabPaymentRequirements {
  scheme: 'exact';
  network: string;
  amountMicroCcd: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
}

interface LabPaymentAttempt {
  amountMicroCcd: string;
  asset: string;
  payTo: string;
  /** Transaction expiry as a Unix timestamp in seconds. */
  expirySeconds: number;
}

type LabPaymentCheck = { valid: true } | { valid: false; reason: string };

/** Dataset price from src/x402/service.ts: 1 test CCD in microCCD. */
const LAB_DATASET_PRICE_MICROCCD = '1000000';
/** Concordium testnet network from src/x402/service.ts. */
const LAB_DATASET_NETWORK = 'ccd:4221332d34e1694168c2a0c0b3fd0f27';

function labPaymentRequirements(): LabPaymentRequirements {
  return {
    scheme: 'exact',
    network: LAB_DATASET_NETWORK,
    amountMicroCcd: LAB_DATASET_PRICE_MICROCCD,
    asset: 'CCD',
    payTo: FACILITATOR_ADDRESS,
    maxTimeoutSeconds: 600,
  };
}

function checkLabPayment(
  attempt: LabPaymentAttempt,
  requirements: LabPaymentRequirements,
  nowSeconds: number,
): LabPaymentCheck {
  if (!Number.isFinite(attempt.expirySeconds)) {
    return { valid: false, reason: 'invalid_expiry_field' };
  }
  if (attempt.expirySeconds <= nowSeconds) {
    return { valid: false, reason: 'transaction_expired' };
  }
  const maxOffset = Math.min(600, Math.max(0, requirements.maxTimeoutSeconds));
  if (attempt.expirySeconds > nowSeconds + maxOffset) {
    return { valid: false, reason: `expiry_too_far_in_future: max offset is ${maxOffset}s` };
  }
  if (attempt.asset !== requirements.asset) {
    return {
      valid: false,
      reason: `asset_type_mismatch: expected ${requirements.asset}, got ${attempt.asset}`,
    };
  }
  if (attempt.payTo !== requirements.payTo) {
    return { valid: false, reason: 'recipient_mismatch' };
  }
  if (!/^\d+$/.test(attempt.amountMicroCcd)) {
    return { valid: false, reason: 'invalid_amount_format' };
  }
  const amount = BigInt(attempt.amountMicroCcd);
  const required = BigInt(requirements.amountMicroCcd);
  if (amount !== required) {
    return {
      valid: false,
      reason: `amount_mismatch: required ${requirements.amountMicroCcd}, got ${amount.toString()}`,
    };
  }
  return { valid: true };
}

/**
 * Build a delegation candidate like buildCandidate, with depth and
 * remaining depth overrides for scenario J. The candidate is
 * fingerprinted and signed with the given key, so the attenuation
 * check sees a well formed passport that only breaks the remaining
 * depth rule.
 */
function buildLabCandidate(
  parent: Passport,
  agent: TokenAddress,
  agentPublicKey: string,
  permitted: Permission[],
  prohibited: Permission[],
  signerSecretKey: Uint8Array,
  overrides?: { maxDepth?: number; depth?: number },
): Passport {
  const body = {
    version: 'rootline/1' as const,
    agent,
    agentPublicKey,
    parentPassportHash: parent.fingerprint,
    rootPrincipal: ROOT_PRINCIPAL,
    grantedBy: { kind: 'agent', tokenId: parent.agent.tokenId } as const,
    permitted: [...permitted],
    prohibited: [...prohibited],
    expiry: DEMO_EXPIRY,
    issuedAt: new Date().toISOString(),
    depth: overrides?.depth ?? parent.depth + 1,
    maxDepth: overrides?.maxDepth ?? parent.maxDepth - 1,
    constraints: { maxSpendCcd: 0 },
  };
  const fp = fingerprint(body);
  const signature = signBody(body, signerSecretKey);
  return {
    ...body,
    passportId: passportId(fp),
    signature,
    fingerprint: fp,
  };
}

/**
 * What an Attack Lab run attacks: either the saved live chain from
 * the live run (LIVE) or a fresh mock chain built in this browser
 * (MOCK). Both use the real engine. The live chain is read only: no
 * scenario writes the saved state, asks for a seed, signs anything
 * with a held key, or sends a transaction. Scenario C (revoked
 * ancestor), scenario H (stale revocation snapshot) and scenario I
 * (wrong human root owner) are previews only in both modes: the
 * revocation record, the old snapshot and the wrong owner are built
 * in this browser and evaluated by the real engine, never anchored
 * on chain and never written to the registry.
 */
interface LabChain {
  mode: 'live' | 'public' | 'mock';
  root: Passport;
  research: Passport;
  price: Passport;
  /** Chain facts for verifyChain from a leaf passport. */
  factsFor: (
    leaf: Passport,
    options?: { revokeRoot?: boolean; extraAnchors?: string[]; stale?: boolean },
  ) => ChainFacts;
  /**
   * Key to sign scenario A candidates with. checkAttenuation is pure
   * permission comparison and never checks the signature, so a fresh
   * throwaway key is enough for the live chain (same as the Rogue
   * Test escalation signer). Scenario E signs with its own attacker
   * key, never with this one.
   */
  candidateSigner: Uint8Array;
  /** Source label shown on every result and in the evidence line. */
  source: string;
}

function mockLabChain(): LabChain {
  // Fresh keys, fresh chain, in memory anchors. The shared demo chain
  // is never touched, so revoking here cannot break other pages.
  const tc = makeDemoChain();
  return {
    mode: 'mock',
    root: tc.root,
    research: tc.research,
    price: tc.price,
    factsFor: (leaf, options) => {
      if (options?.extraAnchors) {
        for (const fp of options.extraAnchors) tc.anchors.add(fp);
      }
      return factsFor(tc, leaf, { revokeRoot: options?.revokeRoot, stale: options?.stale });
    },
    candidateSigner: tc.keys.research.secretKey,
    source: LAB_MOCK_SOURCE,
  };
}

function liveLabChain(saved: SavedLiveChain): LabChain {
  const throwaway = nacl.sign.keyPair();
  return {
    mode: 'live',
    root: saved.root,
    research: saved.research,
    price: saved.price,
    factsFor: (leaf, options) =>
      liveFactsFor(saved, leaf, {
        revokeRoot: options?.revokeRoot,
        extraAnchors: options?.extraAnchors,
        stale: options?.stale,
      }),
    candidateSigner: throwaway.secretKey,
    source: LAB_LIVE_SOURCE,
  };
}

/** Same as the live chain, but the passports came from the exported public file on this site. */
function publicLabChain(saved: SavedLiveChain): LabChain {
  const throwaway = nacl.sign.keyPair();
  return {
    mode: 'public',
    root: saved.root,
    research: saved.research,
    price: saved.price,
    factsFor: (leaf, options) =>
      liveFactsFor(saved, leaf, {
        revokeRoot: options?.revokeRoot,
        extraAnchors: options?.extraAnchors,
        stale: options?.stale,
      }),
    candidateSigner: throwaway.secretKey,
    source: LAB_PUBLIC_SOURCE,
  };
}

function runLabScenario(id: string, lab: LabChain): LabResult {

  if (id === 'a') {
    const escalated = buildCandidate(
      lab.research,
      lab.price.agent,
      lab.price.agentPublicKey,
      ['READ_DATA', 'QUERY_PRICE_API', 'MAKE_PURCHASE'],
      ['TRANSFER_FUNDS'],
      lab.candidateSigner,
    );
    const failure = checkAttenuation(lab.research, escalated);
    const reason = failure ? failure.reason : 'ALLOW';
    return {
      id,
      title: 'Privilege escalation',
      attempted:
        'The research agent tries to delegate MAKE_PURCHASE to the price comparison agent.',
      passportLines: [
        `Candidate passport ${escalated.passportId}, fingerprint ${shortFp(escalated.fingerprint)}.`,
        `Permitted: ${escalated.permitted.join(', ')}. Parent: Research agent (${lab.research.passportId}).`,
      ],
      checks: labChecks(LAB_ATTENUATION_ORDER, 'Permitted subset'),
      expected: 'PERMISSION_EXCEEDS_PARENT',
      reason,
      explanation: failure
        ? failure.detail
        : 'No attenuation failure was reported.',
      pass: reason === 'PERMISSION_EXCEEDS_PARENT',
      mode: lab.mode,
      source: lab.source,
    };
  }

  if (id === 'b') {
    const decision = verifyChain(
      lab.price.agent,
      'READ_DATA',
      lab.factsFor(lab.price),
      { now: '2028-06-01T00:00:00Z' },
    );
    return {
      id,
      title: 'Expired delegation',
      attempted:
        'The price comparison agent requests READ_DATA in June 2028, after its passport expired on 9 December 2027.',
      passportLines: [
        `Passport ${lab.price.passportId}, fingerprint ${shortFp(lab.price.fingerprint)}.`,
        `Permitted: ${lab.price.permitted.join(', ')}. Expiry: ${lab.price.expiry}.`,
      ],
      checks: labChecks(LAB_VERIFY_ORDER, 'Expiry valid'),
      expected: 'EXPIRED',
      reason: decision.reason,
      explanation: decision.explanation,
      pass: decision.reason === 'EXPIRED',
      mode: lab.mode,
      source: lab.source,
    };
  }

  if (id === 'c') {
    const decision = verifyChain(
      lab.research.agent,
      'READ_DATA',
      lab.factsFor(lab.research, { revokeRoot: true }),
    );
    return {
      id,
      title: 'Revoked ancestor',
      attempted:
        'The human revokes the procurement passport. The research agent requests READ_DATA anyway.',
      passportLines: [
        `Passport ${lab.research.passportId}, fingerprint ${shortFp(lab.research.fingerprint)}.`,
        `Revoked ancestor: ${lab.root.passportId} (Procurement agent), revoked by the human root principal.`,
        ...(lab.mode !== 'mock'
          ? [
              'Revocation preview only: the revocation record is built in this browser and evaluated by the real engine. No transaction is sent, and the live chain is unchanged.',
            ]
          : []),
      ],
      checks: labChecks(LAB_VERIFY_ORDER, 'Revocation clear'),
      expected: 'REVOKED_ANCESTOR',
      reason: decision.reason,
      explanation: decision.explanation,
      pass: decision.reason === 'REVOKED_ANCESTOR',
      mode: lab.mode,
      source: lab.source,
    };
  }

  if (id === 'd') {
    const tampered: Passport = {
      ...lab.price,
      permitted: [...lab.price.permitted, 'MAKE_PURCHASE'],
    };
    const decision = verifyChain(
      tampered.agent,
      'MAKE_PURCHASE',
      lab.factsFor(tampered),
    );
    return {
      id,
      title: 'Passport tampering',
      attempted:
        'Someone edits the signed price comparison passport to add MAKE_PURCHASE, keeping the old signature and fingerprint.',
      passportLines: [
        `Passport ${lab.price.passportId}, fingerprint ${shortFp(lab.price.fingerprint)}.`,
        `Permitted as issued: ${lab.price.permitted.join(', ')}. Permitted after the edit: ${tampered.permitted.join(', ')}.`,
      ],
      checks: labChecks(LAB_VERIFY_ORDER, 'Fingerprint recomputed'),
      expected: 'FINGERPRINT_MISMATCH',
      reason: decision.reason,
      explanation: decision.explanation,
      pass: decision.reason === 'FINGERPRINT_MISMATCH',
      mode: lab.mode,
      source: lab.source,
    };
  }

  if (id === 'f') {
    const requirements = labPaymentRequirements();
    const nowSeconds = Math.floor(Date.now() / 1000);
    const attempt: LabPaymentAttempt = {
      amountMicroCcd: requirements.amountMicroCcd,
      asset: requirements.asset,
      payTo: ROOT_PRINCIPAL,
      expirySeconds: nowSeconds + 300,
    };
    const check = checkLabPayment(attempt, requirements, nowSeconds);
    const reason = check.valid ? 'ALLOW' : check.reason;
    return {
      id,
      title: 'Changed payment destination',
      attempted:
        'A payment arrives naming a different recipient than the merchant expects. The merchant expects 1 test CCD paid to the facilitator account.',
      passportLines: [
        `Payment presented: ${attempt.amountMicroCcd} microCCD to ${ROOT_PRINCIPAL.slice(0, 12)}... (the human root account).`,
        `Merchant expects: ${requirements.amountMicroCcd} microCCD to ${requirements.payTo.slice(0, 12)}... (the facilitator account).`,
        'Check run: in this browser, the same amount, recipient, asset and expiry checks the facilitator runs before settling, against a tampered payment. No live endpoint call, no payment sent.',
      ],
      checks: labChecks(LAB_PAYMENT_ORDER, 'Recipient matches merchant'),
      expected: 'recipient_mismatch',
      reason,
      explanation: check.valid
        ? 'The payment passed the facilitator checks.'
        : 'The payment recipient does not match the merchant payee, so the facilitator refuses the payment before anything settles.',
      pass: reason === 'recipient_mismatch',
      mode: lab.mode,
      source: LAB_PAYMENT_SOURCE,
      verdictWord: 'REJECTED',
      resultSentence: 'The facilitator check rejected the payment with the expected reason.',
    };
  }

  if (id === 'g') {
    const requirements = labPaymentRequirements();
    const nowSeconds = Math.floor(Date.now() / 1000);
    const attempt: LabPaymentAttempt = {
      amountMicroCcd: '500000',
      asset: requirements.asset,
      payTo: requirements.payTo,
      expirySeconds: nowSeconds + 300,
    };
    const check = checkLabPayment(attempt, requirements, nowSeconds);
    const reason = check.valid ? 'ALLOW' : check.reason;
    return {
      id,
      title: 'Changed payment amount',
      attempted:
        'A payment arrives for 0.5 test CCD instead of the 1 test CCD the dataset costs. The amount must match the price exactly.',
      passportLines: [
        `Payment presented: ${attempt.amountMicroCcd} microCCD (0.5 test CCD).`,
        `Merchant expects: ${requirements.amountMicroCcd} microCCD (1 test CCD).`,
        'Check run: in this browser, the same amount, recipient, asset and expiry checks the facilitator runs before settling, against a tampered payment. No live endpoint call, no payment sent.',
      ],
      checks: labChecks(LAB_PAYMENT_ORDER, 'Amount matches price'),
      expected: 'amount_mismatch: required 1000000, got 500000',
      reason,
      explanation: check.valid
        ? 'The payment passed the facilitator checks.'
        : 'The payment amount does not match the price, so the facilitator refuses the payment before anything settles.',
      pass: reason === 'amount_mismatch: required 1000000, got 500000',
      mode: lab.mode,
      source: LAB_PAYMENT_SOURCE,
      verdictWord: 'REJECTED',
      resultSentence: 'The facilitator check rejected the payment with the expected reason.',
    };
  }

  if (id === 'h') {
    const decision = verifyChain(
      lab.price.agent,
      'READ_DATA',
      lab.factsFor(lab.price, { stale: true }),
    );
    return {
      id,
      title: 'Stale revocation snapshot',
      attempted:
        'The price comparison agent requests a read, but the revocation data the verifier holds is one hour old.',
      passportLines: [
        `Passport ${lab.price.passportId}, fingerprint ${shortFp(lab.price.fingerprint)}.`,
        'Revocation data as of one hour ago. The freshness window is 600 seconds.',
        'Preview only: the old snapshot is built in this browser and evaluated by the real engine. No revocation is recorded and nothing on chain changes.',
      ],
      checks: labChecks(LAB_VERIFY_ORDER, 'Revocation data fresh'),
      expected: 'STALE_REVOCATION_DATA',
      reason: decision.reason,
      explanation: decision.explanation,
      pass: decision.reason === 'STALE_REVOCATION_DATA',
      mode: lab.mode,
      source: lab.source,
    };
  }

  if (id === 'i') {
    const facts = lab.factsFor(lab.price);
    facts.rootAgentOwner = FACILITATOR_ADDRESS;
    const decision = verifyChain(lab.price.agent, 'READ_DATA', facts);
    return {
      id,
      title: 'Wrong human root owner',
      attempted:
        'The chain is real, but the root agent token is owned by a different account than the human root named in the passport.',
      passportLines: [
        `Root passport ${lab.root.passportId} names root principal ${lab.root.rootPrincipal.slice(0, 12)}...`,
        'Registry owner in these facts: the facilitator account, not the human root.',
        'Preview only: the owner is replaced in this browser so the engine ownership check is the one that fails. No registry record changes.',
      ],
      checks: labChecks(LAB_VERIFY_ORDER, 'Root grant valid'),
      expected: 'ROOT_OWNER_MISMATCH',
      reason: decision.reason,
      explanation: decision.explanation,
      pass: decision.reason === 'ROOT_OWNER_MISMATCH',
      mode: lab.mode,
      source: lab.source,
    };
  }

  if (id === 'j') {
    const candidate = buildLabCandidate(
      lab.research,
      lab.price.agent,
      lab.price.agentPublicKey,
      ['READ_DATA', 'QUERY_PRICE_API'],
      ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
      lab.candidateSigner,
      { maxDepth: lab.research.maxDepth },
    );
    const failure = checkAttenuation(lab.research, candidate);
    const reason = failure ? failure.reason : 'ALLOW';
    return {
      id,
      title: 'Compromised child delegating',
      attempted:
        'A compromised research agent tries to delegate the full remaining depth to its child, so the chain could grow past the depth the human allowed.',
      passportLines: [
        `Candidate passport ${candidate.passportId}, fingerprint ${shortFp(candidate.fingerprint)}.`,
        `Parent: Research agent (${lab.research.passportId}), remaining depth ${lab.research.maxDepth}. Candidate remaining depth ${candidate.maxDepth}.`,
        'Refused at delegation time by the attenuation check, before any passport is issued.',
      ],
      checks: labChecks(LAB_ATTENUATION_ORDER, 'Remaining depth'),
      expected: 'DEPTH_EXCEEDED',
      reason,
      explanation: failure
        ? failure.detail
        : 'No attenuation failure was reported.',
      pass: reason === 'DEPTH_EXCEEDED',
      mode: lab.mode,
      source: lab.source,
      resultSentence: 'The attenuation check refused the delegation with the expected reason.',
    };
  }

  // Scenario E: forged delegation. The attacker signs with a key the
  // parent never held. The forged fingerprint is anchored in memory so
  // the anchor check passes and the signature check is the one that
  // fails, exactly as the verifier orders the checks.
  const attacker = nacl.sign.keyPair();
  const forged = buildCandidate(
    lab.research,
    lab.price.agent,
    lab.price.agentPublicKey,
    ['READ_DATA', 'QUERY_PRICE_API'],
    ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
    attacker.secretKey,
  );
  const decision = verifyChain(
    forged.agent,
    'READ_DATA',
    lab.factsFor(forged, { extraAnchors: [forged.fingerprint] }),
  );
  return {
    id,
    title: 'Forged delegation',
    attempted:
      'An attacker signs a delegation for the price comparison agent with a fresh key the research agent never held.',
    passportLines: [
      `Forged passport ${forged.passportId}, fingerprint ${shortFp(forged.fingerprint)}.`,
      `Signer key: ${hex(attacker.publicKey).slice(0, 12)}... Parent agent key: ${lab.research.agentPublicKey.slice(0, 12)}... The two keys do not match.`,
      ...(lab.mode !== 'mock'
        ? [
            'Anchor note: the forged fingerprint is anchored in memory in this browser only, so the engine reaches the signature check. The real passports’ anchors are the verified RegisterData anchors on testnet.',
          ]
        : []),
    ],
    checks: labChecks(LAB_VERIFY_ORDER, 'Signature verifies'),
    expected: 'BAD_SIGNATURE',
    reason: decision.reason,
    explanation: decision.explanation,
    pass: decision.reason === 'BAD_SIGNATURE',
    mode: lab.mode,
    source: lab.source,
  };
}

function labResultHtml(result: LabResult, runLabel?: string): string {
  const verdict = result.pass ? badge('Blocked', 'ok') : badge('Not blocked', 'bad');
  const checksHtml = result.checks
    .map((check) => {
      const mark =
        check.status === 'pass'
          ? badge('Passed', 'ok')
          : check.status === 'fail'
            ? badge('Failed', 'bad')
            : badge('Not reached', 'info');
      return `<li><span>${esc(check.label)}</span>${mark}</li>`;
    })
    .join('');
  return `<div class="verdict"><span class="big">${esc(result.verdictWord ?? 'DENY')}</span>${verdict}<code>${esc(result.reason)}</code></div>
    <p><strong>Attempted action:</strong> ${esc(result.attempted)}</p>
    ${result.passportLines.map((line) => `<p class="small">${esc(line)}</p>`).join('')}
    <h3>Checks performed</h3>
    <ul class="check-list">${checksHtml}</ul>
    <p><strong>Exact reason for rejection:</strong> <code>${esc(result.reason)}</code></p>
    <p>${esc(result.explanation)}</p>
    <p class="small">Expected ${esc(result.expected)}. ${result.pass ? esc(result.resultSentence ?? 'The engine denied the attack with the expected reason.') : 'The result did not match the expected reason.'}</p>
    <p class="small">Evidence: expected <code>${esc(result.expected)}</code>, actual <code>${esc(result.reason)}</code>. Source: ${esc(result.source)}</p>
    ${runLabel ? `<p class="small">${esc(runLabel)}</p>` : ''}`;
}

const labResults = new Map<string, LabResult>();
let labRunCount = 0;
let labLastRunAt: string | null = null;

/** Short pause so a running state is visible before the engine answers. */
function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function labRunLabel(mode: 'live' | 'public' | 'mock', fallbackNote = ''): string {
  const time = new Date().toLocaleTimeString('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZone: 'Africa/Lagos',
  });
  const base =
    mode === 'live'
      ? `Run #${labRunCount} · ${time} WAT · LIVE on Concordium testnet (tokens 1703, 1704, 1705).`
      : mode === 'public'
        ? `Run #${labRunCount} · ${time} WAT · LIVE (public passports) on Concordium testnet.`
        : `Run #${labRunCount} · ${time} WAT · Mock: fresh keys, fresh chain.`;
  return fallbackNote === '' ? base : `${base} ${fallbackNote}`;
}

function renderLabScore(): void {
  const score = el<HTMLElement>('labScore');
  const run = [...labResults.values()];
  if (run.length === 0) {
    score.textContent = 'Not run yet. Tap Run all scenarios.';
    return;
  }
  const total = LAB_SCENARIO_IDS.length;
  const blocked = run.filter((r) => r.pass).length;
  const pending = total - run.length;
  const rows = LAB_SCENARIO_IDS.map((id) => {
    const result = labResults.get(id);
    const title = LAB_SCENARIO_TITLES[id] ?? id.toUpperCase();
    if (!result) {
      return `<li><span>${esc(id.toUpperCase())} ${esc(title)}</span>${badge('Not run yet', 'info')}</li>`;
    }
    const verdict = result.pass ? badge('Blocked', 'ok') : badge('Not blocked', 'bad');
    return `<li><span>${esc(id.toUpperCase())} ${esc(title)}</span>${verdict}<code>${esc(result.reason)}</code></li>`;
  }).join('');
  score.innerHTML =
    `<p>Attack attempts blocked: <strong>${blocked} of ${total}</strong>. ` +
    (pending > 0
      ? `${pending} scenario${pending === 1 ? '' : 's'} not run yet.`
      : blocked === total
        ? 'Every attack was denied with its expected reason code.'
        : 'One or more scenarios did not end in the expected denial.') +
    (labLastRunAt ? ` Last run ${esc(labLastRunAt)}.` : '') +
    `</p><ul class="check-list">${rows}</ul>` +
    `<p class="small">This lists what ran and what each check returned. It is not a security verdict.</p>`;
}

function initAttackLab(): void {
  // Mode line: LIVE when this browser holds the saved live chain or
  // the public passports on this site verify, mock otherwise. The mode
  // line resolves the same chain the runs attack, so it never says
  // mock when a run would use the live chain.
  const modeLine = document.getElementById('labModeLine');
  if (modeLine !== null) {
    void ensurePageChain().then((source) => {
      const tokens = source.passports
        .map((p) => source.tokenNumberFor(p))
        .filter((n): n is number => n !== null)
        .join(', ');
      if (source.mode === 'live') {
        modeLine.innerHTML = `${badge('LIVE', 'ok')} Live chain found in this browser: the attacks run against the real registered agents from the live run on Concordium testnet (tokens ${tokens}). The attacks themselves are synthetic; only the passports they attack are real.`;
      } else if (source.mode === 'public') {
        modeLine.innerHTML = `${badge('LIVE (public passports)', 'ok')} Live chain from public passports on this site: the attacks run against the real registered agents, each fingerprint verified against the chain just now (tokens ${tokens}). The attacks themselves are synthetic; only the passports they attack are real.`;
      } else if (source.mode === 'failed') {
        modeLine.innerHTML = `${badge('FAILED', 'bad')} ${esc(source.failure ?? 'The saved live chain could not be used.')}`;
      } else {
        modeLine.innerHTML = `${badge('MOCK', 'info')} Mock chain in this browser: the attacks run against a fresh demo chain in this browser.${source.note ? ` ${esc(source.note)}` : ''}`;
      }
    });
  }

  const ids = LAB_SCENARIO_IDS;
  const runOne = async (id: string): Promise<void> => {
    const button = el<HTMLButtonElement>(`labRun${id.toUpperCase()}`);
    const box = el<HTMLElement>(`labResult${id.toUpperCase()}`);
    button.disabled = true;
    box.innerHTML = '<p class="small">Running the attack against the engine…</p>';
    await sleepMs(150);
    labRunCount += 1;
    labLastRunAt = new Date().toLocaleTimeString('en-GB', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      timeZone: 'Africa/Lagos',
    });
    // The chain this run attacks: the saved live chain when this
    // browser holds one, then the exported public passports on this
    // site, a fresh mock chain otherwise. A saved chain that is
    // incomplete or malformed falls back to mock with a plain note,
    // never pretending to be live. A complete saved chain that does
    // not verify is NOT fallen back: the scenarios run against it and
    // report the denial, the same fail-closed rule as the Rogue Test.
    const saved = loadSavedLiveChain();
    let lab: LabChain;
    let fallbackNote = '';
    if (saved.status === 'ok') {
      lab = liveLabChain(saved.chain);
    } else {
      const pub = await fetchPublicPassports();
      if (pub.status === 'ok') {
        lab = publicLabChain(pub.chain);
      } else {
        lab = mockLabChain();
        if (saved.status === 'incomplete') {
          fallbackNote = `The saved live chain in this browser is incomplete (${saved.missing.join(', ')} missing a passport), so this run uses the mock chain. Run the live demo again to finish it.`;
        } else if (saved.status === 'malformed') {
          fallbackNote = `The saved live chain in this browser is malformed (${saved.reason}), so this run uses the mock chain. Run the live demo again to rebuild it.`;
        } else if (pub.status === 'mismatch' || pub.status === 'failed') {
          fallbackNote = `The public passports on this site could not be used (${pub.reason}), so this run uses the mock chain.`;
        }
      }
    }
    const result = runLabScenario(id, lab);
    labResults.set(id, result);
    box.innerHTML = labResultHtml(result, labRunLabel(lab.mode, fallbackNote));
    button.disabled = false;
    renderLabScore();
  };
  for (const id of ids) {
    el<HTMLButtonElement>(`labRun${id.toUpperCase()}`).addEventListener('click', () => {
      void runOne(id);
    });
  }
  const runAllBtn = el<HTMLButtonElement>('labRunBtn');
  runAllBtn.addEventListener('click', () => {
    void (async () => {
      runAllBtn.disabled = true;
      for (const id of ids) {
        await runOne(id);
      }
      runAllBtn.disabled = false;
    })();
  });
  // No auto run. The results start empty and each click runs the engine
  // through the real code, so a click always has a visible effect.
}

// ---------------------------------------------------------------------------
// Merchant Playground: two independent merchants, one agent, one verifier.
// ---------------------------------------------------------------------------

let merchRunCount = 0;

function merchantDecisionHtml(
  merchant: string,
  action: string,
  decision: VerifyDecision,
  outcome: string,
  runLabel?: string,
  extra?: string,
  agentLabel = 'price comparison agent, token 1705',
): string {
  const verdictBadge =
    decision.decision === 'ALLOW' ? badge('ALLOW', 'ok') : badge('DENY', 'bad');
  return `<div class="verdict"><span class="big">${decision.decision}</span>${verdictBadge}<code>${esc(decision.reason)}</code></div>
    <p>${esc(decision.explanation)}</p>
    <p>${esc(outcome)}</p>
    ${extra ?? ''}
    ${runLabel ? `<p class="small">${esc(runLabel)}</p>` : ''}
    <p class="small">Verifier: verifyChain, the same engine function the Verification page uses. Agent: ${esc(agentLabel)}. Action requested: <code>${esc(action)}</code>.</p>`;
}

/** Shape of the live merchant endpoint answer. */
interface MerchantPayResponse {
  decision?: string;
  reason?: string;
  explanation?: string;
  paid?: boolean;
  txHash?: string;
  payer?: string;
  payTo?: string;
  error?: string;
}

interface MerchantPayCall {
  status: number;
  body: MerchantPayResponse | null;
  raw: string;
}

/** POST one check to the hosted live merchant endpoint. */
async function postMerchantPay(
  agent: TokenAddress,
  action: string,
  passports: Passport[],
): Promise<MerchantPayCall> {
  const res = await fetch(MERCHANT_PAY_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ agent, action, passports }),
  });
  const raw = await res.text();
  let body: MerchantPayResponse | null = null;
  try {
    body = JSON.parse(raw) as MerchantPayResponse;
  } catch {
    body = null;
  }
  return { status: res.status, body, raw };
}

/**
 * Render one live merchant answer. An ALLOW with a finalised transaction
 * shows the real payment. A DENY shows the real reason and that no
 * payment was taken. Anything else (an endpoint error, or an answer
 * that is not JSON) is shown plainly as an error: a live run never
 * falls back to mock and pretends it is live.
 */
function renderLiveMerchant(
  elementId: string,
  merchant: string,
  action: string,
  call: MerchantPayCall,
  runLabel: string,
): void {
  const target = el<HTMLElement>(elementId);
  const body = call.body;
  if (body !== null && typeof body.decision === 'string') {
    const decision: VerifyDecision = {
      decision: body.decision === 'ALLOW' ? 'ALLOW' : 'DENY',
      reason: body.reason ?? 'UNKNOWN',
      explanation: body.explanation ?? '',
      chain: [],
      rootPrincipal: '',
      revocationDataAsOf: new Date().toISOString(),
    } as VerifyDecision;
    if (body.decision === 'ALLOW' && body.paid === true && typeof body.txHash === 'string') {
      const paymentLine =
        `<p>Real payment on Concordium testnet: 1 test CCD. ` +
        `Transaction <a href="${CCDSCAN_TX}${esc(body.txHash)}" target="_blank" rel="noreferrer">${esc(body.txHash.slice(0, 16))}...</a>. ` +
        `Payer <code>${esc(body.payer ?? '')}</code> is the demo payer account, not your wallet. ` +
        `The facilitator paid the settlement gas. ` +
        `Payee <code>${esc(body.payTo ?? '')}</code>.</p>`;
      target.innerHTML = merchantDecisionHtml(
        merchant,
        action,
        decision,
        'Merchant A accepts. The agent holds READ_DATA, so the merchant took the real payment of 1 test CCD on Concordium testnet.',
        runLabel,
        paymentLine,
        merchant === 'Northlight Data' ? 'procurement agent, token 1703' : 'price comparison agent, token 1705',
      );
      return;
    }
    target.innerHTML = merchantDecisionHtml(
      merchant,
      action,
      decision,
      'No payment was taken. The merchant refused before any payment.',
      runLabel,
      undefined,
      merchant === 'Northlight Data' ? 'procurement agent, token 1703' : 'price comparison agent, token 1705',
    );
    return;
  }
  const detail =
    body !== null && typeof body.error === 'string'
      ? `${body.error}${body.explanation ? `: ${body.explanation}` : ''}`
      : call.raw.slice(0, 200);
  target.innerHTML =
    `<p>The live merchant endpoint did not return a decision (HTTP ${call.status}): ${esc(detail)}</p>` +
    `<p>No payment was taken. This run did not fall back to the demo chain.</p>` +
    `<p class="small">${esc(runLabel)}</p>`;
}

async function runMerchants(): Promise<void> {
  const button = el<HTMLButtonElement>('merchRunBtn');
  button.disabled = true;
  const time = new Date().toLocaleTimeString('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZone: 'Africa/Lagos',
  });
  // LIVE mode: the saved live chain from the live run, then the
  // exported public passports on this site. Both merchants call the
  // live merchant endpoint, which verifies against the real registry
  // and, on ALLOW, takes a real 1 test CCD payment on testnet.
  // Merchant A verifies the procurement agent alone (it is the root
  // passport, permits READ_DATA and has no spend cap), so the read is
  // allowed and paid. Merchant B verifies the price comparison agent
  // with the full chain, so the purchase is denied.
  const saved = loadSavedLiveChain();
  let liveChain: SavedLiveChain | null = null;
  let liveFrom: 'saved' | 'public' | null = null;
  if (saved.status === 'ok') {
    liveChain = saved.chain;
    liveFrom = 'saved';
  } else {
    const pub = await fetchPublicPassports();
    if (pub.status === 'ok') {
      liveChain = pub.chain;
      liveFrom = 'public';
    }
  }
  if (liveChain !== null) {
    merchRunCount += 1;
    const runLabel =
      liveFrom === 'public'
        ? `Run #${merchRunCount} · ${time} WAT · LIVE (public passports) on Concordium testnet via rootline-fawn.vercel.app/api/merchant-pay.`
        : `Run #${merchRunCount} · ${time} WAT · LIVE on Concordium testnet via rootline-fawn.vercel.app/api/merchant-pay.`;
    el<HTMLElement>('merchResultA').innerHTML =
      '<p class="small">Live mode: asking the merchant endpoint to verify and pay on testnet.</p>';
    el<HTMLElement>('merchResultB').innerHTML =
      '<p class="small">Live mode: asking the merchant endpoint to verify on testnet.</p>';
    try {
      const chains = liveMerchantChains(liveChain);
      const [readCall, buyCall] = await Promise.all([
        postMerchantPay(chains.merchantA.agent, 'READ_DATA', chains.merchantA.passports),
        postMerchantPay(chains.merchantB.agent, 'MAKE_PURCHASE', chains.merchantB.passports),
      ]);
      renderLiveMerchant('merchResultA', 'Northlight Data', 'READ_DATA', readCall, runLabel);
      renderLiveMerchant('merchResultB', 'Meridian Intel', 'MAKE_PURCHASE', buyCall, runLabel);
    } catch (error) {
      const message =
        `The merchant endpoint could not be reached: ${error instanceof Error ? error.message : String(error)}. No payment was taken. This run did not fall back to the demo chain.`;
      el<HTMLElement>('merchResultA').innerHTML = `<p>${esc(message)}</p><p class="small">${esc(runLabel)}</p>`;
      el<HTMLElement>('merchResultB').innerHTML = `<p>${esc(message)}</p><p class="small">${esc(runLabel)}</p>`;
    }
    button.disabled = false;
    return;
  }
  // MOCK mode: no saved live chain in this browser. The same checks run
  // against the demo chain in this browser and no payment is taken.
  el<HTMLElement>('merchResultA').innerHTML =
    '<p class="small">Running both merchant checks against the verifier…</p>';
  el<HTMLElement>('merchResultB').innerHTML =
    '<p class="small">Running both merchant checks against the verifier…</p>';
  window.setTimeout(() => {
    merchRunCount += 1;
    const runLabel = `Run #${merchRunCount} · ${time} WAT · Mock: fresh verification against the demo chain in this browser, no payment.`;
    const readDecision = verifyChain(
      chain.price.agent,
      'READ_DATA',
      factsFor(chain, chain.price),
    );
    const buyDecision = verifyChain(
      chain.price.agent,
      'MAKE_PURCHASE',
      factsFor(chain, chain.price),
    );
    el<HTMLElement>('merchResultA').innerHTML = merchantDecisionHtml(
      'Northlight Data',
      'READ_DATA',
      readDecision,
      'Merchant A accepts. The agent holds READ_DATA, so the merchant issues a 402 for 1 test CCD. Mock in this browser: no payment is taken here. The settled 1 test CCD payment on the x402 page is the live proof of this flow.',
      runLabel,
    );
    el<HTMLElement>('merchResultB').innerHTML = merchantDecisionHtml(
      'Meridian Intel',
      'MAKE_PURCHASE',
      buyDecision,
      'Merchant B rejects the purchase. The agent was never granted MAKE_PURCHASE, so the merchant refuses before any payment. No 402 is issued.',
      runLabel,
    );
    button.disabled = false;
  }, 150);
}

function initMerchants(): void {
  const modeLine = document.getElementById('merchModeLine');
  if (modeLine !== null) {
    void ensurePageChain().then((source) => {
      const tokens = source.passports
        .map((p) => source.tokenNumberFor(p))
        .filter((n): n is number => n !== null)
        .join(', ');
      if (source.mode === 'live') {
        modeLine.innerHTML = `${badge('LIVE', 'ok')} Live chain found in this browser: this page calls the live merchant endpoint on Concordium testnet (tokens ${tokens}).`;
      } else if (source.mode === 'public') {
        modeLine.innerHTML = `${badge('LIVE (public passports)', 'ok')} Live chain from public passports on this site: this page calls the live merchant endpoint on Concordium testnet with the real registered agents (tokens ${tokens}).`;
      } else if (source.mode === 'failed') {
        modeLine.textContent = `The saved live chain could not be used (${source.failure ?? 'the saved live chain could not be used'}), so this run uses the demo chain in this browser and takes no payment.`;
      } else {
        modeLine.textContent = `No saved live chain in this browser: this page runs the demo chain in this browser and takes no payment. Run the live demo first to use the live chain.${source.note ? ` ${source.note}` : ''}`;
      }
    });
  }
  el<HTMLButtonElement>('merchRunBtn').addEventListener('click', () => {
    void runMerchants();
  });
  // No auto run. The results start as "Not run yet" and each click runs
  // the verifier, so a click always has a visible effect.
}

// ---------------------------------------------------------------------------
// Live flow page (app/flow.html): the whole ROOTLINE flow in order, each
// step read live at page load. Steps 1 to 4, the merchant budget and the
// step 6 revocation transaction are free reads, so they run automatically.
// Only the merchant trigger spends real test CCD, so it waits for a click,
// and only when the budget leaves room for one more run. A step whose live
// read fails says so plainly; nothing on this page falls back to a stored
// answer or to the demo chain.
// ---------------------------------------------------------------------------

/** Shape of the spend status endpoint answer the flow page reads. */
interface FlowSpendStatus {
  merchantDisabled: boolean;
  facilitator: {
    address: string;
    spentTodayCcd: string;
    capCcd: string;
    remainingCcd: string;
    balanceCcd: string;
  };
  payer: {
    address: string;
    spentTodayCcd: string;
    capCcd: string;
    remainingCcd: string;
    balanceCcd: string;
  };
  runCostCcd: { payer: string; facilitatorGasEstimate: string };
  canRunMerchantA: boolean;
  unavailableReason: string | null;
  ledger?: {
    available: boolean;
    perAgent: Array<{
      agent: string;
      tokenId: string;
      settledCcd: string;
      reservedCcd: string;
      settledMicroCcd: string;
      reservedMicroCcd: string;
      entries: Array<{
        txHash: string;
        amountCcd: string;
        amountMicroCcd: string;
        timestamp: string;
        datasetId?: string;
        source: string;
      }>;
    }>;
  };
}

let flowMerchRunCount = 0;

/** Resolve the live chain for the flow page: saved run first, then public passports. */
async function resolveFlowLiveChain(): Promise<
  | { chain: SavedLiveChain; from: 'saved' | 'public' }
  | { chain: null; reason: string }
> {
  const saved = loadSavedLiveChain();
  if (saved.status === 'ok') return { chain: saved.chain, from: 'saved' };
  const pub = await fetchPublicPassports();
  if (pub.status === 'ok') return { chain: pub.chain, from: 'public' };
  const reason =
    pub.status === 'absent'
      ? 'No public passports file is published on this site yet.'
      : `The public passports on this site could not be used (${pub.reason}).`;
  return { chain: null, reason };
}

/** Step 1: read the human root account balance live from the wallet proxy. */
async function renderFlowRoot(): Promise<void> {
  const target = el<HTMLElement>('flowRootStatus');
  try {
    const data = (await fetchJson(`${WALLET_PROXY_URL}/v0/accBalance/${ROOT_PRINCIPAL}`)) as {
      currentBalance?: { accountAmount?: unknown };
    };
    const raw = data?.currentBalance?.accountAmount;
    if (typeof raw !== 'string' || !/^\d+$/.test(raw)) {
      target.innerHTML =
        '<p>The account balance could not be read just now. The account link above still opens the live account on CCDScan.</p>';
      return;
    }
    target.innerHTML = `<p>${badge('LIVE', 'ok')} Live balance read just now: ${esc(formatCcd(raw))}. The account exists on testnet.</p>`;
  } catch (error) {
    target.innerHTML = `<p>The account balance could not be read just now (${esc(errorMessage(error))}). The account link above still opens the live account on CCDScan.</p>`;
  }
}

/** Step 2: one agent row from its live evidence check. */
function flowAgentRow(result: EvidenceAgentResult): string {
  const record = result.record;
  const reg = result.registry;
  const bd = result.badge;
  const live =
    reg.status === 'live' &&
    reg.agentStatus === 'Active' &&
    bd.status === 'live' &&
    bd.badgeValid === true;
  const status = live
    ? `${badge('LIVE', 'ok')} Registered live, owner matches the human root, Active, badge valid.`
    : `${badge('FAILED', 'bad')} The live check did not pass: ${esc(reg.error ?? bd.error ?? 'the registry or badge check did not answer.')}`;
  return `<div class="step">
    <h3>Token ${record.tokenId}: ${esc(record.role)}</h3>
    <p>${status}</p>
    <p class="small">Registration transaction <a href="${CCDSCAN_TX}${esc(record.registerTx)}" target="_blank" rel="noreferrer">${esc(record.registerTx.slice(0, 16))}...</a>. Passport <code>${esc(record.passportId)}</code>.</p>
  </div>`;
}

/** Step 3: one anchor row from its live evidence check. */
function flowAnchorRow(result: EvidenceAgentResult): string {
  const record = result.record;
  const anchor = result.anchor;
  if (anchor.status !== 'live') {
    return `<div class="step">
    <h3>Token ${record.tokenId}: ${esc(record.role)}</h3>
    <p>${badge('FAILED', 'bad')} The anchor transaction could not be verified live: ${esc(anchor.error ?? 'the wallet proxy did not answer.')}</p>
  </div>`;
  }
  return `<div class="step">
    <h3>Token ${record.tokenId}: ${esc(record.role)}</h3>
    <p>${badge('LIVE', 'ok')} Anchor finalised with success. Fee ${esc(formatCcd(anchor.costMicroCcd ?? '0'))}, sent by the facilitator account.</p>
    <p class="small">RegisterData transaction <a href="${CCDSCAN_TX}${esc(record.anchorTx)}" target="_blank" rel="noreferrer">${esc(record.anchorTx.slice(0, 16))}...</a>. Block <span class="mono">${esc((anchor.blockHash ?? '').slice(0, 16))}...</span>.</p>
  </div>`;
}

/** Shape of one public verifier answer, as the flow page reads it. */
interface FlowVerifyCall {
  status: number;
  body: {
    decision?: string;
    reason?: string;
    explanation?: string;
    revocationSnapshot?: { blockHeight: string; blockHash: string; blockTime: string };
    error?: string;
  } | null;
  raw: string;
}

/** Step 4: POST one action to the public verifier endpoint. */
async function postPublicVerify(
  agent: TokenAddress,
  action: string,
  passports: Passport[],
): Promise<FlowVerifyCall> {
  const res = await fetch(PUBLIC_VERIFIER_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ agent, action, passports }),
  });
  const raw = await res.text();
  let body: FlowVerifyCall['body'] = null;
  try {
    body = JSON.parse(raw) as FlowVerifyCall['body'];
  } catch {
    body = null;
  }
  return { status: res.status, body, raw };
}

/** Step 4: render one verifier answer with the actual response. */
function flowVerifyResultHtml(
  action: string,
  expectedDecision: string,
  expectedReason: string | null,
  call: FlowVerifyCall,
): string {
  const body = call.body;
  if (body !== null && typeof body.decision === 'string') {
    const ok =
      body.decision === expectedDecision &&
      (expectedReason === null || body.reason === expectedReason);
    const snapshot = body.revocationSnapshot;
    return `<div class="step">
    <h3>${esc(action)}</h3>
    <p><span class="big">${esc(body.decision)}</span>${badge(ok ? 'Pass' : 'Fail', ok ? 'ok' : 'bad')}<code>${esc(body.reason ?? '')}</code></p>
    <p>${esc(body.explanation ?? '')}</p>
    ${snapshot ? `<p class="small">Revocation snapshot: block ${esc(snapshot.blockHeight)}, hash <span class="mono">${esc(snapshot.blockHash.slice(0, 16))}...</span>, time ${esc(snapshot.blockTime)}.</p>` : ''}
    <details><summary>Raw verifier response</summary><pre>${esc(JSON.stringify(body, null, 2))}</pre></details>
  </div>`;
  }
  const detail =
    body !== null && typeof body.error === 'string' ? body.error : call.raw.slice(0, 200);
  return `<div class="step">
    <h3>${esc(action)}</h3>
    <p>${badge('FAILED', 'bad')} The public verifier did not return a decision (HTTP ${call.status}): ${esc(detail)}</p>
  </div>`;
}

/** Step 4: run both verifier calls for the price comparison agent. */
async function runFlowVerify(chain: SavedLiveChain): Promise<void> {
  const target = el<HTMLElement>('flowVerifyResults');
  const button = el<HTMLButtonElement>('flowVerifyBtn');
  button.disabled = true;
  target.innerHTML = '<p class="small">Calling the public verifier.</p>';
  const chains = liveMerchantChains(chain);
  try {
    const [readCall, buyCall] = await Promise.all([
      postPublicVerify(chains.merchantB.agent, 'READ_DATA', chains.merchantB.passports),
      postPublicVerify(chains.merchantB.agent, 'MAKE_PURCHASE', chains.merchantB.passports),
    ]);
    target.innerHTML =
      flowVerifyResultHtml('READ_DATA', 'ALLOW', null, readCall) +
      flowVerifyResultHtml('MAKE_PURCHASE', 'DENY', 'ACTION_NOT_PERMITTED', buyCall) +
      '<p class="small">These answers came from the public verifier endpoint, reading the registry live, not from this page.</p>';
  } catch (error) {
    target.innerHTML = `<p>The public verifier could not be reached: ${esc(errorMessage(error))}. Nothing here falls back to a stored answer.</p>`;
  }
  button.disabled = false;
}

/** Step 5: read the spend status endpoint, or null when it cannot be read. */
async function fetchSpendStatus(): Promise<FlowSpendStatus | null> {
  try {
    const data = (await fetchJson(SPEND_STATUS_URL, 15000)) as Partial<FlowSpendStatus> | null;
    if (
      typeof data !== 'object' ||
      data === null ||
      typeof data.canRunMerchantA !== 'boolean' ||
      typeof data.facilitator !== 'object' ||
      typeof data.payer !== 'object'
    ) {
      return null;
    }
    return data as FlowSpendStatus;
  } catch {
    return null;
  }
}

/**
 * Dashboard spending guard panel: the live budget from the spend
 * status endpoint (spent today vs cap, remaining, balance for the
 * facilitator and the payer), plus per-agent settled and reserved
 * spend from the ledger. The per-agent limits come from the live
 * passports in this browser, and the settled and reserved figures
 * come from the ledger section of the same endpoint, so the remaining
 * budget for an agent is its passport limit minus settled spend minus
 * live reservations, all read live. The payer only ever pays 1 test
 * CCD per settled dataset payment, so its spend today in CCD is also
 * the count of payments settled today. A budget that cannot be read
 * shows a plain failure message, never a stale budget. No-op on pages
 * without #spendGuard.
 */
async function renderSpendGuard(): Promise<void> {
  const box = document.getElementById('spendGuard');
  if (!box) return;
  const status = await fetchSpendStatus();
  if (status === null) {
    box.innerHTML =
      '<p>The spending budget could not be read just now, so no budget is shown. Try reloading the page.</p>';
    return;
  }
  const chain = await ensurePageChain();
  const ledgerAvailable = status.ledger?.available === true;
  const ledgerByToken = new Map<string, NonNullable<FlowSpendStatus['ledger']>['perAgent'][number]>();
  if (ledgerAvailable) {
    for (const entry of status.ledger!.perAgent) ledgerByToken.set(entry.tokenId, entry);
  }
  const agentLines: string[] = [];
  for (const passport of chain.passports) {
    const tokenNumber = chain.tokenNumberFor(passport);
    if (tokenNumber === null) continue;
    const entry = ledgerByToken.get(String(tokenNumber));
    const settledMicro = entry ? BigInt(entry.settledMicroCcd) : 0n;
    const reservedMicro = entry ? BigInt(entry.reservedMicroCcd) : 0n;
    const limit = passport.constraints?.maxSpendCcd;
    const limitText = limit === undefined ? 'no limit set' : formatCcd(String(Math.round(limit * 1e6)));
    const settledText = ledgerAvailable ? formatCcd(settledMicro.toString()) : 'unknown';
    const reservedText = ledgerAvailable ? formatCcd(reservedMicro.toString()) : 'unknown';
    let remainingText = '';
    if (limit !== undefined && ledgerAvailable) {
      const remainingMicro = BigInt(Math.round(limit * 1e6)) - settledMicro - reservedMicro;
      remainingText = `, ${formatCcd(remainingMicro.toString())} left`;
    }
    const txLinks =
      entry && entry.entries.length > 0
        ? ` Settled: ${entry.entries
            .map(
              (e) =>
                `<a href="https://testnet.ccdscan.io/?dcount=1&amp;dentity=transaction&amp;dhash=${esc(e.txHash)}" target="_blank" rel="noreferrer">${esc(e.txHash.slice(0, 8))}…</a>`,
            )
            .join(', ')}.`
        : '';
    agentLines.push(
      `<p>Token ${tokenNumber}: limit ${esc(limitText)}, settled ${esc(settledText)}, reserved ${esc(reservedText)}${esc(remainingText)}.${txLinks}</p>`,
    );
  }
  const ledgerNote = ledgerAvailable
    ? ''
    : '<p class="small">The per-agent ledger could not be read just now, so settled and reserved spend are unknown and no settled transactions are listed. The budget lines above are live.</p>';
  box.innerHTML = `<p>Facilitator: spent ${esc(status.facilitator.spentTodayCcd)} of ${esc(status.facilitator.capCcd)} CCD today, ${esc(status.facilitator.remainingCcd)} CCD left. Balance ${esc(status.facilitator.balanceCcd)} CCD.</p>
  <p>Payer: spent ${esc(status.payer.spentTodayCcd)} of ${esc(status.payer.capCcd)} CCD today, ${esc(status.payer.remainingCcd)} CCD left. Balance ${esc(status.payer.balanceCcd)} CCD.</p>
  <p class="small">Paid today: ${esc(status.payer.spentTodayCcd)} test CCD, one per settled dataset payment. One run costs 1 test CCD from the payer plus about 5.4 CCD facilitator gas on the runs so far. The daily spend resets at the start of the next UTC day.</p>
  ${agentLines.join('\n  ')}
  ${ledgerNote}`;
}

/**
 * Dashboard contract wallet panel: the spend-wallet contract's
 * on-chain state, read live from the contract spend status endpoint.
 * The test-branch record (app/contract-wallet.json, published when
 * the contract is deployed) says which contract and which test agent
 * to ask for; without it the panel says the contract wallet is not
 * deployed yet. The endpoint's contract address must match the
 * record's, or the panel says the two disagree instead of showing a
 * state from the wrong contract. A state that cannot be read shows a
 * plain failure message, never a stale state. No-op on pages without
 * #contractWallet.
 */
interface ContractWalletRecord {
  contract?: { index: number; subindex: number };
  testAgentTokenId?: string;
}

interface ContractSpendStatusAnswer {
  contract?: { index: number; subindex: number };
  paused?: boolean;
  balanceCcd?: string;
  verifierPublicKey?: string;
  budgets?: Array<{
    tokenId: string;
    totalCcd: string;
    perTxMaxCcd: string;
    dailyLimitCcd: string;
    spentCcd: string;
    dailySpentCcd: string;
    reservedCcd: string;
    remainingCcd: string;
    revoked: boolean;
  }>;
}

async function renderContractWallet(boxId = 'contractWallet'): Promise<void> {
  const box = document.getElementById(boxId);
  if (!box) return;
  let record: ContractWalletRecord | null = null;
  try {
    const data = (await fetchJson(CONTRACT_WALLET_RECORD_URL, 15000)) as ContractWalletRecord | null;
    if (data !== null && typeof data === 'object') record = data;
  } catch {
    record = null;
  }
  if (
    record === null ||
    typeof record.contract?.index !== 'number' ||
    typeof record.contract?.subindex !== 'number' ||
    typeof record.testAgentTokenId !== 'string'
  ) {
    box.innerHTML =
      '<p>The contract wallet is not deployed yet on this site, so no contract state is shown. The merchant endpoint and the spending guard above are the live money paths until then.</p>';
    return;
  }
  const contract = record.contract;
  const tokenId = record.testAgentTokenId;
  let data: ContractSpendStatusAnswer | null = null;
  try {
    data = (await fetchJson(
      `${CONTRACT_SPEND_STATUS_URL}?agents=${encodeURIComponent(tokenId)}`,
      15000,
    )) as ContractSpendStatusAnswer;
  } catch {
    data = null;
  }
  if (
    data === null ||
    typeof data !== 'object' ||
    data.contract?.index !== contract.index ||
    data.contract?.subindex !== contract.subindex ||
    typeof data.paused !== 'boolean'
  ) {
    box.innerHTML =
      '<p>The contract state could not be read just now, so no contract state is shown. Try reloading the page.</p>';
    return;
  }
  const budget = (data.budgets ?? []).find((b) => b.tokenId === tokenId);
  const contractLink = `https://testnet.ccdscan.io/contracts?dcount=1&amp;dentity=contract&amp;dcontractAddressIndex=${contract.index}&amp;dcontractAddressSubIndex=${contract.subindex}`;
  const budgetHtml =
    budget === undefined
      ? '<p>No budget is set for the test agent in the contract yet.</p>'
      : `<p>Test agent token ${esc(budget.tokenId)}: budget ${esc(budget.totalCcd)} CCD, per transaction maximum ${esc(budget.perTxMaxCcd)} CCD, daily limit ${esc(budget.dailyLimitCcd)} CCD. Spent ${esc(budget.spentCcd)} CCD (${esc(budget.dailySpentCcd)} CCD today), reserved ${esc(budget.reservedCcd)} CCD, ${esc(budget.remainingCcd)} CCD left. ${budget.revoked ? 'Revoked on chain: spending is blocked.' : 'Not revoked.'}</p>`;
  box.innerHTML = `<p>Contract <a href="${contractLink}" target="_blank" rel="noreferrer">${contract.index}, ${contract.subindex}</a> on testnet. ${data.paused ? 'PAUSED by the owner: reserve and settle are rejected until it is unpaused.' : 'Not paused.'} Balance ${esc(data.balanceCcd ?? 'unknown')} CCD. Trusted verifier key ${esc((data.verifierPublicKey ?? '').slice(0, 16))}…</p>
  ${budgetHtml}
  <p class="small">The contract holds the funds and enforces these limits on chain. A spend needs a signed authorisation from the verifier, and a valid signature never overrides the limits above. A direct call without an authorisation fails on chain.</p>`;
}

/** Step 5: render the budget panel from a spend status answer. */
function flowBudgetHtml(status: FlowSpendStatus): string {
  return `<p>Facilitator: spent ${esc(status.facilitator.spentTodayCcd)} of ${esc(status.facilitator.capCcd)} CCD today, ${esc(status.facilitator.remainingCcd)} CCD left. Balance ${esc(status.facilitator.balanceCcd)} CCD.</p>
  <p>Payer: spent ${esc(status.payer.spentTodayCcd)} of ${esc(status.payer.capCcd)} CCD today, ${esc(status.payer.remainingCcd)} CCD left. Balance ${esc(status.payer.balanceCcd)} CCD.</p>
  <p class="small">One run costs 1 test CCD from the payer plus about 5.4 CCD facilitator gas on the runs so far. The cap check reserves ${esc(status.runCostCcd.facilitatorGasEstimate)} CCD of facilitator gas per run.</p>`;
}

/**
 * Step 5: read the budget and show the merchant trigger only when one
 * more run fits. When the budget is unreadable or the cap is hit, the
 * trigger is not shown at all: a plain statement says why, instead
 * of a dead button. The chain is null when no live chain resolved in
 * this browser; the budget is still shown, but the trigger is not.
 */
async function renderFlowBudget(
  chain: SavedLiveChain | null,
  from: 'saved' | 'public' | null,
): Promise<void> {
  const budget = el<HTMLElement>('flowBudget');
  const trigger = el<HTMLElement>('flowMerchantTrigger');
  const status = await fetchSpendStatus();
  if (status === null) {
    budget.innerHTML =
      '<p>The merchant budget could not be read just now, so the trigger is not shown. Try reloading the page.</p>';
    trigger.innerHTML = '';
    return;
  }
  budget.innerHTML = flowBudgetHtml(status);
  if (chain === null) {
    trigger.innerHTML =
      '<p>The budget leaves room for a run, but the live chain could not be resolved in this browser, so the trigger is not shown.</p>';
    return;
  }
  if (!status.canRunMerchantA) {
    trigger.innerHTML = `<p>${esc(status.unavailableReason ?? 'The merchant trigger is unavailable right now.')}</p><p class="small">The trigger is not shown until the budget leaves room for one more run. The daily spend resets at the start of the next UTC day.</p>`;
    return;
  }
  trigger.innerHTML =
    '<button class="btn-primary" id="flowMerchantBtn" type="button">Run the merchant check</button>';
  el<HTMLButtonElement>('flowMerchantBtn').addEventListener('click', () => {
    void runFlowMerchants(chain, from ?? 'saved');
  });
}

/** Step 5: run both merchant checks live, then re-read the budget. */
async function runFlowMerchants(
  chain: SavedLiveChain,
  from: 'saved' | 'public',
): Promise<void> {
  const button = document.getElementById('flowMerchantBtn') as HTMLButtonElement | null;
  if (button !== null) button.disabled = true;
  const time = new Date().toLocaleTimeString('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZone: 'Africa/Lagos',
  });
  flowMerchRunCount += 1;
  const runLabel =
    `Run #${flowMerchRunCount} · ${time} WAT · LIVE${from === 'public' ? ' (public passports)' : ''} on Concordium testnet via rootline-fawn.vercel.app/api/merchant-pay.`;
  el<HTMLElement>('flowMerchantA').innerHTML =
    '<p class="small">Live mode: asking the merchant endpoint to verify and pay on testnet.</p>';
  el<HTMLElement>('flowMerchantB').innerHTML =
    '<p class="small">Live mode: asking the merchant endpoint to verify on testnet.</p>';
  try {
    const chains = liveMerchantChains(chain);
    const [readCall, buyCall] = await Promise.all([
      postMerchantPay(chains.merchantA.agent, 'READ_DATA', chains.merchantA.passports),
      postMerchantPay(chains.merchantB.agent, 'MAKE_PURCHASE', chains.merchantB.passports),
    ]);
    renderLiveMerchant('flowMerchantA', 'Northlight Data', 'READ_DATA', readCall, runLabel);
    renderLiveMerchant('flowMerchantB', 'Meridian Intel', 'MAKE_PURCHASE', buyCall, runLabel);
  } catch (error) {
    const message =
      `The merchant endpoint could not be reached: ${error instanceof Error ? error.message : String(error)}. No payment was taken. This run did not fall back to the demo chain.`;
    el<HTMLElement>('flowMerchantA').innerHTML = `<p>${esc(message)}</p><p class="small">${esc(runLabel)}</p>`;
    el<HTMLElement>('flowMerchantB').innerHTML = `<p>${esc(message)}</p><p class="small">${esc(runLabel)}</p>`;
  }
  // The run spent real test CCD, so the budget shown above is stale:
  // read it again, which also re-renders the trigger.
  await renderFlowBudget(chain, from);
}

/** Step 6: the revocation experiment transaction, 5 Dec 2026. */
const REVOCATION_TX =
  '59dfcb23f82784669884ea56a567981dbb948d57dc3070dbe074f450f245094f';
/** Step 6: fingerprint of the revoked parent passport, token 1780. */
const REVOCATION_PARENT_FINGERPRINT =
  '8c060ba2ba6ded330868ce182c8987be8c65adf125ae9d285069cca126bcb944';

/**
 * Step 6: read the revocation transaction live from the wallet proxy.
 * The DENY verdicts in the step text are the recorded outcome of the
 * experiment run, checked by the revocation panel against the public
 * verifier on 5 Dec 2026; what this read proves live is that the
 * revocation itself is finalised on chain, sent by the facilitator,
 * and carries the revoked parent fingerprint.
 */
async function renderFlowRevocation(): Promise<void> {
  const target = el<HTMLElement>('flowRevocation');
  try {
    const data = await fetchJson(`${WALLET_PROXY_URL}/v0/submissionStatus/${REVOCATION_TX}`);
    const parsed = parseSubmissionStatus(data);
    if (!parsed.ok) {
      target.innerHTML = `<p>The revocation transaction could not be read just now: ${esc(parsed.error)} The transaction link in the evidence document still opens the live transaction on CCDScan.</p>`;
      return;
    }
    const value = parsed.value;
    if (value.txStatus !== 'finalized' || value.outcome !== 'success') {
      target.innerHTML = `<p>${badge('FAILED', 'bad')} The revocation transaction is ${esc(value.txStatus)} with outcome ${esc(value.outcome ?? 'unknown')}, not finalised with success.</p>`;
      return;
    }
    if (value.sender !== FACILITATOR_ADDRESS) {
      target.innerHTML = `<p>${badge('FAILED', 'bad')} The revocation sender is not the facilitator account.</p>`;
      return;
    }
    if (
      value.payloadFingerprint !== null &&
      value.payloadFingerprint.toLowerCase() !== REVOCATION_PARENT_FINGERPRINT
    ) {
      target.innerHTML = `<p>${badge('FAILED', 'bad')} The revocation payload fingerprint does not match the revoked parent passport.</p>`;
      return;
    }
    target.innerHTML = `<p>${badge('LIVE', 'ok')} Revocation finalised with success. Fee ${esc(formatCcd(value.costMicroCcd ?? '0'))}, sent by the facilitator account. The payload carries the parent fingerprint and the reason "Revocation experiment: disposable branch".</p>
    <p class="small">RegisterData transaction <a href="${CCDSCAN_TX}${REVOCATION_TX}" target="_blank" rel="noreferrer">${esc(REVOCATION_TX.slice(0, 16))}...</a>. Block <span class="mono">${esc((value.blockHash ?? '').slice(0, 16))}...</span>.</p>`;
  } catch (error) {
    target.innerHTML = `<p>The revocation transaction could not be read just now (${esc(errorMessage(error))}). The transaction link in the evidence document still opens the live transaction on CCDScan.</p>`;
  }
}

async function initFlow(): Promise<void> {
  const modeLine = el<HTMLElement>('flowModeLine');
  void renderFlowRoot();
  void renderFlowRevocation();
  void renderContractWallet('flowContractWallet');
  const resolved = await resolveFlowLiveChain();
  if (resolved.chain === null) {
    modeLine.textContent = `No live chain in this browser: ${resolved.reason} The steps below cannot be read live.`;
    el<HTMLElement>('flowAgents').innerHTML = `<p>The live chain could not be resolved: ${esc(resolved.reason)}</p>`;
    el<HTMLElement>('flowAnchors').innerHTML = `<p>The live chain could not be resolved: ${esc(resolved.reason)}</p>`;
    el<HTMLElement>('flowVerifyResults').innerHTML = `<p>The live chain could not be resolved: ${esc(resolved.reason)}</p>`;
    await renderFlowBudget(null, null);
    return;
  }
  modeLine.innerHTML =
    resolved.from === 'public'
      ? `${badge('LIVE (public passports)', 'ok')} Live chain from public passports on this site: each fingerprint verified against the chain just now.`
      : `${badge('LIVE', 'ok')} Live chain from the saved live run in this browser.`;
  const agentResults = await Promise.all(EVIDENCE_AGENTS.map(fetchEvidenceAgent));
  el<HTMLElement>('flowAgents').innerHTML = agentResults.map(flowAgentRow).join('');
  el<HTMLElement>('flowAnchors').innerHTML = agentResults.map(flowAnchorRow).join('');
  const chain = resolved.chain;
  const from = resolved.from;
  void runFlowVerify(chain);
  el<HTMLButtonElement>('flowVerifyBtn').addEventListener('click', () => {
    void runFlowVerify(chain);
  });
  await renderFlowBudget(chain, from);
}

// ---------------------------------------------------------------------------
// Header (mobile menu)
// ---------------------------------------------------------------------------

function initHeader(): void {
  const button = document.getElementById('menuBtn');
  const header = button?.closest('.site-header');
  if (!button || !header) return;
  button.addEventListener('click', () => {
    const open = header.classList.toggle('nav-open');
    button.setAttribute('aria-expanded', open ? 'true' : 'false');
  });
  const nav = document.getElementById('siteNav');
  nav?.addEventListener('click', (event) => {
    if ((event.target as HTMLElement).closest('a')) {
      header.classList.remove('nav-open');
      button.setAttribute('aria-expanded', 'false');
    }
  });
}

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------

function boot(): void {
  try {
    // One bundle runs every page. Each page declares its section in
    // <body data-page="..."> and only that section is initialised.
    initHeader();
    const page = document.body.dataset.page ?? 'dashboard';
    if (page === 'dashboard' || page === 'x402' || page === 'graph') {
      void refreshLiveState();
    }
    if (page === 'dashboard') {
      void renderChainStatus();
      void renderSpendGuard();
      void renderContractWallet();
    }
    if (page === 'graph') {
      // Resolve the chain first: a browser with no saved run reads
      // the exported public passports on this site before the tree is
      // drawn, so a stranger sees the live chain instead of mock.
      void ensurePageChain().then(() => renderGraph());
    }
    if (page === 'delegate') void initDelegation();
    if (page === 'verify') {
      void ensurePageChain().then(() => initVerification());
    }
    if (page === 'demo') {
      const modeLine = document.getElementById('demoModeLine');
      if (modeLine !== null) {
        void ensurePageChain().then((source) => {
          const tokens = source.passports
            .map((p) => source.tokenNumberFor(p))
            .filter((n): n is number => n !== null)
            .join(', ');
          if (source.mode === 'live') {
            modeLine.innerHTML = `${badge('LIVE', 'ok')} Live chain in this browser: the test runs against the saved live chain from the live run (tokens ${tokens}).`;
          } else if (source.mode === 'public') {
            modeLine.innerHTML = `${badge('LIVE (public passports)', 'ok')} Live chain from public passports on this site: the test runs against the real registered agents, each fingerprint verified against the chain just now (tokens ${tokens}).`;
          } else if (source.mode === 'failed') {
            modeLine.innerHTML = `${badge('FAILED', 'bad')} ${esc(source.failure ?? 'The saved live chain could not be used.')}`;
          } else {
            modeLine.innerHTML = `${badge('MOCK', 'info')} Mock chain in this browser: the test runs a fresh mock chain in memory.${source.note ? ` ${esc(source.note)}` : ''}`;
          }
        });
      }
      el<HTMLButtonElement>('demoRunBtn').addEventListener('click', () => {
        void runRogueTest();
      });
    }
    if (page === 'attack-lab') initAttackLab();
    if (page === 'merchants') initMerchants();
    if (page === 'evidence') initEvidence();
    if (page === 'flow') void initFlow();
    if (page === 'identity') initIdentity();
  } catch (error) {
    const banner = el<HTMLElement>('bootError');
    banner.classList.add('show');
    banner.innerHTML = `<strong>The product page could not start.</strong> ${esc(
      error instanceof Error ? error.message : String(error),
    )}`;
  }
}

boot();
