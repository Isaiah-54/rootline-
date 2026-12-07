/**
 * Saved live chain: the live run dApp (index.html) keeps the demo
 * passports and the root signature in this browser under
 * RUN_STATE_KEY, so a run that stops halfway resumes instead of
 * starting over. Delegated children are kept alongside the three
 * demo agents. The Rogue Subagent Test reads the same saved chain
 * when it exists and runs the real engine against it, labelled LIVE.
 * When it does not exist, the test runs the mock chain instead. The
 * public passports file (app/live-passports.json) is the same
 * passports without any private material, for strangers: see
 * buildPublicPassportsJson and parsePublicPassports below.
 *
 * Pure module: no DOM, no window, no network. The saved chain is read
 * only here: this page never writes it, never asks for a seed, and
 * never signs anything.
 */
import type { ChainFacts } from '../engine/verify.js';
import { verifyChain } from '../engine/verify.js';
import type { Passport, TokenAddress } from '../passport/types.js';
import { tokenIdHex, type LiveAnchor } from './live-agents.js';

/** Display name for a live passport, by its token number. */
export function liveNameFor(passport: Passport): string {
  if (passport.agent.tokenId === tokenIdHex(1703)) return 'Procurement agent';
  if (passport.agent.tokenId === tokenIdHex(1704)) return 'Research agent';
  if (passport.agent.tokenId === tokenIdHex(1705)) return 'Price comparison agent';
  if (passport.agent.tokenId === tokenIdHex(1754)) return 'Research agent';
  return `Agent ${passport.agent.tokenId}`;
}

/** Facilitator account that sent the RegisterData anchors. */
export const FACILITATOR_ADDRESS = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';

/**
 * The hosted live merchant endpoint. The product frontend is served from
 * both GitHub Pages and Vercel, so a relative /api/merchant-pay path only
 * works on Vercel — on GitHub Pages the same POST 405s. The dApp's public
 * verifier uses the same pattern (PUBLIC_VERIFIER_URL in index.html).
 */
export const MERCHANT_PAY_URL = 'https://rootline-fawn.vercel.app/api/merchant-pay';

/**
 * The hosted public verifier endpoint. Same absolute URL pattern as
 * the merchant endpoint: the product frontend is served from both
 * GitHub Pages and Vercel, so a relative /api path only works on
 * Vercel. The live run dApp at the repo root defines the same URL
 * as PUBLIC_VERIFIER_URL in index.html.
 */
export const PUBLIC_VERIFIER_URL = 'https://rootline-fawn.vercel.app/api/verify-authority';

/**
 * The hosted spend status endpoint. Read only: today's spend and the
 * daily caps for the facilitator and the payer, both balances, and
 * whether one more Merchant A run fits. The Live flow page reads it
 * before showing the merchant trigger, so a visitor sees the real
 * remaining budget instead of a dead button.
 */
export const SPEND_STATUS_URL = 'https://rootline-fawn.vercel.app/api/spend-status';

/**
 * The hosted contract spend status endpoint. Read only: the
 * spend-wallet contract's on-chain state (paused flag, balance,
 * trusted verifier key, per-agent budgets). The dashboard contract
 * wallet panel reads it. The contract address comes from the
 * deployment; before the contract is deployed the endpoint answers
 * 503 and the panel says so.
 */
export const CONTRACT_SPEND_STATUS_URL = 'https://rootline-fawn.vercel.app/api/contract-spend-status';

/**
 * The contract wallet record, published on this site when the test
 * branch is deployed: the contract address and the test agent token
 * id, so the dashboard panel knows which agent's budget to ask the
 * contract spend status endpoint for. Written by
 * scripts/contract-wallet-test-branch.ts after the live proof.
 */
export const CONTRACT_WALLET_RECORD_URL = './contract-wallet.json';

/**
 * The hosted identity endpoints. Same absolute URL pattern as the
 * verifier: the frontend is served from both GitHub Pages and
 * Vercel. Status reads the root credential live and the recorded
 * proof metadata. Challenge issues a single use proof challenge.
 * Verify checks a wallet presentation in process and binds it to
 * the root credential. The claim ceiling is a ZK attribute proof
 * against a testnet identity issued without real world document
 * verification.
 */
export const IDENTITY_STATUS_URL = 'https://rootline-fawn.vercel.app/api/identity-status';
export const IDENTITY_CHALLENGE_URL = 'https://rootline-fawn.vercel.app/api/identity-challenge';
export const IDENTITY_VERIFY_URL = 'https://rootline-fawn.vercel.app/api/identity-verify';

/**
 * RegisterData anchor state, verified live on 2026-12-03 (procurement)
 * and 2026-12-04 (research and price comparison); see
 * docs/anchor-results-20261203.json, docs/anchor-results-20261204.json
 * and app/live-state.json. The child anchor for token 1754 was
 * verified live on 2026-12-04. The indexer does not carry RegisterData
 * transactions, so the live fetch cannot derive anchors and uses these
 * verified facts instead. The fingerprint metadata entry and the
 * RegisterData anchor are different proofs: all four agents have both.
 * All four anchors were sent by the facilitator account, not by the
 * human root wallet, because the wallet cannot send the registerData
 * transaction type over WalletConnect.
 */
export const KNOWN_ANCHORS: LiveAnchor[] = [
  {
    tokenId: 1703,
    role: 'procurement',
    status: 'anchored',
    passportId: 'rl_14d9c8dee5a14670',
    fingerprint: '14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64',
    txHash: 'e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67',
    blockHash: 'e0229410e6825ab171bd3d44b90fe3f9e276688fe947eda307c91356a40812b4',
    feeCcd: '5.222906',
    sender: FACILITATOR_ADDRESS,
    payloadType: 'rootline/passport/1',
  },
  {
    tokenId: 1704,
    role: 'research',
    status: 'anchored',
    passportId: 'rl_ed39512499a283a6',
    fingerprint: 'ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622',
    txHash: 'f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6',
    blockHash: '7eeef25f7f142364bf920946ed9e1756ae08d18b310e22711205db96be164b5f',
    feeCcd: '5.163900',
    sender: FACILITATOR_ADDRESS,
    payloadType: 'rootline/passport/1',
  },
  {
    tokenId: 1705,
    role: 'price comparison',
    status: 'anchored',
    passportId: 'rl_0f157c3faa5f21c0',
    fingerprint: '0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b',
    txHash: 'd8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de',
    blockHash: 'f493456bcb13e32bfa2752b3cdc3d573db0643e881bd6aa9662bd1a78215126a',
    feeCcd: '5.163900',
    sender: FACILITATOR_ADDRESS,
    payloadType: 'rootline/passport/1',
  },
  {
    tokenId: 1754,
    role: 'research',
    status: 'anchored',
    passportId: 'rl_913459a0e719fcfb',
    fingerprint: '913459a0e719fcfb3daaeaea48540b80f77fd7c613f4655ebeaa9c400eaffffc',
    txHash: '54d42acac0466159f373bfdd5c7c0b9290054dc9265ee0049b6eb0ea92679b17',
    blockHash: 'c6492eb9cab97e023ad3721cb5180f5d37dcdcb4ef82c8e276df2c657a4b8f8d',
    feeCcd: '5.218732',
    sender: FACILITATOR_ADDRESS,
    payloadType: 'rootline/passport/1',
  },
];


/** Human root principal: the verified Concordium testnet account. */
export const ROOT_PRINCIPAL = '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';


/** localStorage key the live run dApp saves the demo chain under. */
export const RUN_STATE_KEY = 'rootline-live-run-state-v1';

/**
 * Public key on the root principal Concordium account, recorded from the
 * account info on chain. Public data, already recorded in the live run
 * dApp. Used to fill in a saved root signature that does not record its
 * signer key (a wallet signature records publicKey null), and as the
 * root account key set for the engine.
 */
export const ROOT_ACCOUNT_KEY =
  '05c545e6a7da24aa43e2e423dfc8769d624f5b7b2143863c6c0ff903cfe81dd9';

/** Roles in the order the live run stores them: root first, leaf last. */
const LIVE_CHAIN_ROLES = ['procurement', 'research', 'price comparison'] as const;

export interface SavedLiveChain {
  /** Passports in chain order, leaf first, root last. */
  passports: Passport[];
  root: Passport;
  research: Passport;
  price: Passport;
  /** Delegated child passports, if any (token 1754 is the live child). */
  children: Passport[];
  /** Token numbers in root to leaf order: 1703, 1704, 1705. */
  tokenNumbers: [number, number, number];
  /** Token numbers of the delegated children, in saved order. */
  childTokenNumbers: number[];
}

export type SavedChainLoad =
  | { status: 'none' }
  | { status: 'incomplete'; missing: string[] }
  | { status: 'malformed'; reason: string }
  | { status: 'ok'; chain: SavedLiveChain };

const HEX64 = /^[0-9a-f]{64}$/i;
const HEX128 = /^[0-9a-f]{128}$/i;

interface SavedAgentEntry {
  role?: unknown;
  tokenNumber?: unknown;
  tokenId?: unknown;
  body?: Record<string, unknown> | null;
  fingerprint?: unknown;
  passportId?: unknown;
  signature?: {
    algorithm?: unknown;
    signature?: unknown;
    publicKey?: unknown;
  } | null;
}

/**
 * Parse a saved live run state (the JSON the dApp stores) into the
 * live passports, leaf first, plus any delegated children. Fills in a
 * missing signer key the same way the dApp verify button does: the
 * root passport takes the root account credential key, a child takes
 * its parent passport agentPublicKey. Returns 'none' when there is no
 * saved state, 'incomplete' when a passport is missing, and
 * 'malformed' when the saved state is not the shape the dApp writes.
 * Never throws.
 */
export function parseSavedLiveChain(raw: string | null): SavedChainLoad {
  if (raw === null || raw === '') return { status: 'none' };
  let state: unknown;
  try {
    state = JSON.parse(raw) as unknown;
  } catch {
    return { status: 'malformed', reason: 'the saved state is not valid JSON' };
  }
  if (!state || typeof state !== 'object') {
    return { status: 'malformed', reason: 'the saved state is not an object' };
  }
  const s = state as {
    version?: unknown;
    account?: unknown;
    agents?: unknown;
    children?: unknown;
  };
  if (s.version !== 1) {
    return { status: 'malformed', reason: 'the saved state version is not 1' };
  }
  if (s.account !== ROOT_PRINCIPAL) {
    return { status: 'malformed', reason: 'the saved state is for a different account' };
  }
  if (!Array.isArray(s.agents) || s.agents.length !== 3) {
    return { status: 'malformed', reason: 'the saved state does not hold three agents' };
  }
  const agents = s.agents as SavedAgentEntry[];
  const children =
    s.children === undefined
      ? []
      : Array.isArray(s.children)
        ? (s.children as SavedAgentEntry[])
        : null;
  if (children === null) {
    return { status: 'malformed', reason: 'the saved state children are not an array' };
  }
  const missing: string[] = [];
  for (let i = 0; i < 3; i++) {
    const a = agents[i]!;
    if (!a || typeof a !== 'object' || !a.body || !a.fingerprint || !a.passportId || !a.signature) {
      missing.push(LIVE_CHAIN_ROLES[i]!);
    }
  }
  if (missing.length > 0) return { status: 'incomplete', missing };
  // Build one passport from a saved entry. A saved signature may not
  // record its signer key: the root passport was signed by the wallet
  // in an earlier run, and a wallet signature records publicKey null.
  // The signer is still known: the root takes the root account
  // credential key, and a child was signed by its parent agent, whose
  // key is the parent passport agentPublicKey.
  const buildOne = (
    entry: SavedAgentEntry,
    label: string,
    parentKey: (parentHash: string | null) => string | null,
  ): { ok: true; passport: Passport } | { ok: false; reason: string } => {
    if (typeof entry.fingerprint !== 'string' || !HEX64.test(entry.fingerprint)) {
      return { ok: false, reason: `the ${label} fingerprint is not 64 hex characters` };
    }
    if (entry.passportId !== `rl_${entry.fingerprint.slice(0, 16)}`) {
      return { ok: false, reason: `the ${label} passport id does not match its fingerprint` };
    }
    if (
      !entry.signature ||
      typeof entry.signature !== 'object' ||
      entry.signature.algorithm !== 'ed25519' ||
      typeof entry.signature.signature !== 'string' ||
      !HEX128.test(entry.signature.signature)
    ) {
      return { ok: false, reason: `the ${label} signature is not a 128 hex character Ed25519 signature` };
    }
    let publicKey: string | null =
      typeof entry.signature.publicKey === 'string' && HEX64.test(entry.signature.publicKey)
        ? entry.signature.publicKey
        : null;
    if (publicKey === null) {
      if (entry.body!.parentPassportHash === null) {
        publicKey = ROOT_ACCOUNT_KEY;
      } else {
        publicKey = parentKey(entry.body!.parentPassportHash as string | null);
      }
      if (publicKey === null) {
        return { ok: false, reason: `the ${label} signature has no signer key and none can be filled in` };
      }
    }
    return {
      ok: true,
      passport: {
        ...(entry.body as object),
        passportId: entry.passportId,
        fingerprint: entry.fingerprint,
        signature: { algorithm: 'ed25519' as const, signature: entry.signature.signature, publicKey },
      } as Passport,
    };
  };
  const passports: Passport[] = [];
  for (let i = 2; i >= 0; i--) {
    const a = agents[i]!;
    const built = buildOne(a, LIVE_CHAIN_ROLES[i]!, (parentHash) => {
      if (parentHash === null) return ROOT_ACCOUNT_KEY;
      if (i === 0) return null;
      const parent = agents[i - 1]!;
      const parentKey = parent.body?.agentPublicKey;
      return typeof parentKey === 'string' && HEX64.test(parentKey) ? parentKey : null;
    });
    if (!built.ok) return { status: 'malformed', reason: built.reason };
    passports.push(built.passport);
  }
  // Delegated children, in saved order. A child was signed by its
  // parent agent, found by the parent passport hash across the demo
  // agents and any earlier child.
  const childPassports: Passport[] = [];
  for (let c = 0; c < children.length; c++) {
    const entry = children[c]!;
    if (
      !entry ||
      typeof entry !== 'object' ||
      !entry.body ||
      !entry.fingerprint ||
      !entry.passportId ||
      !entry.signature
    ) {
      return { status: 'malformed', reason: `a delegated child entry is incomplete` };
    }
    const label = `child ${typeof entry.tokenNumber === 'number' ? entry.tokenNumber : c + 1}`;
    const built = buildOne(entry, label, (parentHash) => {
      if (parentHash === null) return null;
      const allEntries = [...agents, ...children.slice(0, c)];
      const parent = allEntries.find((e) => e.fingerprint === parentHash);
      const parentKey = parent?.body?.agentPublicKey;
      return typeof parentKey === 'string' && HEX64.test(parentKey) ? parentKey : null;
    });
    if (!built.ok) return { status: 'malformed', reason: built.reason };
    childPassports.push(built.passport);
  }
  const tokenNumbers = agents.map((a) =>
    typeof a.tokenNumber === 'number' ? a.tokenNumber : 0,
  ) as [number, number, number];
  const childTokenNumbers = children.map((c) =>
    typeof c.tokenNumber === 'number' ? c.tokenNumber : 0,
  );
  return {
    status: 'ok',
    chain: {
      passports,
      price: passports[0]!,
      research: passports[1]!,
      root: passports[2]!,
      children: childPassports,
      tokenNumbers,
      childTokenNumbers,
    },
  };
}

/**
 * Chain facts for the real engine over a saved live chain. The anchors
 * are the verified RegisterData anchors recorded in this page; the
 * tokens are active (the live run linked metadata to them); no
 * revocation was ever recorded for them. No wallet, no relay, no
 * network: pure logic over the saved passports. With a leaf, the chain
 * is ordered from that leaf via parent links, as the mock factsFor
 * does; without one, the full chain leaf first. Delegated children
 * are part of the chain: a walk from a child follows its parent link
 * into the demo agents.
 */
export function liveFactsFor(
  chain: SavedLiveChain,
  leaf: Passport | null = null,
  opts: {
    rootAccountKeys?: string[];
    anchorFingerprints?: string[];
    /**
     * Treat the root passport as revoked (a revocation record built in
     * this browser and evaluated by the real engine). Preview only:
     * no transaction is sent and nothing on chain changes. The Attack
     * Lab scenario C uses this; the Rogue Test step 6 uses its own
     * blast radius preview instead.
     */
    revokeRoot?: boolean;
    /**
     * Extra fingerprints to treat as anchored, on top of the verified
     * RegisterData anchors. In memory only. The Attack Lab scenario E
     * uses this for the forged candidate, so the anchor check passes
     * and the signature check is the one that fails — exactly as the
     * mock chain anchors the forged fingerprint in memory.
     */
    extraAnchors?: string[];
    /**
     * Date the revocation data as of one hour ago, so the engine
     * denies with STALE_REVOCATION_DATA. Mirrors the mock factsFor
     * stale option exactly (same one hour offset). Preview only:
     * no revocation is recorded and nothing on chain changes. The
     * Verification page stale checkbox uses this in LIVE mode.
     */
    stale?: boolean;
  } = {},
): ChainFacts {
  const rootAccountKeys = opts.rootAccountKeys ?? [ROOT_ACCOUNT_KEY];
  const anchorFingerprints = [
    ...(opts.anchorFingerprints ??
      KNOWN_ANCHORS.filter(
        (a): a is LiveAnchor & { fingerprint: string } => a.fingerprint !== null,
      ).map((a) => a.fingerprint)),
    ...(opts.extraAnchors ?? []),
  ];
  const ordered: Passport[] = [];
  const allPassports = [...chain.passports, ...chain.children];
  if (leaf !== null) {
    const seen = new Set<string>();
    let current: Passport | undefined = leaf;
    while (current !== undefined) {
      if (seen.has(current.fingerprint)) break;
      seen.add(current.fingerprint);
      ordered.push(current);
      const parentHash: string | null = current.parentPassportHash;
      current =
        parentHash === null
          ? undefined
          : allPassports.find((p) => p.fingerprint === parentHash);
    }
  } else {
    ordered.push(...chain.passports, ...chain.children);
  }
  const revocations = new Map<string, { revokedBy: string; revokedAt: string }>();
  if (opts.revokeRoot === true) {
    revocations.set(chain.root.fingerprint, {
      revokedBy: ROOT_PRINCIPAL,
      revokedAt: new Date().toISOString(),
    });
  }
  const revocationDataAsOf =
    opts.stale === true
      ? new Date(Date.now() - 3600 * 1000).toISOString()
      : new Date().toISOString();
  return {
    chain: ordered,
    anchors: new Map(anchorFingerprints.map((fp) => [fp, true] as const)),
    revocations,
    registryStatus: new Map(ordered.map((p) => [p.agent.tokenId, 'active' as const])),
    rootAccountKeys: [...rootAccountKeys],
    revocationDataAsOf,
    rootAgentOwner: ROOT_PRINCIPAL,
  };
}

/**
 * Does a saved live chain verify end to end with the real engine?
 * Runs a READ_DATA check from each of the demo agents and each
 * delegated child as leaf, over the verified RegisterData anchors and
 * the root account key. Pure: no DOM, no network, no signing, no
 * transaction. The Verification and Authority graph pages call this
 * before trusting a saved chain: a chain that parses but does not
 * verify fails closed there, never silently falling back to the mock
 * chain.
 */
export type SavedChainVerification =
  | { ok: true }
  | { ok: false; leaf: Passport; reason: string; explanation: string };

export function verifySavedLiveChain(
  chain: SavedLiveChain,
  opts: { rootAccountKeys?: string[]; anchorFingerprints?: string[] } = {},
): SavedChainVerification {
  for (const leaf of [chain.root, chain.research, chain.price, ...chain.children]) {
    const decision = verifyChain(
      leaf.agent,
      'READ_DATA',
      liveFactsFor(chain, leaf, {
        rootAccountKeys: opts.rootAccountKeys,
        anchorFingerprints: opts.anchorFingerprints,
      }),
    );
    if (decision.decision !== 'ALLOW') {
      return {
        ok: false,
        leaf,
        reason: decision.reason,
        explanation: decision.explanation,
      };
    }
  }
  return { ok: true };
}

/**
 * Which live chain each merchant verifies. Merchant A (Northlight Data,
 * READ_DATA) uses the procurement agent as its leaf, alone: the
 * procurement passport is the root of the saved chain (its parent is
 * the human principal, not another passport), it permits READ_DATA and
 * carries no spend cap, so a 1 test CCD read is allowed. Merchant B
 * (Meridian Intel, MAKE_PURCHASE) keeps the price comparison agent
 * with the full saved chain, so the purchase is denied with
 * ACTION_NOT_PERMITTED.
 */
export interface LiveMerchantChains {
  merchantA: { agent: TokenAddress; passports: Passport[] };
  merchantB: { agent: TokenAddress; passports: Passport[] };
}

export function liveMerchantChains(chain: SavedLiveChain): LiveMerchantChains {
  return {
    merchantA: { agent: chain.root.agent, passports: [chain.root] },
    merchantB: { agent: chain.price.agent, passports: chain.passports },
  };
}

// ---------------------------------------------------------------------------
// Public passports: the owner can export the passports from the live run
// dApp as a JSON file (app/live-passports.json) so a stranger opening
// the product pages sees the real chain instead of the mock demo
// chain. Passports are public, signed, verifiable claims: the body
// plus the signature, nothing else. The export carries no private
// key, no seed, no mnemonic and no wallet secret, because the
// builder below only picks the allowlisted public fields.
// ---------------------------------------------------------------------------

/** Format marker for the exported public passports file. */
export const PUBLIC_PASSPORTS_FORMAT = 'rootline/public-passports/1';

/** Fields one exported passport entry carries. Nothing else is ever written. */
const PUBLIC_ENTRY_FIELDS = [
  'role',
  'tokenNumber',
  'tokenId',
  'body',
  'fingerprint',
  'passportId',
  'signature',
] as const;

export type PublicPassportsBuild =
  | { ok: true; json: string; exported: number }
  | { ok: false; error: string };

/**
 * Build the public passports export from a saved run state (the JSON
 * the dApp stores). Only completed passports are exported, and only
 * the allowlisted public fields: role, token number, token id, the
 * passport body, the fingerprint, the passport id and the signature.
 * The run seeds, the agent private keys and every other saved field
 * are never read, never copied and never appear in the output. Pure:
 * no DOM, no network, no signing.
 */
export function buildPublicPassportsJson(state: unknown): PublicPassportsBuild {
  if (!state || typeof state !== 'object') {
    return { ok: false, error: 'the saved run state is not an object' };
  }
  const s = state as { version?: unknown; account?: unknown; agents?: unknown; children?: unknown };
  if (s.version !== 1) {
    return { ok: false, error: 'the saved run state version is not 1' };
  }
  if (s.account !== ROOT_PRINCIPAL) {
    return { ok: false, error: 'the saved run state is for a different account' };
  }
  if (!Array.isArray(s.agents)) {
    return { ok: false, error: 'the saved run state does not hold agents' };
  }
  const children = Array.isArray(s.children) ? s.children : [];
  const pick = (entry: unknown): Record<string, unknown> | null => {
    if (!entry || typeof entry !== 'object') return null;
    const e = entry as Record<string, unknown>;
    if (
      !e.body ||
      typeof e.body !== 'object' ||
      typeof e.fingerprint !== 'string' ||
      typeof e.passportId !== 'string' ||
      !e.signature ||
      typeof e.signature !== 'object'
    ) {
      return null;
    }
    const out: Record<string, unknown> = {};
    for (const field of PUBLIC_ENTRY_FIELDS) {
      if (e[field] !== undefined) out[field] = e[field];
    }
    return out;
  };
  const agents: Record<string, unknown>[] = [];
  for (const entry of s.agents as unknown[]) {
    const picked = pick(entry);
    if (picked !== null) agents.push(picked);
  }
  const kids: Record<string, unknown>[] = [];
  for (const entry of children as unknown[]) {
    const picked = pick(entry);
    if (picked !== null) kids.push(picked);
  }
  if (agents.length === 0) {
    return { ok: false, error: 'the saved run holds no completed passport to export' };
  }
  return {
    ok: true,
    json: JSON.stringify(
      {
        version: 1,
        format: PUBLIC_PASSPORTS_FORMAT,
        account: ROOT_PRINCIPAL,
        exportedAt: new Date().toISOString(),
        agents,
        children: kids,
      },
      null,
      2,
    ),
    exported: agents.length + kids.length,
  };
}

/**
 * Parse an exported public passports file into the live chain, the
 * same shape parseSavedLiveChain returns. The envelope is checked
 * here (version, format, account, three demo agents); each entry is
 * checked by the saved chain parser, so a public file is held to the
 * same bar as the saved run. Returns 'none' when there is no file
 * content, 'incomplete' when a passport is missing, and 'malformed'
 * when the file is not the exported shape. Never throws.
 */
export function parsePublicPassports(raw: string | null): SavedChainLoad {
  if (raw === null || raw === '') return { status: 'none' };
  let file: unknown;
  try {
    file = JSON.parse(raw) as unknown;
  } catch {
    return { status: 'malformed', reason: 'the public passports file is not valid JSON' };
  }
  if (!file || typeof file !== 'object') {
    return { status: 'malformed', reason: 'the public passports file is not an object' };
  }
  const f = file as { version?: unknown; format?: unknown; account?: unknown; agents?: unknown; children?: unknown };
  if (f.version !== 1 || f.format !== PUBLIC_PASSPORTS_FORMAT) {
    return { status: 'malformed', reason: 'the public passports file is not the exported format' };
  }
  if (f.account !== ROOT_PRINCIPAL) {
    return { status: 'malformed', reason: 'the public passports file is for a different account' };
  }
  if (!Array.isArray(f.agents) || f.agents.length !== 3) {
    return { status: 'malformed', reason: 'the public passports file does not hold three agents' };
  }
  if (f.children !== undefined && !Array.isArray(f.children)) {
    return { status: 'malformed', reason: 'the public passports file children are not an array' };
  }
  return parseSavedLiveChain(
    JSON.stringify({
      version: 1,
      account: f.account,
      agents: f.agents,
      children: Array.isArray(f.children) ? f.children : [],
    }),
  );
}

/**
 * Pair each passport in a saved chain with its own token number.
 * Passports are leaf first and token numbers are root to leaf, so a
 * positional zip pairs the price passport with the procurement token
 * and the on chain check then compares the wrong fingerprint. Children
 * are in saved order in both lists, so they pair directly.
 */
export function passportsWithTokenNumbers(
  chain: SavedLiveChain,
): Array<{ passport: Passport; tokenNumber: number }> {
  return [
    ...chain.passports.map((passport, i) => ({
      passport,
      tokenNumber: chain.tokenNumbers[2 - i]!,
    })),
    ...chain.children.map((passport, i) => ({
      passport,
      tokenNumber: chain.childTokenNumbers[i]!,
    })),
  ];
}

/**
 * Delegation parents for a saved chain: every passport with its own
 * token number, the three base agents root first, then the delegated
 * children in saved order. The Delegation page lists these as the
 * parents a child can be issued from. A positional zip would pair the
 * price passport with the procurement token, so the pairing goes
 * through passportsWithTokenNumbers, never by position.
 */
export function delegationParents(
  chain: SavedLiveChain,
): Array<{ passport: Passport; tokenNumber: number }> {
  const pairs = passportsWithTokenNumbers(chain);
  return [...pairs.slice(0, 3).reverse(), ...pairs.slice(3)];
}
