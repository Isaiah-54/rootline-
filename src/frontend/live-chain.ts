/**
 * Saved live chain: the live run dApp (index.html) keeps the three demo
 * passports and the root signature in this browser under RUN_STATE_KEY,
 * so a run that stops halfway resumes instead of starting over. The
 * Rogue Subagent Test reads the same saved chain when it exists and
 * runs the real engine against it, labelled LIVE. When it does not
 * exist, the test runs the mock chain instead.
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
 * RegisterData anchor state, verified live on 2026-12-03 (procurement)
 * and 2026-12-04 (research and price comparison); see
 * docs/anchor-results-20261203.json, docs/anchor-results-20261204.json
 * and app/live-state.json. The indexer does not carry RegisterData
 * transactions, so the live fetch cannot derive anchors and uses these
 * verified facts instead. The fingerprint metadata entry and the
 * RegisterData anchor are different proofs: all three agents have both.
 * All three anchors were sent by the facilitator account, not by the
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
  /** Token numbers in root to leaf order: 1703, 1704, 1705. */
  tokenNumbers: [number, number, number];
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
 * Parse a saved live run state (the JSON the dApp stores) into the three
 * live passports, leaf first. Fills in a missing signer key the same way
 * the dApp verify button does: the root passport takes the root account
 * credential key, a child takes its parent passport agentPublicKey.
 * Returns 'none' when there is no saved state, 'incomplete' when a
 * passport is missing, and 'malformed' when the saved state is not the
 * shape the dApp writes. Never throws.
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
  const s = state as { version?: unknown; account?: unknown; agents?: unknown };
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
  const missing: string[] = [];
  for (let i = 0; i < 3; i++) {
    const a = agents[i]!;
    if (!a || typeof a !== 'object' || !a.body || !a.fingerprint || !a.passportId || !a.signature) {
      missing.push(LIVE_CHAIN_ROLES[i]!);
    }
  }
  if (missing.length > 0) return { status: 'incomplete', missing };
  const passports: Passport[] = [];
  for (let i = 2; i >= 0; i--) {
    const a = agents[i]!;
    if (typeof a.fingerprint !== 'string' || !HEX64.test(a.fingerprint)) {
      return { status: 'malformed', reason: `the ${LIVE_CHAIN_ROLES[i]} fingerprint is not 64 hex characters` };
    }
    if (a.passportId !== `rl_${a.fingerprint.slice(0, 16)}`) {
      return { status: 'malformed', reason: `the ${LIVE_CHAIN_ROLES[i]} passport id does not match its fingerprint` };
    }
    if (
      !a.signature ||
      typeof a.signature !== 'object' ||
      a.signature.algorithm !== 'ed25519' ||
      typeof a.signature.signature !== 'string' ||
      !HEX128.test(a.signature.signature)
    ) {
      return { status: 'malformed', reason: `the ${LIVE_CHAIN_ROLES[i]} signature is not a 128 hex character Ed25519 signature` };
    }
    let publicKey: string | null =
      typeof a.signature.publicKey === 'string' && HEX64.test(a.signature.publicKey)
        ? a.signature.publicKey
        : null;
    if (publicKey === null) {
      // A saved signature may not record its signer key: the root
      // passport was signed by the wallet in an earlier run, and a
      // wallet signature records publicKey null. The signer is still
      // known: the root takes the root account credential key, and a
      // child was signed by its parent agent, whose key is the parent
      // passport agentPublicKey.
      if (a.body!.parentPassportHash === null) {
        publicKey = ROOT_ACCOUNT_KEY;
      } else if (i > 0) {
        const parent = agents[i - 1]!;
        const parentKey = parent.body?.agentPublicKey;
        if (typeof parentKey === 'string' && HEX64.test(parentKey)) publicKey = parentKey;
      }
      if (publicKey === null) {
        return { status: 'malformed', reason: `the ${LIVE_CHAIN_ROLES[i]} signature has no signer key and none can be filled in` };
      }
    }
    const p = {
      ...(a.body as object),
      passportId: a.passportId,
      fingerprint: a.fingerprint,
      signature: { algorithm: 'ed25519' as const, signature: a.signature.signature, publicKey },
    } as Passport;
    passports.push(p);
  }
  const tokenNumbers = agents.map((a) =>
    typeof a.tokenNumber === 'number' ? a.tokenNumber : 0,
  ) as [number, number, number];
  return {
    status: 'ok',
    chain: {
      passports,
      price: passports[0]!,
      research: passports[1]!,
      root: passports[2]!,
      tokenNumbers,
    },
  };
}

/**
 * Chain facts for the real engine over a saved live chain. The anchors
 * are the three verified RegisterData anchors recorded in this page; the
 * tokens are active (the live run linked metadata to them); no
 * revocation was ever recorded for them. No wallet, no relay, no
 * network: pure logic over the saved passports. With a leaf, the chain
 * is ordered from that leaf via parent links, as the mock factsFor
 * does; without one, the full chain leaf first.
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
          : chain.passports.find((p) => p.fingerprint === parentHash);
    }
  } else {
    ordered.push(...chain.passports);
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
 * Runs a READ_DATA check from each of the three agents as leaf, over
 * the verified RegisterData anchors and the root account key. Pure:
 * no DOM, no network, no signing, no transaction. The Verification
 * and Authority graph pages call this before trusting a saved chain:
 * a chain that parses but does not verify fails closed there, never
 * silently falling back to the mock chain.
 */
export type SavedChainVerification =
  | { ok: true }
  | { ok: false; leaf: Passport; reason: string; explanation: string };

export function verifySavedLiveChain(
  chain: SavedLiveChain,
  opts: { rootAccountKeys?: string[]; anchorFingerprints?: string[] } = {},
): SavedChainVerification {
  for (const leaf of [chain.root, chain.research, chain.price]) {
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
