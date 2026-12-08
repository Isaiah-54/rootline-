/**
 * ROOTLINE Authority Passport types.
 * See ARCHITECTURE.md sections 3-6. The JSON Schema at
 * passport.schema.json is the authority; these types mirror it.
 */

/** Closed permission vocabulary, v1. Unknown strings are rejected at creation. */
export type Permission =
  | 'READ_DATA'
  | 'SEARCH_WEB'
  | 'QUERY_PRICE_API'
  | 'MAKE_PURCHASE'
  | 'TRANSFER_FUNDS'
  | 'CREATE_SUBAGENTS';

export const PERMISSIONS: readonly Permission[] = [
  'READ_DATA',
  'SEARCH_WEB',
  'QUERY_PRICE_API',
  'MAKE_PURCHASE',
  'TRANSFER_FUNDS',
  'CREATE_SUBAGENTS',
];

/** Maximum delegation depth. Root passport has maxDepth 3, depth 0. */
export const MAX_DELEGATION_DEPTH = 3;

export interface RegistryContract {
  index: number;
  subindex: number;
}

/** A CIS-8004 agent token address. */
export interface TokenAddress {
  registryContract: RegistryContract;
  /** Hex token id, exactly as the registry returns it. */
  tokenId: string;
}

export type GrantedBy =
  | { kind: 'human'; account: string }
  | { kind: 'agent'; tokenId: string };

export interface PassportConstraints {
  /** Maximum spend per single action, in CCD. Absent means unbounded. */
  maxSpendCcd?: number;
}

export interface PassportSignature {
  algorithm: 'ed25519';
  /** Hex encoded Ed25519 public key of the signer, or null when a wallet signed and the page could not read the key. Root verification then uses the keys on the root account. */
  publicKey: string | null;
  /** Hex encoded Ed25519 signature over the canonical passport bytes. */
  signature: string;
}

/**
 * One Authority Passport. The full passport stays off chain; only its
 * fingerprint is anchored with a RegisterData transaction.
 */
export interface Passport {
  version: 'rootline/1';
  /** "rl_" plus the first 16 hex chars of the fingerprint. */
  passportId: string;
  agent: TokenAddress;
  /** Hex Ed25519 public key of the agent this passport is issued to. */
  agentPublicKey: string;
  /** SHA-256 hex of the parent passport, or null for a root passport. */
  parentPassportHash: string | null;
  /** Concordium account address of the human root principal. */
  rootPrincipal: string;
  grantedBy: GrantedBy;
  permitted: Permission[];
  prohibited: Permission[];
  /** ISO 8601 UTC. Authority ends at this time. */
  expiry: string;
  /** ISO 8601 UTC. */
  issuedAt: string;
  /** Hops from the root. Root is 0. */
  depth: number;
  /** Remaining delegation depth allowed below this passport. Root is 3. */
  maxDepth: number;
  constraints?: PassportConstraints;
  signature: PassportSignature;
  /** SHA-256 hex of the canonical bytes (passport without signature/fingerprint). */
  fingerprint: string;
}

/** Passport without the signature and fingerprint: the signed body. */
export type PassportBody = Omit<Passport, 'signature' | 'fingerprint' | 'passportId'>;

/** RegisterData anchor payload for a passport fingerprint. */
export interface PassportAnchor {
  type: 'rootline/passport/1';
  passportFingerprint: string;
  passportId: string;
}

/**
 * RegisterData revocation record. See ARCHITECTURE.md section 8.
 *
 * The on chain JSON omits revokedAt: the anchor transaction's block
 * time is the revocation time. revokedAt is the submission time for
 * records built by revokeDelegationCore, and '' for records read
 * back from the chain. The verifier only checks that a revocation
 * exists; it never reads revokedAt for a decision.
 */
export interface RevocationRecord {
  type: 'rootline/revoke/1';
  passportFingerprint: string;
  revokedBy: string;
  revokedAt: string;
  reason: string;
}

/**
 * Verified by Concordium badge fact for one agent, from the hosted Agent Registry MCP
 * badge check (GET /v1/check-badge/<badge>?network=testnet). See
 * ARCHITECTURE.md section 6.2 step 4f.
 *
 * - 'valid': the badge check says badge_valid true. The agent's card
 *   is fetched, its SHA-256 equals the on chain metadata hash, the
 *   owner and contracts match, and the token is Active.
 * - 'invalid': a badge is presented (an Agent Card is set) but the
 *   badge check fails: the token is not Active, the card cannot be
 *   fetched, or the card hash does not match the chain. The verifier
 *   denies with BADGE_INVALID.
 * - 'none': the agent has no Agent Card set on chain, so there is no
 *   badge to check. The passport chain decides alone. This is the
 *   revocation experiment branch (tokens 1780-1782) and the orphan
 *   registrations (1778, 1779): the MCP answers badge_valid false
 *   with the single issue "no agent_uri set on chain", which is a
 *   missing badge, not a failed one.
 */
export interface BadgeFact {
  /** Base58Check badge token address for the agent. */
  badge: string;
  status: 'valid' | 'invalid' | 'none';
  /** Issue messages from the badge check, empty when valid. */
  issues: string[];
}

/** Every decision the verifier can return. See ARCHITECTURE.md section 6.3. */
export type ReasonCode =
  | 'ALLOW'
  | 'ACTION_NOT_PERMITTED'
  | 'ACTION_PROHIBITED'
  | 'PERMISSION_EXCEEDS_PARENT'
  | 'PROHIBITION_REMOVED'
  | 'EXPIRY_EXCEEDS_PARENT'
  | 'DEPTH_EXCEEDED'
  | 'CHAIN_TOO_DEEP'
  | 'CHAIN_BROKEN'
  | 'ROOT_PRINCIPAL_CHANGED'
  | 'PARENT_LINK_BROKEN'
  | 'GRANTER_MISMATCH'
  | 'SPEND_LIMIT_EXCEEDED'
  | 'BRANCH_SPEND_LIMIT_EXCEEDED'
  | 'AMOUNT_REQUIRED'
  | 'INVALID_AMOUNT'
  | 'INVALID_SPEND_LIMIT'
  | 'INVALID_DATE'
  | 'ROOT_OWNER_MISMATCH'
  | 'BAD_SIGNATURE'
  | 'BAD_ROOT'
  | 'FINGERPRINT_MISMATCH'
  | 'ANCHOR_NOT_FOUND'
  | 'AGENT_REVOKED'
  | 'BADGE_INVALID'
  | 'REVOKED'
  | 'REVOKED_ANCESTOR'
  | 'EXPIRED'
  | 'UNKNOWN_AGENT'
  | 'UNKNOWN_ACTION'
  | 'PASSPORT_AGENT_MISMATCH'
  | 'STALE_REVOCATION_DATA'
  | 'REGISTRY_UNAVAILABLE';

export interface ChainHop {
  passport: Passport;
  /** What narrowed at this hop relative to the parent, for display. */
  narrowed: string[];
  status: 'valid' | 'expired' | 'revoked' | 'invalidated-by-ancestor';
}

export interface VerifyDecision {
  decision: 'ALLOW' | 'DENY';
  reason: ReasonCode;
  /** Human readable explanation, shown on screen in the demo. */
  explanation: string;
  /** The passport the decision failed on, if any. */
  failedOn?: string;
  /** Full chain trace, leaf to root. */
  chain: ChainHop[];
  rootPrincipal: string;
  /** Timestamp of the revocation data used, for the freshness policy. */
  revocationDataAsOf: string;
  /**
   * Finalized-block snapshot the revocation data is current as of,
   * when the caller took one (server paths). Lets anyone check the
   * freshness claim independently: the block hash is on chain, its
   * time is the chain's time, not the verifier's clock. Absent on
   * paths that build facts locally (frontend saved chain).
   */
  revocationSnapshot?: RevocationSnapshot;
}

/**
 * A finalized Concordium block the revocation reads are current as of.
 * The snapshot is taken BEFORE the fact reads, so the reads can only
 * be fresher than it claims; the freshness check then measures the
 * age of this chain time against the verifier clock, which is what
 * makes the window meaningful (a server clock alone can never fail
 * its own check). blockHeight is a decimal string because heights
 * exceed the safe integer range in JSON; blockHash is 64 lowercase
 * hex characters; blockTime is ISO 8601 UTC.
 */
export interface RevocationSnapshot {
  blockHeight: string;
  blockHash: string;
  blockTime: string;
}
