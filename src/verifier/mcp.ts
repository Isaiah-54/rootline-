/**
 * Universal Authority Verifier: MCP server.
 * ARCHITECTURE.md section 9. Implemented Day 5 (6 December).
 *
 * Five tools, each a thin wrapper around the engine and the registry
 * client. The server makes access decisions; it never holds keys and
 * never issues passports.
 *
 * Tools: verify_authority, trace_authority, check_attenuation,
 * revoke_delegation, simulate_revocation.
 *
 * The core operations (verifyAuthority, traceAuthority,
 * checkAttenuationRequest, revokeDelegation, simulateRevocationRequest)
 * are exported so the REST mirror (src/verifier/rest.ts) can reuse the
 * exact same logic and return the exact same decisions.
 */
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { verifyChain, type ChainFacts } from '../engine/verify.js';
import { checkAttenuation } from '../engine/attenuation.js';
import { parseStrictIso8601Utc } from '../passport/dates.js';
import {
  checkRevocationAuthorizationShape,
  verifyRevocationAuthorization,
  type RevocationAuthorization,
} from './revoke-auth.js';
import { simulateRevocation } from '../graph/simulator.js';
import { RegistryClient } from '../registry/client.js';
import type {
  ChainHop,
  Passport,
  Permission,
  ReasonCode,
  RevocationRecord,
  TokenAddress,
  VerifyDecision,
} from '../passport/types.js';
import { PERMISSIONS } from '../passport/types.js';

/** A lookup over the passports the verifier knows about. Pass it in; the verifier never implements a store. */
export interface PassportSource {
  get(fingerprint: string): Passport | undefined;
  all(): Passport[];
}

export interface VerifierDeps {
  client: RegistryClient;
  passports: PassportSource;
  /**
   * Throwaway testnet account that pays for revocation anchors, with its
   * signing key. The verifier holds no production keys: this is the demo
   * key-custody shortcut (ARCHITECTURE.md section 11), a throwaway
   * testnet key configured from the environment. When absent,
   * revoke_delegation refuses to anchor and says so.
   */
  revocationSender?: { sender: string; signerKeyHex: string };
  /**
   * Nonces of revocation authorizations already spent. Created lazily
   * by revokeDelegation when absent. Process-local: a restart clears
   * it, but a replayed authorization can only re-revoke an already
   * revoked passport (revocation is permanent), and every authorization
   * also carries a short expiry.
   */
  usedRevocationNonces?: Set<string>;
}

/**
 * Load the revocation sender from the environment
 * (DEMO_HUMAN_ACCOUNT_ADDRESS and DEMO_HUMAN_ACCOUNT_KEY_FILE). The key
 * file holds the account's ed25519 seed as hex, either raw or as JSON
 * {"privateKey": "<hex>"}. Returns undefined when either variable is
 * unset, in which case revoke_delegation cannot anchor on chain.
 */
export function loadRevocationSenderFromEnv(): { sender: string; signerKeyHex: string } | undefined {
  const sender = process.env.DEMO_HUMAN_ACCOUNT_ADDRESS;
  const keyFile = process.env.DEMO_HUMAN_ACCOUNT_KEY_FILE;
  if (!sender || !keyFile) return undefined;
  const text = readFileSync(keyFile, 'utf8').trim();
  let signerKeyHex: string;
  if (text.startsWith('{')) {
    const parsed = JSON.parse(text) as Record<string, unknown>;
    const value = parsed.privateKey ?? parsed.signKey ?? parsed.secretKey;
    if (typeof value !== 'string') {
      throw new Error(`key file ${keyFile} holds no privateKey field`);
    }
    signerKeyHex = value.replace(/^0x/, '');
  } else {
    signerKeyHex = text.replace(/^0x/, '');
  }
  return { sender, signerKeyHex };
}

/**
 * Load every passport JSON from a store directory (passports.json, or one
 * JSON file per passport under passports/). Shared by the MCP and dashboard
 * entry points so both serve the same store.
 */
export function loadPassportsFromStore(storeDir: string): Passport[] {
  const loaded: Passport[] = [];
  const indexPath = join(storeDir, 'passports.json');
  if (existsSync(indexPath)) {
    const parsed: unknown = JSON.parse(readFileSync(indexPath, 'utf8'));
    if (Array.isArray(parsed)) loaded.push(...(parsed as Passport[]));
  }
  const dirPath = join(storeDir, 'passports');
  if (existsSync(dirPath)) {
    for (const file of readdirSync(dirPath)) {
      if (!file.endsWith('.json')) continue;
      const parsed: unknown = JSON.parse(readFileSync(join(dirPath, file), 'utf8'));
      if (parsed && typeof parsed === 'object') loaded.push(parsed as Passport);
    }
  }
  return loaded;
}

/** Zod schema for a CIS-8004 agent token address. */
export const tokenAddressSchema = z.object({
  registryContract: z.object({
    index: z.number().int(),
    subindex: z.number().int(),
  }),
  tokenId: z.string().min(1),
});

/** Zod schema for a signed revocation authorization (src/verifier/revoke-auth.ts). */
export const revocationAuthorizationSchema = z.object({
  publicKey: z.string().min(1),
  signature: z.string().min(1),
  nonce: z.string().min(1).max(128),
  expiry: z.string().min(1),
});

/** Zod schema for a full Authority Passport (ARCHITECTURE.md section 3.1). */
export const passportSchema = z.object({
  version: z.literal('rootline/1'),
  passportId: z.string().min(1),
  agent: tokenAddressSchema,
  agentPublicKey: z.string().min(1),
  parentPassportHash: z.string().nullable(),
  rootPrincipal: z.string().min(1),
  grantedBy: z.union([
    z.object({ kind: z.literal('human'), account: z.string().min(1) }),
    z.object({ kind: z.literal('agent'), tokenId: z.string().min(1) }),
  ]),
  permitted: z.array(z.string()),
  prohibited: z.array(z.string()),
  expiry: z.string().min(1),
  issuedAt: z.string().min(1),
  depth: z.number().int(),
  maxDepth: z.number().int(),
  constraints: z
    .object({ maxSpendCcd: z.number().optional() })
    .optional(),
  signature: z.object({
    algorithm: z.literal('ed25519'),
    publicKey: z.string().min(1),
    signature: z.string().min(1),
  }),
  fingerprint: z.string().min(1),
});

export interface TraceHop {
  passport: Passport;
  passportId: string;
  fingerprint: string;
  agent: TokenAddress;
  depth: number;
  grantedBy: Passport['grantedBy'];
  permitted: Permission[];
  prohibited: Permission[];
  /** What narrowed at this hop relative to the parent passport. Empty for the root. */
  narrowed: string[];
  expiry: string;
  status: ChainHop['status'];
}

export interface TraceResult {
  agent: TokenAddress;
  rootPrincipal: string;
  chain: TraceHop[];
}

export type VerifierError = {
  error:
    | 'UNKNOWN_AGENT'
    | 'CHAIN_BROKEN'
    | 'CHAIN_TOO_DEEP'
    | 'REGISTRY_UNAVAILABLE'
    | 'PASSPORT_NOT_FOUND'
    | 'NOT_AUTHORISED'
    | 'INVALID_AUTHORIZATION'
    | 'REPLAYED_AUTHORIZATION'
    | 'ANCHOR_FAILED';
  explanation: string;
};

export interface RevokeSuccess {
  passportFingerprint: string;
  revokedBy: string;
  revokedAt: string;
  reason: string;
  transactionHash: string;
  affectedDescendants: { agentTokenId: string; depth: number; reason: 'REVOKED_ANCESTOR' }[];
}

export interface SimulateResult {
  passportFingerprint: string;
  affectedDescendants: { agentTokenId: string; depth: number; reason: 'REVOKED_ANCESTOR' }[];
}

function isVerifierError(value: unknown): value is VerifierError {
  return (
    typeof value === 'object' &&
    value !== null &&
    'error' in value &&
    typeof (value as { error: unknown }).error === 'string'
  );
}

/** Maximum chain length: root (depth 0) plus MAX_DELEGATION_DEPTH hops. */
const MAX_CHAIN_LENGTH = 4;

interface WalkedChain {
  chain: Passport[];
  broken: boolean;
  tooDeep: boolean;
}

/** Walk from the leaf passport to the root, following parentPassportHash. */
function walkChain(passports: PassportSource, leaf: Passport): WalkedChain {
  const chain: Passport[] = [];
  let current: Passport | undefined = leaf;
  while (current) {
    chain.push(current);
    if (chain.length > MAX_CHAIN_LENGTH) return { chain, broken: false, tooDeep: true };
    if (current.parentPassportHash === null) return { chain, broken: false, tooDeep: false };
    const parent = passports.get(current.parentPassportHash);
    if (!parent) return { chain, broken: true, tooDeep: false };
    current = parent;
  }
  return { chain, broken: true, tooDeep: false };
}

function findLeaf(passports: PassportSource, agent: TokenAddress): Passport | undefined {
  return passports
    .all()
    .find(
      (p) =>
        p.agent.tokenId === agent.tokenId &&
        p.agent.registryContract.index === agent.registryContract.index &&
        p.agent.registryContract.subindex === agent.registryContract.subindex,
    );
}

function denyDecision(
  reason: ReasonCode,
  explanation: string,
  chain: Passport[],
  rootPrincipal: string,
  revocationDataAsOf: string,
  failedOn?: string,
): VerifyDecision {
  return {
    decision: 'DENY',
    reason,
    explanation,
    failedOn,
    chain: chain.map((passport) => ({
      passport,
      narrowed: [],
      status: 'valid' as ChainHop['status'],
    })),
    rootPrincipal,
    revocationDataAsOf,
  };
}

/**
 * verify_authority: run verifyChain end to end. Registry lookup, chain
 * walk, anchors, signatures, attenuation, revocations, freshness and the
 * action check are all inside the engine; this wrapper only fetches the
 * facts the engine needs. A per-action spend amount is passed through in
 * VerifyOptions.amountCcd and checked by the engine (step 7).
 */
export async function verifyAuthority(
  deps: VerifierDeps,
  input: { agent: TokenAddress; action: string; amountCcd?: number },
): Promise<VerifyDecision> {
  const { client, passports } = deps;
  const { agent, action, amountCcd } = input;
  const nowIso = new Date().toISOString();

  if (!(PERMISSIONS as readonly string[]).includes(action)) {
    return denyDecision(
      'UNKNOWN_ACTION',
      `Action ${action} is not in the ROOTLINE permission vocabulary.`,
      [],
      '',
      nowIso,
    );
  }

  let agentRecord;
  try {
    agentRecord = await client.getAgent(agent);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (/not found|unknown|no such|does not exist/i.test(message)) {
      return denyDecision('UNKNOWN_AGENT', `No registry token for agent ${agent.tokenId}.`, [], '', nowIso);
    }
    return denyDecision(
      'REGISTRY_UNAVAILABLE',
      `The registry could not be reached for agent ${agent.tokenId}. Failing closed.`,
      [],
      '',
      nowIso,
    );
  }
  if (agentRecord.status === 'revoked') {
    return denyDecision(
      'AGENT_REVOKED',
      `Agent ${agent.tokenId} is revoked in the registry.`,
      [],
      '',
      nowIso,
      undefined,
    );
  }

  const leaf = findLeaf(passports, agent);
  if (!leaf) {
    return denyDecision(
      'UNKNOWN_AGENT',
      `No passport is held for agent ${agent.tokenId}.`,
      [],
      '',
      nowIso,
    );
  }

  const walked = walkChain(passports, leaf);
  if (walked.broken) {
    return denyDecision(
      'CHAIN_BROKEN',
      `A parent passport cannot be found for the chain starting at ${leaf.fingerprint}.`,
      walked.chain,
      leaf.rootPrincipal,
      nowIso,
      leaf.fingerprint,
    );
  }
  if (walked.tooDeep) {
    return denyDecision(
      'CHAIN_TOO_DEEP',
      `The delegation chain for ${agent.tokenId} is more than 3 hops deep.`,
      walked.chain,
      leaf.rootPrincipal,
      nowIso,
      leaf.fingerprint,
    );
  }
  const chain = walked.chain;
  const root = chain[chain.length - 1];

  const facts: ChainFacts = {
    chain,
    anchors: new Map<string, boolean>(),
    revocations: new Map<string, { revokedBy: string; revokedAt: string }>(),
    registryStatus: new Map<string, 'active' | 'revoked'>(),
    rootAccountKeys: [],
    revocationDataAsOf: nowIso,
  };
  try {
    for (const passport of chain) {
      facts.anchors.set(passport.fingerprint, await client.hasAnchor(passport.fingerprint));
      const revocation = await client.getRevocation(passport.fingerprint);
      if (revocation) {
        facts.revocations.set(passport.fingerprint, {
          revokedBy: revocation.revokedBy,
          revokedAt: revocation.revokedAt,
        });
      }
      const record = await client.getAgent(passport.agent);
      facts.registryStatus.set(passport.agent.tokenId, record.status);
      // P0 fix (authority-root ownership): the registry owner of the
      // root agent is a fact independent of the passport's own claims,
      // and the engine requires it to be the root principal.
      if (passport.fingerprint === root.fingerprint) {
        facts.rootAgentOwner = record.owner;
      }
    }
    facts.rootAccountKeys = await client.getAccountKeys(root.rootPrincipal);
  } catch {
    return denyDecision(
      'REGISTRY_UNAVAILABLE',
      'The registry or anchor index could not be reached while gathering chain facts. Failing closed.',
      chain,
      root.rootPrincipal,
      nowIso,
      leaf.fingerprint,
    );
  }

  const decision = verifyChain(agent, action, facts, {
    now: nowIso,
    ...(amountCcd !== undefined ? { amountCcd } : {}),
  });
  return decision;
}

/** What narrowed at this hop relative to its parent (ARCHITECTURE.md section 7). */
function narrowedVsParent(child: Passport, parent: Passport): string[] {
  const narrowed: string[] = [];
  for (const permission of parent.permitted) {
    if (!child.permitted.includes(permission)) {
      narrowed.push(`removed permission ${permission}`);
    }
  }
  for (const prohibition of child.prohibited) {
    if (!parent.prohibited.includes(prohibition)) {
      narrowed.push(`added prohibition ${prohibition}`);
    }
  }
  const childExpiryMs = parseStrictIso8601Utc(child.expiry);
  const parentExpiryMs = parseStrictIso8601Utc(parent.expiry);
  if (childExpiryMs !== null && parentExpiryMs !== null && childExpiryMs < parentExpiryMs) {
    narrowed.push(`expiry shortened to ${child.expiry}`);
  }
  const parentSpend = parent.constraints?.maxSpendCcd;
  const childSpend = child.constraints?.maxSpendCcd;
  if (
    parentSpend !== undefined &&
    childSpend !== undefined &&
    childSpend < parentSpend
  ) {
    narrowed.push(`maxSpend lowered to ${childSpend} CCD`);
  } else if (parentSpend === undefined && childSpend !== undefined) {
    narrowed.push(`maxSpend set to ${childSpend} CCD`);
  }
  return narrowed;
}

/**
 * trace_authority: walk the chain and return every hop with what narrowed,
 * expiry and status. No action check.
 */
export async function traceAuthority(
  deps: VerifierDeps,
  agent: TokenAddress,
): Promise<TraceResult | VerifierError> {
  const { client, passports } = deps;
  const nowIso = new Date().toISOString();

  try {
    await client.getAgent(agent);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (/not found|unknown|no such|does not exist/i.test(message)) {
      return { error: 'UNKNOWN_AGENT', explanation: `No registry token for agent ${agent.tokenId}.` };
    }
    return {
      error: 'REGISTRY_UNAVAILABLE',
      explanation: `The registry could not be reached for agent ${agent.tokenId}.`,
    };
  }

  const leaf = findLeaf(passports, agent);
  if (!leaf) {
    return { error: 'UNKNOWN_AGENT', explanation: `No passport is held for agent ${agent.tokenId}.` };
  }
  const walked = walkChain(passports, leaf);
  if (walked.broken) {
    return {
      error: 'CHAIN_BROKEN',
      explanation: `A parent passport cannot be found for the chain starting at ${leaf.fingerprint}.`,
    };
  }
  if (walked.tooDeep) {
    return {
      error: 'CHAIN_TOO_DEEP',
      explanation: `The delegation chain for ${agent.tokenId} is more than 3 hops deep.`,
    };
  }
  const chain = walked.chain;

  const revoked = new Set<string>();
  try {
    for (const passport of chain) {
      const revocation = await client.getRevocation(passport.fingerprint);
      if (revocation) revoked.add(passport.fingerprint);
    }
  } catch {
    return {
      error: 'REGISTRY_UNAVAILABLE',
      explanation: 'The revocation index could not be reached while tracing the chain.',
    };
  }

  const hops: TraceHop[] = chain.map((passport, index) => {
    const parent = chain[index + 1];
    let status: ChainHop['status'] = 'valid';
    if (revoked.has(passport.fingerprint)) {
      status = 'revoked';
    } else if (
      // Fail closed on display too: an unparseable expiry reads as expired.
      parseStrictIso8601Utc(passport.expiry) === null ||
      parseStrictIso8601Utc(nowIso)! >= parseStrictIso8601Utc(passport.expiry)!
    ) {
      status = 'expired';
    } else if (chain.slice(index + 1).some((ancestor) => revoked.has(ancestor.fingerprint))) {
      status = 'invalidated-by-ancestor';
    }
    return {
      passport,
      passportId: passport.passportId,
      fingerprint: passport.fingerprint,
      agent: passport.agent,
      depth: passport.depth,
      grantedBy: passport.grantedBy,
      permitted: passport.permitted,
      prohibited: passport.prohibited,
      narrowed: parent ? narrowedVsParent(passport, parent) : [],
      expiry: passport.expiry,
      status,
    };
  });

  return { agent, rootPrincipal: chain[chain.length - 1].rootPrincipal, chain: hops };
}

/**
 * check_attenuation: run the section 5.2 rules on a proposed delegation
 * without anchoring anything. Returns pass, or the first failing rule.
 */
export function checkAttenuationRequest(
  parentPassport: Passport,
  childPassport: Passport,
): { pass: true } | { pass: false; rule: string; reason: ReasonCode; detail: string } {
  const failure = checkAttenuation(parentPassport, childPassport);
  if (failure === null) return { pass: true };
  return { pass: false, rule: failure.rule, reason: failure.reason, detail: failure.detail };
}

/**
 * revoke_delegation: cryptographic authorisation first (ARCHITECTURE.md
 * section 8.2, P0 fix) — the caller supplies a `revoker` identity AND a
 * signed authorization (src/verifier/revoke-auth.ts) bound to this
 * passport fingerprint, this reason, a one-time nonce and an expiry.
 * A bare revoker string is a claim, not proof, and is never trusted on
 * its own.
 *
 * - Human revocations (revoker is the granter account or the root
 *   principal) must be signed by a key listed on that Concordium
 *   account, resolved through the registry client.
 * - Agent revocations (revoker is the granting agent's token id) must
 *   be signed by the granting agent's key: the parent passport's
 *   agentPublicKey.
 * - A nonce the verifier has already seen is rejected as a replay.
 * - Only after the signature, expiry and nonce all check out is the
 *   revocation record anchored, and only then is the nonce spent.
 * Anything else is refused without anchoring anything.
 */
export async function revokeDelegation(
  deps: VerifierDeps,
  input: {
    passportFingerprint: string;
    reason: string;
    revoker: string;
    authorization: RevocationAuthorization;
  },
): Promise<RevokeSuccess | VerifierError> {
  const { client, passports, revocationSender } = deps;
  const { passportFingerprint, reason, revoker, authorization } = input;

  const passport = passports.get(passportFingerprint);
  if (!passport) {
    return { error: 'PASSPORT_NOT_FOUND', explanation: `No passport with fingerprint ${passportFingerprint}.` };
  }

  const granter =
    passport.grantedBy.kind === 'human' ? passport.grantedBy.account : passport.grantedBy.tokenId;
  const authorised = new Set([granter, passport.rootPrincipal]);
  if (!authorised.has(revoker)) {
    return {
      error: 'NOT_AUTHORISED',
      explanation:
        `Revoker ${revoker} is not the granter (${granter}) or the root principal ` +
        `(${passport.rootPrincipal}) of passport ${passportFingerprint}. No revocation was anchored.`,
    };
  }

  // The revoker string is a claim; the authorization is the proof.
  const nowIso = new Date().toISOString();
  const shapeError = checkRevocationAuthorizationShape(authorization, nowIso);
  if (shapeError !== null) {
    return { error: 'INVALID_AUTHORIZATION', explanation: `Revocation authorization rejected: ${shapeError}. No revocation was anchored.` };
  }
  const authInput = { passportFingerprint, reason, nonce: authorization.nonce, expiry: authorization.expiry };

  const usedNonces = deps.usedRevocationNonces ?? (deps.usedRevocationNonces = new Set<string>());
  if (usedNonces.has(authorization.nonce)) {
    return { error: 'REPLAYED_AUTHORIZATION', explanation: `Revocation authorization nonce ${authorization.nonce} has already been used. No revocation was anchored.` };
  }

  const isHumanRevoker = revoker === passport.rootPrincipal || passport.grantedBy.kind === 'human';
  let signatureOk = false;
  if (isHumanRevoker) {
    // Human path: the signer key must be listed on the revoker's
    // Concordium account, resolved from the registry, not from the
    // caller's say-so.
    let accountKeys: string[];
    try {
      accountKeys = await client.getAccountKeys(revoker);
    } catch {
      return {
        error: 'REGISTRY_UNAVAILABLE',
        explanation: `The registry could not be reached to resolve the account keys for ${revoker}. Failing closed; no revocation was anchored.`,
      };
    }
    signatureOk = accountKeys.some((key) =>
      verifyRevocationAuthorization(authInput, authorization, key),
    );
  } else {
    // Agent path: the signer key must be the granting agent's key.
    const parent = passport.parentPassportHash === null ? undefined : passports.get(passport.parentPassportHash);
    if (!parent) {
      return {
        error: 'NOT_AUTHORISED',
        explanation: `Revoker ${revoker} is the granting agent of passport ${passportFingerprint}, but the parent passport is not held by the verifier, so the granting key cannot be resolved. No revocation was anchored.`,
      };
    }
    signatureOk = verifyRevocationAuthorization(authInput, authorization, parent.agentPublicKey);
  }
  if (!signatureOk) {
    return {
      error: 'INVALID_AUTHORIZATION',
      explanation:
        `Revocation authorization signature does not verify for revoker ${revoker} on passport ${passportFingerprint}. ` +
        `A caller-supplied revoker address is not proof of authority. No revocation was anchored.`,
    };
  }

  const revokedAt = new Date().toISOString();
  const record: RevocationRecord = {
    type: 'rootline/revoke/1',
    passportFingerprint,
    revokedBy: revoker,
    revokedAt,
    reason,
  };

  let transactionHash: string;
  try {
    // The revocation signer is passed through when configured; the real
    // client throws a clear error when it is absent (nothing is sent),
    // and a test double may accept the call without one.
    transactionHash = await client.anchorRevocation(
      record,
      revocationSender?.sender,
      revocationSender?.signerKeyHex,
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { error: 'ANCHOR_FAILED', explanation: `Anchoring the revocation failed: ${message}` };
  }

  // The revocation is anchored: spend the nonce so the authorization
  // can never be replayed.
  usedNonces.add(authorization.nonce);

  let affectedDescendants: RevokeSuccess['affectedDescendants'] = [];
  try {
    affectedDescendants = simulateRevocation(passports.all(), passportFingerprint);
  } catch {
    affectedDescendants = [];
  }

  return {
    passportFingerprint,
    revokedBy: revoker,
    revokedAt,
    reason,
    transactionHash,
    affectedDescendants,
  };
}

/** simulate_revocation: blast radius preview, without revoking anything. */
export function simulateRevocationRequest(
  deps: VerifierDeps,
  passportFingerprint: string,
): SimulateResult | VerifierError {
  const passport = deps.passports.get(passportFingerprint);
  if (!passport) {
    return { error: 'PASSPORT_NOT_FOUND', explanation: `No passport with fingerprint ${passportFingerprint}.` };
  }
  return {
    passportFingerprint,
    affectedDescendants: simulateRevocation(deps.passports.all(), passportFingerprint),
  };
}

function textResult(payload: unknown, isError = false) {
  return {
    content: [{ type: 'text' as const, text: JSON.stringify(payload, null, 2) }],
    ...(isError ? { isError: true as const } : {}),
  };
}

function errorResult(error: unknown) {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`[rootline-verifier] tool failed: ${message}`);
  return textResult({ error: 'INTERNAL_ERROR', explanation: message }, true);
}

/** Create the verifier MCP server with the five section 9 tools. */
export function createVerifierServer(deps: VerifierDeps): McpServer {
  const server = new McpServer({ name: 'rootline-verifier', version: '0.1.0' });

  server.registerTool(
    'verify_authority',
    {
      title: 'Verify authority',
      description:
        'Verify whether an agent may perform an action: registry lookup, chain walk, anchors, signatures, attenuation, revocations, freshness and the action check. Returns ALLOW or a deny reason code with the chain trace.',
      inputSchema: {
        agent: tokenAddressSchema,
        action: z.string().describe('Action from the ROOTLINE permission vocabulary'),
        amountCcd: z.number().optional().describe('Optional spend amount in CCD, checked against the leaf maxSpendCcd'),
      },
    },
    async ({ agent, action, amountCcd }) => {
      try {
        return textResult(await verifyAuthority(deps, { agent, action, amountCcd }));
      } catch (error) {
        return errorResult(error);
      }
    },
  );

  server.registerTool(
    'trace_authority',
    {
      title: 'Trace authority',
      description:
        'Walk the delegation chain for an agent and return every hop: agent, granter, permitted and prohibited lists, what narrowed at each hop, expiry and status. No action check.',
      inputSchema: { agent: tokenAddressSchema },
    },
    async ({ agent }) => {
      try {
        const result = await traceAuthority(deps, agent);
        return textResult(result, isVerifierError(result));
      } catch (error) {
        return errorResult(error);
      }
    },
  );

  server.registerTool(
    'check_attenuation',
    {
      title: 'Check attenuation',
      description:
        'Run the section 5.2 attenuation rules on a proposed delegation without anchoring anything. Returns pass, or the first failing rule with its reason code.',
      inputSchema: {
        parentPassport: passportSchema,
        childPassport: passportSchema,
      },
    },
    async ({ parentPassport, childPassport }) => {
      try {
        return textResult(
          checkAttenuationRequest(parentPassport as Passport, childPassport as Passport),
        );
      } catch (error) {
        return errorResult(error);
      }
    },
  );

  server.registerTool(
    'revoke_delegation',
    {
      title: 'Revoke delegation',
      description:
        'Revoke a delegation. The revoker must be the passport granter or the root principal, AND must prove it with a signed revocation authorization (Ed25519 signature over the passport fingerprint, reason, a one-time nonce and an expiry). A bare revoker string is a claim, not proof: human revocations must be signed by a key on the revoker Concordium account, agent revocations by the granting agent key. Reused nonces and expired authorizations are refused. On success anchors the section 8.2 revocation record and returns the transaction hash plus the affected descendants.',
      inputSchema: {
        passportFingerprint: z.string().describe('Fingerprint of the passport to revoke'),
        reason: z.string().describe('Short reason for the revocation'),
        revoker: z.string().describe('Account address or agent token id of the revoker'),
        authorization: revocationAuthorizationSchema.describe(
          'Signed revocation authorization: {publicKey, signature, nonce, expiry}. The signature covers the passport fingerprint, reason, nonce and expiry.',
        ),
      },
    },
    async ({ passportFingerprint, reason, revoker, authorization }) => {
      try {
        const result = await revokeDelegation(deps, { passportFingerprint, reason, revoker, authorization });
        return textResult(result, isVerifierError(result));
      } catch (error) {
        return errorResult(error);
      }
    },
  );

  server.registerTool(
    'simulate_revocation',
    {
      title: 'Simulate revocation',
      description:
        'Preview the blast radius of revoking a passport: every descendant agent that would lose authority. Revokes nothing.',
      inputSchema: {
        passportFingerprint: z.string().describe('Fingerprint of the passport to simulate revoking'),
      },
    },
    async ({ passportFingerprint }) => {
      try {
        const result = simulateRevocationRequest(deps, passportFingerprint);
        return textResult(result, isVerifierError(result));
      } catch (error) {
        return errorResult(error);
      }
    },
  );

  return server;
}

/** Serve the verifier server over stdio so it can be run standalone. */
export async function runVerifierServer(deps: VerifierDeps): Promise<McpServer> {
  const server = createVerifierServer(deps);
  await server.connect(new StdioServerTransport());
  return server;
}

/**
 * Standalone entry point (`npm run verifier`): real registry client plus
 * passports loaded from the local store directory, if any exist there
 * (passports.json holding an array, or one passport per file under
 * passports/). The server holds no keys and issues no passports.
 */
const isMain =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const storeDir = process.env.ROOTLINE_STORE_DIR ?? './state';
  let loaded: Passport[] = [];
  try {
    loaded = loadPassportsFromStore(storeDir);
  } catch (error) {
    console.error(`[rootline-verifier] could not load passports from ${storeDir}: ${error instanceof Error ? error.message : String(error)}`);
  }
  const byFingerprint = new Map(loaded.map((p) => [p.fingerprint, p]));
  const deps: VerifierDeps = {
    client: new RegistryClient(),
    passports: {
      get: (fingerprint) => byFingerprint.get(fingerprint),
      all: () => [...byFingerprint.values()],
    },
    revocationSender: loadRevocationSenderFromEnv(),
  };
  console.error(`[rootline-verifier] starting with ${loaded.length} passport(s) from ${storeDir}`);
  runVerifierServer(deps).catch((error: unknown) => {
    console.error(`[rootline-verifier] failed to start: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  });
}
