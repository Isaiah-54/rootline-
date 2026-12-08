/**
 * Public verifier endpoint (P0 fix: public verifier path).
 *
 * A hosted REST endpoint for the ROOTLINE verifier, so anyone can check
 * an agent's authority without running the MCP server: POST
 * /api/verify-authority with {agent, action, amountCcd?, passports}.
 * The MCP server stays the agent-facing interface; this endpoint is the
 * independently accessible one, and it answers from the same engine
 * (src/engine/verify.ts), so a REST decision and an MCP decision for
 * the same input are the same decision.
 *
 * How each fact is resolved against an independently verifiable source:
 * - Fingerprints and signatures: recomputed and re-verified by the
 *   engine from the passports supplied in the request body. A tampered
 *   passport fails FINGERPRINT_MISMATCH or BAD_SIGNATURE; the endpoint
 *   never trusts a fingerprint or a signature it is handed.
 * - Registry status and root-agent ownership: live reads from the
 *   Concordium testnet registry through RegistryClient.getAgent
 *   (node invokeContract, indexer REST fallback). The engine requires
 *   the root agent's registry owner to be the root principal.
 * - Verified by Concordium badge: live reads from the hosted Agent Registry MCP
 *   through RegistryClient.getBadgeFact (badge derived from the token
 *   id, checked with GET /v1/check-badge). The engine denies
 *   BADGE_INVALID when a hop presents a badge that fails the check.
 *   A hop with no Agent Card has no badge to check (status 'none')
 *   and the passport chain decides alone, so the revocation
 *   experiment branch (tokens 1780-1782, no cards) keeps its
 *   ALLOW-then-DENY proof.
 * - Anchors and revocations: live reads through
 *   RegistryClient.hasAnchor / getRevocation, scanning the root
 *   principal's and the facilitator's account transactions through
 *   the wallet proxy for a RegisterData transaction carrying the
 *   fingerprint (the facilitator sends the anchors on the root's
 *   behalf — see FACILITATOR_ADDRESS below).
 * - Root account keys: live read through RegistryClient.getAccountKeys.
 * - Freshness: the revocation data's as-of timestamp is the time of
 *   a finalized block taken before the fact reads (item 3), and the
 *   decision carries that block (height, hash, time) so anyone can
 *   check it on CCDScan. The engine's 600s window measures chain
 *   time against the verifier clock, so a stale chain tip fails the
 *   check instead of passing on a self-asserted timestamp.
 *
 * The passport chain is supplied by the caller (leaf first, root last):
 * there is no hosted passport store, and the endpoint never trusts a
 * store it does not control. A verification DENY is a successful answer
 * (200), not an error: only malformed input (400) or a registry that
 * cannot be reached (502) changes the status.
 *
 * Deployment: Vercel picks this file up automatically as a serverless
 * function at /api/verify-authority (see vercel.json; no extra config).
 * LIVE since 2026-12-04: deployed on Vercel at
 * https://rootline-fawn.vercel.app/api/verify-authority, observed from a
 * phone (READ_DATA ALLOW, MAKE_PURCHASE DENY for token 1705) and by the
 * first outside caller on 2026-12-05. No environment variables are
 * needed; the function only reads the public testnet endpoints.
 */
import { z } from 'zod';
import { RegistryClient } from '../src/registry/client.js';
import { verifyChain } from '../src/engine/verify.js';
import { fetchRevocationSnapshot } from '../src/verifier/snapshot.js';
import { passportSchema, tokenAddressSchema } from '../src/verifier/mcp.js';
import {
  MAX_ACTION_LENGTH,
  MAX_PASSPORT_CHAIN_LENGTH,
  MAX_REQUEST_BODY_BYTES,
  requestBodyTooLarge,
} from '../src/http/request-limits.js';
import type { BadgeFact, Passport, TokenAddress, VerifyDecision } from '../src/passport/types.js';
import { createA2aHandler, isA2aRpcBody } from '../src/a2a/handler.js';

/** The chain-reading surface the handler needs from a registry client. */
export interface PublicVerifierClient {
  getAgent(token: TokenAddress): Promise<{
    owner: string;
    status: 'active' | 'revoked';
  }>;
  /**
   * Verified by Concordium badge fact for one agent token (badge derived from the token
   * id, checked live against the hosted Agent Registry MCP). The
   * engine denies BADGE_INVALID when the fact is 'invalid'; a 'none'
   * fact (no Agent Card) leaves the hop to the passport chain alone.
   */
  getBadgeFact(token: TokenAddress): Promise<BadgeFact>;
  hasAnchor(fingerprint: string, sender?: string): Promise<boolean>;
  /** Optional on chain metadata read. A token whose rootline passport fingerprint metadata equals the passport fingerprint is anchored by that link. */
  getMetadata?(tokenId: string, key: string): Promise<Buffer | Uint8Array | undefined>;
  getRevocation(
    fingerprint: string,
    sender?: string,
  ): Promise<{ revokedBy: string; revokedAt: string } | null>;
  getAccountKeys(accountAddress: string): Promise<string[]>;
  /**
   * Current finalized block (height, hash, time). Required, not
   * optional: every decision on this path carries a finalized-block
   * snapshot (item 3), so a client that cannot report the chain tip
   * cannot verify. The real RegistryClient implements it (node first,
   * wallet-proxy fallback).
   */
  getConsensusStatus(): Promise<{
    lastFinalizedBlockHeight: bigint;
    lastFinalizedTime: Date;
    lastFinalizedBlock: string;
  }>;
}

const verifyAuthorityBody = z.object({
  agent: tokenAddressSchema,
  action: z.string().min(1).max(MAX_ACTION_LENGTH),
  amountCcd: z.number().optional(),
  passports: z.array(passportSchema).min(1).max(MAX_PASSPORT_CHAIN_LENGTH),
});

/**
 * The facilitator account that sends RegisterData anchors on the human
 * root's behalf: the Concordium wallet cannot send registerData, so all
 * three demo anchors were sent by this account (see
 * docs/anchor-results-20261203.json, docs/anchor-results-20261204.json;
 * the submission honestly discloses it). The same account pays for
 * revocation anchors: revokeDelegationCore anchors through a designated
 * sender account, not the root principal. Mirrors FACILITATOR_ADDRESS
 * in src/frontend/live-chain.ts — the one testnet facilitator account.
 * The root signature separately proves human attestation; an anchor's
 * job is existence on chain, so an anchor from either sender counts.
 * The payload check is unchanged: only a finalised RegisterData
 * transaction carrying the exact fingerprint.
 */
export const FACILITATOR_ADDRESS = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';

/**
 * Verify one passport chain against live registry facts, with the real
 * engine. Shared by the public verifier endpoint and the merchant
 * endpoint (api/merchant-pay.ts): both read the same chain facts from
 * the same registry client and run the same verifyChain, so a REST
 * decision, an MCP decision and a merchant decision for the same input
 * are the same decision. There is no second verifier: this function is
 * the one code path. Throws when the registry cannot be reached; the
 * caller fails closed (502), never a guessed decision.
 */
export async function verifyChainAgainstRegistry(
  client: PublicVerifierClient,
  agent: TokenAddress,
  action: string,
  amountCcd: number | undefined,
  passports: Passport[],
): Promise<VerifyDecision> {
  const chain = passports as Passport[];
  const root = chain[chain.length - 1]!;
  const nowIso = new Date().toISOString();
  // Item 3: take the finalized-block snapshot BEFORE the fact reads,
  // so the reads can only be fresher than it claims. The snapshot's
  // block time is the revocation data's as-of timestamp: the engine's
  // freshness window then measures chain time against the verifier
  // clock, which is meaningful. A snapshot fetch failure throws and
  // the caller fails closed (502), never a decision on unproven data.
  const snapshot = await fetchRevocationSnapshot(client);
  const anchors = new Map<string, boolean>();
  const revocations = new Map<string, { revokedBy: string; revokedAt: string }>();
  const registryStatus = new Map<string, 'active' | 'revoked'>();
  const badges = new Map<string, BadgeFact>();
  let rootAgentOwner: string | undefined;
  // Anchors and revocations may have been sent by the root principal
  // or by the facilitator (FACILITATOR_ADDRESS): check both accounts
  // and take either answer. An anchor under either sender counts; a
  // revocation under either sender revokes. Missing a revocation
  // would fail open, so the revocation scan covers both senders too.
  const senders = [...new Set([root.rootPrincipal, FACILITATOR_ADDRESS])];
  for (const passport of chain) {
    let anchored = false;
    let revocation: { revokedBy: string; revokedAt: string } | null = null;
    for (const sender of senders) {
      if (!anchored && (await client.hasAnchor(passport.fingerprint, sender))) {
        anchored = true;
      }
      if (revocation === null) {
        const found = await client.getRevocation(passport.fingerprint, sender);
        if (found !== null) revocation = found;
      }
    }
    if (!anchored && client.getMetadata) {
      const linked = await client.getMetadata(passport.agent.tokenId, 'rootline-passport-fingerprint');
      if (linked && Buffer.from(linked).toString('utf8').toLowerCase() === passport.fingerprint.toLowerCase()) anchored = true;
    }
    anchors.set(passport.fingerprint, anchored);
    if (revocation !== null) {
      revocations.set(passport.fingerprint, {
        revokedBy: revocation.revokedBy,
        revokedAt: revocation.revokedAt,
      });
    }
    const record = await client.getAgent(passport.agent);
    registryStatus.set(passport.agent.tokenId, record.status);
    // Verified by Concordium badge (step 4f): the hosted badge check runs for every
    // hop. A 'none' fact (no Agent Card) is recorded as such and the
    // engine leaves that hop to the passport chain alone; an
    // 'invalid' fact denies BADGE_INVALID. A badge check that cannot
    // be read throws and the caller fails closed (502), never a
    // decision on unproven badge data.
    badges.set(passport.agent.tokenId, await client.getBadgeFact(passport.agent));
    if (passport.fingerprint === root.fingerprint) rootAgentOwner = record.owner;
  }
  const rootAccountKeys = await client.getAccountKeys(root.rootPrincipal);
  return verifyChain(
    agent,
    action,
    {
      chain,
      anchors,
      revocations,
      registryStatus,
      badges,
      rootAccountKeys,
      revocationDataAsOf: snapshot.blockTime,
      revocationSnapshot: snapshot,
      ...(rootAgentOwner !== undefined ? { rootAgentOwner } : {}),
    },
    { now: nowIso, ...(amountCcd !== undefined ? { amountCcd } : {}) },
  );
}

/**
 * Build the merchant verify function for the paid dataset service
 * (scripts/run-dataset-service.ts): the same real chain verifier as
 * the public endpoint, wrapped so it fails closed on the two inputs
 * the merchant cannot vouch for. Passports absent (or an empty chain)
 * is a DENY, never an ALLOW and never a call into the engine with no
 * chain to check — verifyChainAgainstRegistry needs the chain to find
 * the root principal. A registry that cannot be reached is a DENY
 * with REGISTRY_UNAVAILABLE, never a guessed decision. The service
 * passes the caller's passports through as the 4th argument of its
 * injected verify; this wrapper is what the runner injects.
 */
export function createRegistryVerify(
  client: PublicVerifierClient,
): (
  agent: TokenAddress,
  action: string,
  amountCcd?: number,
  passports?: Passport[],
) => Promise<VerifyDecision> {
  return async (agent, action, amountCcd, passports) => {
    if (!passports || passports.length === 0) {
      return {
        decision: 'DENY',
        reason: 'CHAIN_BROKEN',
        explanation:
          'No passports were supplied, so the authority chain cannot be verified. Failing closed.',
        chain: [],
        rootPrincipal: '',
        revocationDataAsOf: new Date().toISOString(),
      };
    }
    try {
      return await verifyChainAgainstRegistry(client, agent, action, amountCcd, passports);
    } catch (error) {
      return {
        decision: 'DENY',
        reason: 'REGISTRY_UNAVAILABLE',
        explanation: `The registry could not be reached while gathering chain facts: ${
          error instanceof Error ? error.message : String(error)
        }. Failing closed.`,
        chain: [],
        rootPrincipal: passports[passports.length - 1]!.rootPrincipal,
        revocationDataAsOf: new Date().toISOString(),
      };
    }
  };
}

/** Minimal request/response shape of a Vercel serverless function. */
export interface PublicVerifierRequest {
  method?: string;
  body?: unknown;
  query?: Record<string, string | string[] | undefined>;
}

export interface PublicVerifierResponse {
  status(code: number): PublicVerifierResponse;
  json(body: unknown): void;
  setHeader(name: string, value: string): void;
  end(): void;
}

export function createPublicVerifyHandler(
  client: PublicVerifierClient,
): (req: PublicVerifierRequest, res: PublicVerifierResponse) => Promise<void> {
  // A2A task endpoint, folded into this handler: Vercel Hobby allows
  // 12 serverless functions and ROOTLINE already uses 12, so /a2a
  // rewrites here with ?a2a=1 (vercel.json) and JSON-RPC bodies are
  // dispatched by shape. Same verifyChainAgainstRegistry code path,
  // so an A2A decision and a REST decision are the same decision.
  const a2aHandler = createA2aHandler((agent, action, amountCcd, passports) =>
    verifyChainAgainstRegistry(client, agent, action, amountCcd, passports),
  );
  return async (req, res) => {
    const a2aQuery = req.query?.a2a;
    if (a2aQuery !== undefined || isA2aRpcBody(req.body)) {
      await a2aHandler(req, res);
      return;
    }
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'content-type');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }

    if (req.method === 'GET') {
      res.status(200).json({
        service: 'rootline-public-verifier',
        status: 'ok',
        network: 'concordium-testnet',
        registryContract: { index: 12802, subindex: 0 },
        verify: 'POST /api/verify-authority with {agent, action, amountCcd?, passports} (passports leaf first, root last)',
        a2a: 'POST /a2a JSON-RPC SendMessage with a data part {agent, action, passports}; Agent Card at /.well-known/agent-card.json',
        sources:
          'Fingerprints and signatures are recomputed by the verifier; registry status, root-agent ownership and root account keys are read live from the Concordium testnet registry; anchors and revocations are read live from the root principal and facilitator account transactions; the Verified by Concordium badge for every hop is read live from the hosted Agent Registry MCP badge check, and a presented badge that fails denies BADGE_INVALID (a hop with no Agent Card has no badge to check).',
      });
      return;
    }

    if (req.method !== 'POST') {
      res.status(405).json({ error: 'METHOD_NOT_ALLOWED', explanation: 'Use GET for status or POST to verify authority.' });
      return;
    }

    if (requestBodyTooLarge(req.body)) {
      res.status(413).json({
        error: 'REQUEST_TOO_LARGE',
        explanation: `Request body exceeds the ${MAX_REQUEST_BODY_BYTES / 1024}KB limit.`,
      });
      return;
    }

    const parsed = verifyAuthorityBody.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: 'INVALID_INPUT',
        explanation: 'Request body failed validation.',
        issues: parsed.error.issues.map((issue) => ({
          path: issue.path.join('.'),
          message: issue.message,
        })),
      });
      return;
    }

    const { agent, action, amountCcd, passports } = parsed.data;

    try {
      const decision = await verifyChainAgainstRegistry(
        client,
        agent,
        action,
        amountCcd,
        passports as Passport[],
      );
      res.status(200).json(decision);
    } catch (error) {
      // Fail closed: a registry that cannot be reached is a 502, never
      // a guessed decision.
      console.error(
        `[rootline-public-verifier] registry read failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'REGISTRY_UNAVAILABLE',
        explanation: 'The registry could not be reached while gathering chain facts. Failing closed.',
      });
    }
  };
}

/** Default export: the live handler, reading the public testnet registry. */
export default createPublicVerifyHandler(new RegistryClient());
