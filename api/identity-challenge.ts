/**
 * POST /api/identity-challenge — issue a single-use identity proof
 * challenge bound to the human root account.
 *
 * The challenge is 32 random bytes hex with a 5-minute TTL, stored
 * in the same Upstash KV the spend ledger uses. It is consumed
 * exactly once by /api/identity-verify, before any verification
 * work, so a presentation can never be replayed. Pattern adopted
 * from Deplace (Apache-2.0); see src/identity/proof.ts.
 *
 * Honest claim ceiling: the proof this challenge feeds is a ZK
 * attribute proof against a testnet identity. Testnet credentials
 * are issued without real-world document verification.
 *
 * Fail closed: no store configured answers 503, a store failure
 * answers 502, and no challenge is issued either way.
 */
import { z } from 'zod';
import {
  IDENTITY_CHALLENGE_TTL_SECONDS,
  IDENTITY_CLAIM,
  IDENTITY_ROOT_ACCOUNT,
  IDENTITY_ROOT_ISSUER,
  IdentityProofError,
  issueIdentityChallenge,
} from '../src/identity/proof.js';
import {
  spendLedgerStoreFromEnv,
  type KvStore,
} from '../src/spend-ledger/store.js';
import {
  MAX_REQUEST_BODY_BYTES,
  requestBodyTooLarge,
} from '../src/http/request-limits.js';

export interface IdentityRequest {
  method?: string;
  body?: unknown;
  query?: Record<string, string | string[] | undefined>;
}

export interface IdentityResponse {
  status(code: number): IdentityResponse;
  json(body: unknown): void;
  setHeader(name: string, value: string): void;
  end(): void;
}

export interface IdentityChallengeDeps {
  store?: KvStore | null;
  env?: NodeJS.ProcessEnv;
  now?: () => Date;
}

const challengeBody = z
  .object({
    agent: z.string().min(1).max(64).optional(),
  })
  .strict();

export function createIdentityChallengeHandler(deps: IdentityChallengeDeps = {}) {
  return async (req: IdentityRequest, res: IdentityResponse): Promise<void> => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'content-type');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    if (req.method === 'GET') {
      res.status(200).json({
        service: 'rootline-identity-challenge',
        status: 'ok',
        network: 'concordium-testnet',
        account: IDENTITY_ROOT_ACCOUNT,
        issuer: IDENTITY_ROOT_ISSUER,
        challengeTtlSeconds: IDENTITY_CHALLENGE_TTL_SECONDS,
        issue: 'POST /api/identity-challenge with optional {agent} to receive a single-use challenge and the credential statement to prove.',
        claim: IDENTITY_CLAIM,
      });
      return;
    }
    if (req.method !== 'POST') {
      res.status(405).json({ error: 'METHOD_NOT_ALLOWED', explanation: 'Use GET for status or POST to issue a challenge.' });
      return;
    }
    if (requestBodyTooLarge(req.body)) {
      res.status(413).json({
        error: 'REQUEST_TOO_LARGE',
        explanation: `Request body exceeds the ${MAX_REQUEST_BODY_BYTES / 1024}KB limit.`,
      });
      return;
    }
    const parsed = challengeBody.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: 'INVALID_INPUT', explanation: 'Request body failed validation.' });
      return;
    }
    const store = deps.store ?? spendLedgerStoreFromEnv(deps.env ?? process.env);
    if (store === null) {
      res.status(503).json({
        error: 'STORE_NOT_CONFIGURED',
        explanation: 'The challenge store is not configured, so no challenge can be issued. Failing closed.',
      });
      return;
    }
    try {
      const issued = await issueIdentityChallenge(
        store,
        parsed.data.agent ?? null,
        deps.now ? deps.now() : new Date(),
      );
      res.status(200).json({ ...issued, claim: IDENTITY_CLAIM });
    } catch (error) {
      if (error instanceof IdentityProofError) {
        res.status(error.status).json({ error: error.code, explanation: error.message });
        return;
      }
      console.error(
        `[rootline-identity-challenge] store failure: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'STORE_UNAVAILABLE',
        explanation: 'The challenge store could not be reached, so no challenge was issued. Failing closed.',
      });
    }
  };
}

export default createIdentityChallengeHandler();
