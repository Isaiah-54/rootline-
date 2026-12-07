/**
 * POST /api/identity-verify — verify a verifiable presentation
 * against a single-use challenge and bind it to the human root
 * account's first identity credential, read live from testnet.
 *
 * Pattern adopted from Deplace (Apache-2.0); see
 * src/identity/proof.ts for the guards, binding rules and the
 * honest claim ceiling. Verification is in process with
 * @concordium/web-sdk: getPublicData plus verifyPresentation
 * against the public testnet node. No hosted verifier trust
 * assumption, no on-chain write, no CCD spent.
 *
 * Only proof metadata is recorded (issuer, credId, account, agent,
 * challenge hash, timestamp, revealed first name). The
 * presentation itself is never stored, and the statement never
 * requests a document number or national id.
 *
 * Fail closed: no store configured answers 503, a store or chain
 * failure answers 502, and nothing is recorded on any failure.
 */
import { z } from 'zod';
import {
  IDENTITY_CLAIM,
  IDENTITY_MAX_PRESENTATION_BYTES,
  IdentityProofError,
  createIdentityChainReader,
  identityChallengeKeyFromEnv,
  verifyIdentityPresentation,
  type IdentityChainReader,
} from '../src/identity/proof.js';
import {
  spendLedgerStoreFromEnv,
  type KvStore,
} from '../src/spend-ledger/store.js';
import {
  MAX_REQUEST_BODY_BYTES,
  requestBodyTooLarge,
} from '../src/http/request-limits.js';
import type { IdentityRequest, IdentityResponse } from './identity-challenge.js';

export interface IdentityVerifyDeps {
  store?: KvStore | null;
  chain?: IdentityChainReader;
  env?: NodeJS.ProcessEnv;
  now?: () => Date;
}

const verifyBody = z
  .object({
    challenge: z.string().regex(/^[0-9a-f]{64}$/),
    challengeToken: z.string().min(1).max(2048).optional(),
    presentation: z.union([z.string().min(1), z.record(z.string(), z.unknown())]),
  })
  .strict();

export function createIdentityVerifyHandler(deps: IdentityVerifyDeps = {}) {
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
        service: 'rootline-identity-verify',
        status: 'ok',
        network: 'concordium-testnet',
        verify: 'POST /api/identity-verify with {challenge, presentation}. The challenge comes from /api/identity-challenge and is consumed exactly once.',
        maxPresentationBytes: IDENTITY_MAX_PRESENTATION_BYTES,
        claim: IDENTITY_CLAIM,
      });
      return;
    }
    if (req.method !== 'POST') {
      res.status(405).json({ error: 'METHOD_NOT_ALLOWED', explanation: 'Use GET for status or POST to verify a presentation.' });
      return;
    }
    if (requestBodyTooLarge(req.body)) {
      res.status(413).json({
        error: 'REQUEST_TOO_LARGE',
        explanation: `Request body exceeds the ${MAX_REQUEST_BODY_BYTES / 1024}KB limit.`,
      });
      return;
    }
    const parsed = verifyBody.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'INVALID_INPUT', explanation: 'Request body failed validation.' });
      return;
    }
    const env = deps.env ?? process.env;
    const store = deps.store ?? spendLedgerStoreFromEnv(env);
    const chain = deps.chain ?? createIdentityChainReader();
    try {
      const result = await verifyIdentityPresentation(
        store,
        chain,
        {
          challenge: parsed.data.challenge,
          presentation: parsed.data.presentation,
          challengeToken: parsed.data.challengeToken,
        },
        deps.now ? deps.now() : new Date(),
        { challengeKey: identityChallengeKeyFromEnv(env) },
      );
      res.status(200).json({
        verified: true,
        recorded: result.recorded,
        record: result.record,
        recordSignature: result.recordSignature,
        rootCredential: {
          account: result.root.account,
          credId: result.root.credId,
          ipIdentity: result.root.ipIdentity,
          validTo: result.root.validTo,
        },
        claim: IDENTITY_CLAIM,
      });
    } catch (error) {
      if (error instanceof IdentityProofError) {
        res.status(error.status).json({
          verified: false,
          error: error.code,
          explanation: error.message,
        });
        return;
      }
      console.error(
        `[rootline-identity-verify] store or chain failure: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        verified: false,
        error: 'CHAIN_OR_STORE_UNAVAILABLE',
        explanation: 'The chain could not be reached, so nothing was verified or recorded. Failing closed.',
      });
    }
  };
}

export default createIdentityVerifyHandler();
