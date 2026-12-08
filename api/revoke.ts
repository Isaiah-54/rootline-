/**
 * POST /api/revoke — anchor a signed revocation on chain.
 *
 * The live revocation experiment (item 4) needs a revocation anchored
 * on testnet: the dApp builds the revocation authorization in the
 * phone browser, signed by the human root account key, and this
 * endpoint verifies it and anchors it from the facilitator account.
 * The endpoint spends the facilitator's real CCD, so it is guarded
 * the same way as the anchor endpoint (api/anchor.ts):
 *
 *   - The authorization IS the authentication: it is bound to the
 *     exact passport fingerprint, reason, a one-time nonce and an
 *     expiry, and its signature must verify against a key listed on
 *     the revoker's Concordium account (human path) or the granting
 *     agent's key (agent path). No separate anchor authorization is
 *     needed; a forged or replayed authorization is refused before
 *     anything is sent.
 *   - Kill switch: ROOTLINE_REVOKE_DISABLED=1 answers 503.
 *   - Duplicate check: a fingerprint that already carries a
 *     revocation answers 409 ALREADY_REVOKED, never a second send.
 *   - Reason at most 62 characters: the on chain revocation
 *     payload carries no revokedAt and must stay within the 256
 *     byte RegisterData limit (fixed part 194 bytes), so a longer
 *     reason is refused with 400 before anything is sent.
 *   - Daily facilitator spend cap (same env var and default as the
 *     anchor endpoint, 25 CCD): the facilitator's spend today plus a
 *     conservative 6 CCD estimate for one revocation anchor, refused
 *     with 429 when it would pass the cap; an unreadable spend read
 *     is 502, fail closed.
 *   - An already revoked passport answers 409, a reached daily cap
 *     is 429, an unreadable chain read is 502, a bad authorization
 *     is 401, a revoker who is not the granter or the root principal
 *     is 403.
 *
 * The revocation itself runs through revokeDelegationCore
 * (src/verifier/revoke.ts), the production revocation path: the
 * nonce is spent only after the anchor finalises, and the answer
 * carries the real transaction hash plus the descendants the
 * revocation invalidates.
 *
 * Copy rule: no hyphens or dashes in any user facing string in this
 * module. Code, URLs and file names keep theirs.
 */
import { fingerprint, passportBody } from '../src/passport/canonical.js';
import { verifyPassportSignature } from '../src/engine/verify.js';
import type { Passport } from '../src/passport/types.js';
import { RegistryClient } from '../src/registry/client.js';
import {
  checkRevocationAuthorizationShape,
  type RevocationAuthorization,
} from '../src/verifier/revoke-auth.js';
import {
  revokeDelegationCore,
  type RevocationRegistryClient,
  type RevokeError,
} from '../src/verifier/revoke.js';
import { passportSchema } from '../src/verifier/mcp.js';
import {
  dailyCapMicroCcdFromEnv,
  fetchTodaysSpendMicroCcd,
  spendDisabled,
} from '../src/spend-ledger/spend-cap.js';
import {
  ANCHOR_DEFAULT_DAILY_CAP_MICRO_CCD,
  ANCHOR_DAILY_CAP_ENV,
  ANCHOR_ESTIMATED_FEE_MICRO_CCD,
  anchorConfigFromEnv,
  type AnchorConfig,
} from './anchor.js';
import type {
  PublicVerifierRequest,
  PublicVerifierResponse,
} from './verify-authority.js';

/** Kill switch env var: exactly '1' disables POST /api/revoke. */
export const REVOKE_DISABLED_ENV = 'ROOTLINE_REVOKE_DISABLED';
/** The facilitator address the revocation scan uses as a sender. */
export const REVOKE_FACILITATOR_ENV = 'CCD_FACILITATOR_ADDRESS';

const HEX64 = /^[0-9a-fA-F]{64}$/;

/** Today's facilitator spend, as fetchTodaysSpendMicroCcd returns it. */
export type RevokeSpendReader = (facilitatorAddress: string) => Promise<{
  spentMicroCcd: bigint;
  pageFullToday: boolean;
}>;

/** The chain-reading surface the handler needs from a registry client. */
export interface RevokeRegistryClient extends RevocationRegistryClient {
  /** A finalised revocation record for the fingerprint from this sender, or null. */
  getRevocation(
    fingerprint: string,
    sender?: string,
  ): Promise<{ revokedBy: string; revokedAt: string } | null>;
}

/**
 * An error that maps directly onto an HTTP answer: status + error
 * code + explanation. Thrown by validateRevokeInput below.
 */
export class RevokeRequestError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, explanation: string) {
    super(explanation);
    this.status = status;
    this.code = code;
  }
}

export interface ValidatedRevokeInput {
  /** The passport being revoked, verified genuine. */
  passport: Passport;
  /** All passports the caller presented, keyed by fingerprint. */
  passports: Map<string, Passport>;
  reason: string;
  revoker: string;
  authorization: RevocationAuthorization;
}

/**
 * Validate a revocation request body. Returns the verified input, or
 * throws RevokeRequestError, never a bare Error:
 *
 *   400 INVALID_INPUT        body is not an object, passports is not a
 *                            non-empty array of valid Authority
 *                            Passports, reason or revoker is missing.
 *   400 INVALID_PASSPORT     a passport fingerprint does not recompute
 *                            from its body (tampered), or the target
 *                            fingerprint is not among the passports.
 *   401 INVALID_SIGNATURE    a passport signature does not verify
 *                            against the key the passport names as its
 *                            signer.
 *   400 INVALID_AUTHORIZATION authorization missing, malformed, or
 *                            expired (shape/expiry check).
 *   403 NOT_AUTHORISED       revoker is neither the granter nor the
 *                            root principal of the target passport.
 *
 * The authorization SIGNATURE is verified by revokeDelegationCore
 * against the revoker's account keys (human path) or the granting
 * agent key (agent path); this function only checks its shape and
 * expiry so a malformed authorization fails fast.
 */
export function validateRevokeInput(body: unknown): ValidatedRevokeInput {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    throw new RevokeRequestError(
      400,
      'INVALID_INPUT',
      'request body must be a JSON object with passports, passportFingerprint, reason, revoker and authorization.',
    );
  }
  const raw = body as {
    passports?: unknown;
    passportFingerprint?: unknown;
    reason?: unknown;
    revoker?: unknown;
    authorization?: unknown;
  };
  if (!Array.isArray(raw.passports) || raw.passports.length === 0) {
    throw new RevokeRequestError(
      400,
      'INVALID_INPUT',
      'passports must be a non-empty array of Authority Passports, leaf first, root last.',
    );
  }
  if (typeof raw.passportFingerprint !== 'string' || !HEX64.test(raw.passportFingerprint)) {
    throw new RevokeRequestError(
      400,
      'INVALID_INPUT',
      'passportFingerprint must be 64 hex characters.',
    );
  }
  if (
    typeof raw.reason !== 'string' ||
    raw.reason.length === 0 ||
    raw.reason.length > 62 ||
    Buffer.byteLength(raw.reason, 'utf8') > 62
  ) {
    throw new RevokeRequestError(
      400,
      'INVALID_INPUT',
      'reason must be a non-empty string of at most 62 characters, so the revocation payload stays within 256 bytes.',
    );
  }
  if (typeof raw.revoker !== 'string' || raw.revoker.length === 0) {
    throw new RevokeRequestError(400, 'INVALID_INPUT', 'revoker must be a non-empty string.');
  }
  const passports = new Map<string, Passport>();
  for (const entry of raw.passports) {
    const parsed = passportSchema.safeParse(entry);
    if (!parsed.success) {
      const detail = parsed.error.issues
        .slice(0, 3)
        .map((issue) => `${issue.path.join('.')}: ${issue.message}`)
        .join('; ');
      throw new RevokeRequestError(
        400,
        'INVALID_INPUT',
        `a passport is not a valid Authority Passport (${detail}).`,
      );
    }
    const passport = parsed.data as unknown as Passport;
    let recomputed: string;
    try {
      recomputed = fingerprint(passportBody(passport));
    } catch {
      throw new RevokeRequestError(
        400,
        'INVALID_PASSPORT',
        'a passport body cannot be canonicalised; the passport cannot be verified.',
      );
    }
    if (recomputed !== passport.fingerprint) {
      throw new RevokeRequestError(
        400,
        'INVALID_PASSPORT',
        'a passport fingerprint does not match its contents; the passport was tampered with.',
      );
    }
    if (!passport.signature.publicKey || !verifyPassportSignature(passport, passport.signature.publicKey)) {
      throw new RevokeRequestError(
        401,
        'INVALID_SIGNATURE',
        'a passport signature does not verify against the key the passport names as its signer; the passport is not genuine.',
      );
    }
    passports.set(passport.fingerprint, passport);
  }
  const targetFingerprint = (raw.passportFingerprint as string).toLowerCase();
  const passport = passports.get(targetFingerprint);
  if (!passport) {
    throw new RevokeRequestError(
      400,
      'INVALID_PASSPORT',
      'passportFingerprint must name one of the presented passports.',
    );
  }
  const granter =
    passport.grantedBy.kind === 'human'
      ? passport.grantedBy.account
      : passport.grantedBy.tokenId;
  const authorised = new Set([granter, passport.rootPrincipal]);
  if (!authorised.has(raw.revoker as string)) {
    throw new RevokeRequestError(
      403,
      'NOT_AUTHORISED',
      'revoker is neither the granter nor the root principal of the target passport.',
    );
  }
  const authorization = raw.authorization as RevocationAuthorization;
  const shapeError = checkRevocationAuthorizationShape(
    authorization,
    new Date().toISOString(),
  );
  if (shapeError !== null) {
    throw new RevokeRequestError(
      400,
      'INVALID_AUTHORIZATION',
      `Revocation authorization rejected: ${shapeError}.`,
    );
  }
  return {
    passport,
    passports,
    reason: raw.reason as string,
    revoker: raw.revoker as string,
    authorization,
  };
}

/** Map a revokeDelegationCore error onto an HTTP status + code. */
export function revokeErrorStatus(error: RevokeError): { status: number; code: string } {
  switch (error.error) {
    case 'PASSPORT_NOT_FOUND':
      return { status: 404, code: 'PASSPORT_NOT_FOUND' };
    case 'NOT_AUTHORISED':
      return { status: 403, code: 'NOT_AUTHORISED' };
    case 'INVALID_AUTHORIZATION':
      return { status: 401, code: 'INVALID_AUTHORIZATION' };
    case 'REPLAYED_AUTHORIZATION':
      return { status: 409, code: 'REPLAYED_AUTHORIZATION' };
    case 'REGISTRY_UNAVAILABLE':
      return { status: 502, code: 'REGISTRY_UNAVAILABLE' };
    case 'ANCHOR_FAILED':
      return { status: 502, code: 'ANCHOR_FAILED' };
  }
}

export interface RevokeHandlerDeps {
  /**
   * Registry client. Defaults to a live RegistryClient (its
   * constructor never connects). The client is asked getRevocation
   * with the facilitator as sender: the sender argument is what
   * makes the wallet-proxy scan look at the facilitator's
   * transactions, where revocations anchored here live.
   */
  getRegistryClient?: () => RevokeRegistryClient;
  /**
   * Today's facilitator spend reader. Defaults to
   * fetchTodaysSpendMicroCcd from src/spend-ledger/spend-cap.ts.
   */
  fetchSpend?: RevokeSpendReader;
  /**
   * Authorization nonces already spent by this process. Defaults to
   * a fresh set per handler; a restart clears it, but a replayed
   * authorization can only re-revoke a passport that is already
   * revoked — the duplicate check answers 409 from chain state — so
   * the durable harm of a cross-restart replay is nil (see
   * src/verifier/revoke.ts).
   */
  usedRevocationNonces?: Set<string>;
  /**
   * Environment to read the kill switch, the daily cap and the
   * facilitator config from. Defaults to process.env; tests pass a
   * literal object.
   */
  env?: NodeJS.ProcessEnv;
}

export function createRevokeHandler(
  deps: RevokeHandlerDeps = {},
): (req: PublicVerifierRequest, res: PublicVerifierResponse) => Promise<void> {
  const env = deps.env ?? process.env;
  const getRegistryClient =
    deps.getRegistryClient ??
    ((): RevokeRegistryClient => new RegistryClient() as unknown as RevokeRegistryClient);
  const fetchSpend =
    deps.fetchSpend ??
    ((address: string) => fetchTodaysSpendMicroCcd(address));
  const usedNonces = deps.usedRevocationNonces ?? new Set<string>();
  return async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'content-type');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }

    if (req.method === 'GET') {
      res.status(200).json({
        service: 'rootline-revoke',
        status: 'ok',
        network: 'concordium-testnet',
        sender: 'facilitator',
        revokeConfigured: anchorConfigFromEnv(env, true) !== null,
        disabled: spendDisabled(env, REVOKE_DISABLED_ENV),
        post: 'POST /api/revoke with {passports, passportFingerprint, reason, revoker, authorization} to anchor one signed revocation from the facilitator account. The reason is at most 62 characters, so the on chain payload stays within 256 bytes. The authorization must be the revoker key signature over the canonical rootline/revoke-auth/1 message (passportFingerprint, reason, nonce, expiry inside 600s). An already revoked fingerprint answers 409 ALREADY_REVOKED; the facilitator daily spend cap (ROOTLINE_FACILITATOR_DAILY_CAP_CCD, default 25 CCD) answers 429 SPEND_CAP_REACHED when reached; ROOTLINE_REVOKE_DISABLED=1 answers 503 REVOKE_DISABLED. The answer carries the real transaction hash and the descendants the revocation invalidates.',
      });
      return;
    }

    if (req.method !== 'POST') {
      res.status(405).json({
        error: 'METHOD_NOT_ALLOWED',
        explanation: 'Use GET for status or POST to anchor a revocation.',
      });
      return;
    }

    // Kill switch: the operator disables the endpoint outright, before
    // any validation. GET status reads are unaffected (they spend nothing).
    if (spendDisabled(env, REVOKE_DISABLED_ENV)) {
      res.status(503).json({
        error: 'REVOKE_DISABLED',
        explanation:
          'Revocation anchoring is disabled on this host (ROOTLINE_REVOKE_DISABLED=1). No revocation was anchored.',
      });
      return;
    }

    let input: ValidatedRevokeInput;
    try {
      input = validateRevokeInput(req.body);
    } catch (error) {
      if (error instanceof RevokeRequestError) {
        res.status(error.status).json({
          error: error.code,
          explanation: error.message,
        });
        return;
      }
      throw error;
    }

    const config: AnchorConfig | null = anchorConfigFromEnv(env, true);
    if (!config) {
      res.status(503).json({
        error: 'REVOKE_NOT_CONFIGURED',
        explanation:
          'No facilitator account is configured on this host, so no revocation was anchored. Nothing was marked revoked.',
      });
      return;
    }

    const client = getRegistryClient();

    // Duplicate check, before any spend: an already revoked
    // fingerprint is never anchored twice. A proxy read that fails
    // fails closed — a duplicate check that cannot be read is not a check.
    let existing: { revokedBy: string; revokedAt: string } | null;
    try {
      existing = await client.getRevocation(
        input.passport.fingerprint,
        config.facilitatorAddress,
      );
    } catch (error) {
      res.status(502).json({
        error: 'REGISTRY_UNAVAILABLE',
        explanation: `The revocation check could not be read: ${error instanceof Error ? error.message : String(error)}. Nothing was anchored.`,
      });
      return;
    }
    if (existing !== null) {
      res.status(409).json({
        error: 'ALREADY_REVOKED',
        explanation: `Passport ${input.passport.fingerprint} already carries a revocation, by ${existing.revokedBy}. No second revocation was anchored.`,
      });
      return;
    }

    // Daily facilitator spend cap, before any send: the facilitator's
    // spend today plus a conservative 6 CCD estimate for one
    // revocation anchor against the 25 CCD default cap. A spend read
    // that fails fails closed; a full listing still inside today
    // counts as cap reached.
    const facilitatorCap =
      dailyCapMicroCcdFromEnv(env, ANCHOR_DAILY_CAP_ENV) ??
      ANCHOR_DEFAULT_DAILY_CAP_MICRO_CCD;
    let spend: { spentMicroCcd: bigint; pageFullToday: boolean };
    try {
      spend = await fetchSpend(config.facilitatorAddress);
    } catch (error) {
      res.status(502).json({
        error: 'REGISTRY_UNAVAILABLE',
        explanation: `The facilitator spend today could not be read: ${error instanceof Error ? error.message : String(error)}. Nothing was anchored.`,
      });
      return;
    }
    if (
      spend.pageFullToday ||
      spend.spentMicroCcd + ANCHOR_ESTIMATED_FEE_MICRO_CCD > facilitatorCap
    ) {
      res.status(429).json({
        error: 'SPEND_CAP_REACHED',
        explanation:
          'The facilitator daily spend cap does not leave room for one more revocation anchor. No revocation was anchored.',
      });
      return;
    }

    // The production revocation path: signature, expiry and nonce all
    // check out against the revoker's keys before anything is
    // anchored, and the nonce is spent only after finalisation.
    const result = await revokeDelegationCore(
      {
        client,
        passports: {
          get: (fingerprint: string) => input.passports.get(fingerprint),
          all: () => [...input.passports.values()],
        },
        revocationSender: {
          sender: config.facilitatorAddress,
          signerKeyHex: config.facilitatorSeed,
        },
        usedRevocationNonces: usedNonces,
      },
      {
        passportFingerprint: input.passport.fingerprint,
        reason: input.reason,
        revoker: input.revoker,
        authorization: input.authorization,
      },
    );
    if ('error' in result) {
      const { status, code } = revokeErrorStatus(result);
      res.status(status).json({ error: code, explanation: result.explanation });
      return;
    }
    res.status(200).json({
      passportFingerprint: result.passportFingerprint,
      revokedBy: result.revokedBy,
      // Submission time, when the revocation was built, not the on
      // chain revocation time: the on chain record carries no
      // revokedAt, and the anchor transaction block time is the time.
      revokedAt: result.revokedAt,
      reason: result.reason,
      transactionHash: result.transactionHash,
      affectedDescendants: result.affectedDescendants,
      ccdscan: `https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=${result.transactionHash}`,
    });
  };
}

/** Default export: the live handler, reading the public testnet registry. */
export default createRevokeHandler();
