/**
 * Anchor endpoint: POST /api/anchor with
 * {fingerprint, passportId, passport, authorization} sends a
 * RegisterData anchor from the facilitator account (passportId is
 * "rl_" + the first 16 hex of the fingerprint, per
 * src/passport/canonical.ts).
 *
 * Endpoint protection (this file's whole reason to exist beyond the
 * send): the endpoint spends the facilitator's real CCD, so it does
 * not trust a bare fingerprint.
 *   - Auth: the caller presents the full passport and a signed
 *     authorization (src/verifier/anchor-auth.ts) over the canonical
 *     message {type: 'rootline/anchor-auth/1', passportFingerprint,
 *     passportId, nonce, expiry}. The passport must be genuine — its
 *     fingerprint recomputes from its body and its signature verifies
 *     against the key it names as its signer — and the authorization
 *     must be signed by that same issuer key, be live (600s TTL),
 *     and carry a nonce this process has not seen. Malformed input is
 *     400, a bad signature or a replayed authorization is 401.
 *   - Duplicate check: the facilitator's account transactions are
 *     scanned (RegistryClient.hasAnchor) before sending; an already
 *     anchored fingerprint answers 409 ALREADY_ANCHORED and is never
 *     sent twice. A proxy read that fails fails closed with 502.
 *   - Kill switch: env ROOTLINE_ANCHOR_DISABLED exactly '1' answers
 *     503 ANCHOR_DISABLED for every POST. GET health reports it.
 *   - Daily facilitator spend cap: the facilitator's spend in the
 *     current UTC day is read from the wallet proxy
 *     (src/spend-ledger/spend-cap.ts); when spent-today plus a conservative 6 CCD
 *     estimate for one anchor would pass the cap (env
 *     ROOTLINE_FACILITATOR_DAILY_CAP_CCD, default 25 CCD), the POST
 *     answers 429 SPEND_CAP_REACHED. A proxy read that fails fails
 *     closed with 502.
 *
 * The facilitator account sends ONE RegisterData transaction carrying
 * the anchor payload
 *   {"type":"rootline/passport/1",
 *    "passportId":"rl_...",
 *    "passportFingerprint":"..."}
 * and the endpoint answers with the real transaction hash. The anchor
 * is NOT finalised at that point: a serverless function cannot wait
 * minutes for finalisation, so the caller polls
 * GET /api/anchor?txHash=<hash> until finalised is true. Nothing is
 * ever labelled anchored before finalisation.
 *
 * Feasibility, verified before building this: the send uses the NATIVE
 * gRPC node client (ConcordiumGRPCNodeClient from
 * '@concordium/web-sdk/nodejs', @grpc/grpc-js underneath), the exact
 * transport scripts/send-anchor-registerdata.ts uses from this VM —
 * and the exact transport the @x402/concordium facilitator signer
 * already uses live on this Vercel project: api/merchant-pay.ts
 * settles real payments through it (toConcordiumFacilitatorSigner
 * builds a ConcordiumGRPCNodeClient the same way). A native-gRPC
 * RegisterData send from a Vercel serverless function is therefore
 * the same proven path, not a new one. The POST returns right after
 * submission (seconds), so it fits serverless time limits; the
 * finalisation poll is a fast read.
 *
 * Keys: the facilitator seed comes from Vercel environment variables,
 * never from the repo and never from the browser bundle:
 * CCD_FACILITATOR_ADDRESS and CCD_FACILITATOR_PRIVATE_KEY (the 32-byte
 * seed, 64 hex chars — the same slicing scripts/run-dataset-service.ts
 * does, and the same variables api/merchant-pay.ts reads). When either
 * is missing or malformed, a POST answers 503 ANCHOR_NOT_CONFIGURED:
 * the endpoint refuses rather than pretending an anchor happened.
 *
 * Safety, mirroring scripts/send-anchor-registerdata.ts: the payload
 * is validated and parsed back before sending; the fee is estimated
 * first and the send aborts above a 10 CCD cap; the key file check
 * becomes an account check — the facilitator account must list the
 * key's public key, or nothing is signed. The private key is never
 * logged, never returned, and never put in an error message.
 *
 * Fail closed throughout: malformed input is 400, a bad signature or
 * a replayed authorization is 401, an already-anchored fingerprint is
 * 409, a reached daily cap is 429, an unreadable chain read is 502, a
 * disabled or unconfigured endpoint is 503. No transaction hash is
 * ever invented.
 *
 * Deployment: Vercel picks this file up automatically as a serverless
 * function at /api/anchor, same as api/verify-authority.ts.
 */
import nacl from 'tweetnacl';
import {
  AccountAddress,
  AccountTransactionType,
  buildBasicAccountSigner,
  convertEnergyToMicroCcd,
  DataBlob,
  getEnergyCost,
  signTransaction,
  TransactionExpiry,
  TransactionHash,
} from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import {
  parseAnchorPayload,
  REGISTER_DATA_MAX_BYTES,
  RegistryClient,
} from '../src/registry/client.js';
import { fingerprint, passportBody } from '../src/passport/canonical.js';
import { verifyPassportSignature } from '../src/engine/verify.js';
import type { Passport } from '../src/passport/types.js';
import {
  checkAnchorAuthorizationShape,
  verifyAnchorAuthorization,
  type AnchorAuthorization,
} from '../src/verifier/anchor-auth.js';
import { passportSchema } from '../src/verifier/mcp.js';
import {
  dailyCapMicroCcdFromEnv,
  fetchTodaysSpendMicroCcd,
  spendDisabled,
} from '../src/spend-ledger/spend-cap.js';
import type {
  PublicVerifierRequest,
  PublicVerifierResponse,
} from './verify-authority.js';

/** Testnet gRPC node, same as scripts/send-anchor-registerdata.ts. */
export const ANCHOR_GRPC_HOST = 'grpc.testnet.concordium.com';
export const ANCHOR_GRPC_PORT = 20000;
/** Hard fee cap for one anchor, in microCCD (10 CCD). */
export const ANCHOR_MAX_FEE_MICRO_CCD = 10_000_000n;
/** Kill switch env var: exactly '1' disables POST /api/anchor. */
export const ANCHOR_DISABLED_ENV = 'ROOTLINE_ANCHOR_DISABLED';
/** Daily facilitator spend cap env var, in CCD. */
export const ANCHOR_DAILY_CAP_ENV = 'ROOTLINE_FACILITATOR_DAILY_CAP_CCD';
/** Daily facilitator spend cap when the env var is unset, in microCCD (25 CCD). */
export const ANCHOR_DEFAULT_DAILY_CAP_MICRO_CCD = 25_000_000n;
/**
 * Conservative fee estimate for one anchor, in microCCD (6 CCD).
 * Observed anchors cost ~5.16-5.22 CCD; the cap check uses this
 * estimate so a send is refused before it can push the day over the
 * cap, and the live sender still enforces the 10 CCD hard cap per
 * send. Deliberately above the observed range, below the hard cap.
 */
export const ANCHOR_ESTIMATED_FEE_MICRO_CCD = 6_000_000n;

const HEX64 = /^[0-9a-fA-F]{64}$/;
const PASSPORT_ID_RE = /^rl_[0-9a-f]{16}$/i;
const TX_HASH_RE = /^[0-9a-fA-F]{64}$/;

/** What the anchor sender needs. The seed is 64 hex chars (32 bytes). */
export interface AnchorConfig {
  facilitatorAddress: string;
  facilitatorSeed: string;
}

/**
 * Read the anchor config from the environment. Returns null when any
 * value is missing or malformed: the endpoint is then unconfigured and
 * a POST answers 503 instead of attempting a send. Logs only the
 * missing NAME, never a value.
 */
export function anchorConfigFromEnv(
  env: NodeJS.ProcessEnv,
  quiet = false,
): AnchorConfig | null {
  const missing: string[] = [];
  const read = (name: string): string | null => {
    const value = env[name];
    if (typeof value !== 'string' || value.length === 0) {
      missing.push(name);
      return null;
    }
    return value;
  };
  const facilitatorAddress = read('CCD_FACILITATOR_ADDRESS');
  const facilitatorSeed = read('CCD_FACILITATOR_PRIVATE_KEY');
  if (missing.length > 0) {
    if (!quiet) {
      console.error(
        `[rootline-anchor] anchor not configured: missing ${missing.join(', ')}`,
      );
    }
    return null;
  }
  if (!HEX64.test(facilitatorSeed!)) {
    if (!quiet) {
      console.error(
        '[rootline-anchor] anchor not configured: CCD_FACILITATOR_PRIVATE_KEY is not a 64 hex character seed',
      );
    }
    return null;
  }
  return { facilitatorAddress: facilitatorAddress!, facilitatorSeed: facilitatorSeed! };
}

/**
 * Validate an anchor request body. Returns the normalised pair, or
 * throws an Error naming the problem. The fingerprint must be 64 hex
 * chars, the passportId must be "rl_" + 16 hex chars, and the two must
 * agree: passportId is "rl_" + the first 16 hex of the fingerprint.
 */
export function validateAnchorInput(body: unknown): {
  fingerprint: string;
  passportId: string;
} {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    throw new Error('request body must be a JSON object with fingerprint and passportId.');
  }
  const { fingerprint, passportId } = body as {
    fingerprint?: unknown;
    passportId?: unknown;
  };
  if (typeof fingerprint !== 'string' || !HEX64.test(fingerprint)) {
    throw new Error('fingerprint must be 64 hex characters.');
  }
  if (typeof passportId !== 'string' || !PASSPORT_ID_RE.test(passportId)) {
    throw new Error('passportId must be rl_ followed by 16 hex characters.');
  }
  const fp = fingerprint.toLowerCase();
  const pid = passportId.toLowerCase();
  if (pid !== 'rl_' + fp.slice(0, 16)) {
    throw new Error('passportId must be rl_ + the first 16 hex of the fingerprint.');
  }
  return { fingerprint: fp, passportId: pid };
}

/**
 * Build the exact anchor payload bytes for a fingerprint + passportId:
 * the same JSON shape anchorPayload() in src/registry/client.ts
 * builds, verified to parse back and to fit the 256-byte RegisterData
 * limit. Throws when it does not parse back or does not fit.
 */
export function buildAnchorPayload(fingerprint: string, passportId: string): Buffer {
  const payloadJson = JSON.stringify({
    type: 'rootline/passport/1',
    passportId,
    passportFingerprint: fingerprint,
  });
  const data = Buffer.from(payloadJson, 'utf8');
  if (data.length > REGISTER_DATA_MAX_BYTES) {
    throw new Error(
      `anchor payload ${data.length} bytes exceeds ${REGISTER_DATA_MAX_BYTES}`,
    );
  }
  const parsed = parseAnchorPayload(data);
  if (
    parsed === null ||
    parsed.type !== 'rootline/passport/1' ||
    parsed.passportId !== passportId ||
    parsed.passportFingerprint !== fingerprint
  ) {
    throw new Error('anchor payload does not parse back to the expected values; refusing to send.');
  }
  return data;
}

/** Node Buffer -> ArrayBuffer slice (DataBlob takes an ArrayBuffer). */
function toArrayBuffer(bytes: Buffer): ArrayBuffer {
  return bytes.buffer.slice(
    bytes.byteOffset,
    bytes.byteOffset + bytes.byteLength,
  ) as ArrayBuffer;
}

function accountVerifyKeys(info: unknown): string[] {
  const keys: string[] = [];
  const creds = (info as { accountCredentials?: Record<string, unknown> }).accountCredentials;
  if (!creds) return keys;
  for (const credential of Object.values(creds)) {
    const keyMap = (
      credential as {
        value?: { contents?: { credentialPublicKeys?: { keys?: Record<string, { verifyKey?: string }> } } };
      }
    ).value?.contents?.credentialPublicKeys?.keys;
    if (!keyMap) continue;
    for (const key of Object.values(keyMap)) {
      if (key.verifyKey) keys.push(key.verifyKey);
    }
  }
  return keys;
}

/** The one send + one status read the handler needs, injectable for tests. */
export interface AnchorSender {
  /**
   * Send ONE RegisterData anchor and return its transaction hash as
   * soon as it is submitted. Does NOT wait for finalisation: the
   * caller polls getTxStatus until finalised is true.
   */
  sendAnchor(input: {
    fingerprint: string;
    passportId: string;
  }): Promise<{ txHash: string; feeMicroCcd: bigint }>;
  /** Status of one transaction hash. finalised is true only when final. */
  getTxStatus(txHash: string): Promise<{ status: string; finalised: boolean }>;
}

/**
 * The live sender: native gRPC to the testnet node, mirroring
 * scripts/send-anchor-registerdata.ts step for step (account check,
 * fee estimate + cap, nonce, sign, send). The client is built lazily
 * so importing this module never connects.
 */
export function createGrpcAnchorSender(config: AnchorConfig): AnchorSender {
  let client: ConcordiumGRPCNodeClient | null = null;
  function node(): ConcordiumGRPCNodeClient {
    if (client === null) {
      client = new ConcordiumGRPCNodeClient(
        ANCHOR_GRPC_HOST,
        ANCHOR_GRPC_PORT,
        credentials.createSsl(),
      );
    }
    return client;
  }

  async function sendAnchor(input: {
    fingerprint: string;
    passportId: string;
  }): Promise<{ txHash: string; feeMicroCcd: bigint }> {
    const data = buildAnchorPayload(input.fingerprint, input.passportId);
    const c = node();

    // Safety 1: the configured seed must belong to the facilitator
    // account. The seed's public key is derived from the seed itself
    // (tweetnacl, same as the key file check in
    // scripts/send-anchor-registerdata.ts), and the account must list
    // it — or nothing is signed.
    const signer = buildBasicAccountSigner(config.facilitatorSeed);
    const signerPublicKey = Buffer.from(
      nacl.sign.keyPair.fromSeed(
        Buffer.from(config.facilitatorSeed, 'hex'),
      ).publicKey,
    ).toString('hex');
    const info = await c.getAccountInfo(
      AccountAddress.fromJSON(config.facilitatorAddress),
    );
    const verifyKeys = accountVerifyKeys(info);
    if (!verifyKeys.includes(signerPublicKey)) {
      throw new Error(
        'facilitator seed public key is NOT on the facilitator account; refusing to sign.',
      );
    }

    // Safety 2: estimate the fee first; abort if it exceeds 10 CCD.
    const blob = new DataBlob(toArrayBuffer(data));
    const energy = getEnergyCost(AccountTransactionType.RegisterData, { data: blob });
    const params = await c.getBlockChainParameters();
    const estimatedFee = convertEnergyToMicroCcd(energy, params).microCcdAmount;
    if (estimatedFee > ANCHOR_MAX_FEE_MICRO_CCD) {
      throw new Error(
        `estimated fee ${(Number(estimatedFee) / 1e6).toFixed(6)} CCD exceeds the 10 CCD cap; not sending.`,
      );
    }

    // Build, sign, send — exactly ONE transaction.
    const next = await c.getNextAccountNonce(
      AccountAddress.fromJSON(config.facilitatorAddress),
    );
    const transaction = {
      type: AccountTransactionType.RegisterData,
      header: {
        sender: AccountAddress.fromJSON(config.facilitatorAddress),
        nonce: next.nonce,
        expiry: TransactionExpiry.fromDate(new Date(Date.now() + 10 * 60 * 1000)),
      },
      payload: { data: blob },
    };
    const signature = await signTransaction(transaction, signer);
    const txHash = await c.sendAccountTransaction(transaction, signature);
    return { txHash: txHash.toString(), feeMicroCcd: estimatedFee };
  }

  async function getTxStatus(txHash: string): Promise<{ status: string; finalised: boolean }> {
    const status = await node().getBlockItemStatus(TransactionHash.fromJSON(txHash));
    const value = String(
      (status as unknown as { status?: unknown }).status ?? '',
    );
    return { status: value, finalised: value === 'finalized' };
  }

  return { sendAnchor, getTxStatus };
}

export interface AnchorHandlerDeps {
  /**
   * Anchor sender, or null when the endpoint is not configured.
   * Defaults to the environment based live sender, built lazily on
   * the POST path so a missing config never breaks a GET.
   */
  getSender?: () => AnchorSender | null;
  /**
   * Registry client for the duplicate check. Defaults to a live
   * RegistryClient (its constructor never connects). The client is
   * asked hasAnchor(fingerprint, facilitatorAddress): the sender
   * argument is what makes the wallet-proxy scan look at the
   * facilitator's transactions.
   */
  getRegistryClient?: () => AnchorRegistryClient;
  /**
   * Today's facilitator spend reader. Defaults to
   * fetchTodaysSpendMicroCcd from src/spend-ledger/spend-cap.ts.
   */
  fetchSpend?: AnchorSpendReader;
  /**
   * Authorization nonces already spent by this process. Defaults to
   * a fresh set per handler; a restart clears it, but a replayed
   * authorization can only re-anchor a passport that is already
   * anchored — the duplicate check answers 409 from chain state —
   * so the durable harm of a cross-restart replay is nil (see
   * src/verifier/anchor-auth.ts).
   */
  usedAnchorNonces?: Set<string>;
  /**
   * Environment to read the kill switch, the daily cap and the
   * anchor config from. Defaults to process.env; tests pass a
   * literal object.
   */
  env?: NodeJS.ProcessEnv;
}

/** The chain-reading surface the handler needs from a registry client. */
export interface AnchorRegistryClient {
  /** True when a finalised anchor exists for the fingerprint from this sender. */
  hasAnchor(fingerprint: string, sender?: string): Promise<boolean>;
}

/** Today's facilitator spend, as fetchTodaysSpendMicroCcd returns it. */
export type AnchorSpendReader = (facilitatorAddress: string) => Promise<{
  spentMicroCcd: bigint;
  pageFullToday: boolean;
}>;

/**
 * An error that maps directly onto an HTTP answer: status + error
 * code + explanation. Thrown by validateAnchorAuth below.
 */
export class AnchorRequestError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, explanation: string) {
    super(explanation);
    this.status = status;
    this.code = code;
  }
}

/**
 * Validate the presented passport and its anchor authorization for a
 * fingerprint + passportId pair that validateAnchorInput already
 * accepted. Throws AnchorRequestError, never a bare Error:
 *
 *   400 INVALID_INPUT        passport is not a valid Authority Passport.
 *   400 INVALID_PASSPORT     passport does not name the requested
 *                            fingerprint/passportId, or its fingerprint
 *                            does not recompute from its body (tampered).
 *   401 INVALID_SIGNATURE    passport signature does not verify against
 *                            the key the passport names as its signer.
 *   400 INVALID_AUTHORIZATION authorization missing, malformed, or
 *                            expired (shape/expiry check).
 *   401 INVALID_AUTHORIZATION authorization signature does not verify
 *                            against the passport's issuer key.
 *
 * The issuer key is passport.signature.publicKey: for a child passport
 * that is the parent agent key, for the root passport the human root
 * key. The passport signature check reuses the engine's exact logic
 * (verifyPassportSignature in src/engine/verify.ts, step 4c).
 */
export function validateAnchorAuth(
  input: { fingerprint: string; passportId: string },
  body: unknown,
): { passport: Passport; issuerKey: string; authorization: AnchorAuthorization } {
  const raw = body as { passport?: unknown; authorization?: unknown };
  const parsed = passportSchema.safeParse(raw.passport);
  if (!parsed.success) {
    const detail = parsed.error.issues
      .slice(0, 3)
      .map((issue) => `${issue.path.join('.')}: ${issue.message}`)
      .join('; ');
    throw new AnchorRequestError(
      400,
      'INVALID_INPUT',
      `passport is not a valid Authority Passport (${detail}).`,
    );
  }
  const passport = parsed.data as unknown as Passport;
  if (
    passport.fingerprint.toLowerCase() !== input.fingerprint ||
    passport.passportId.toLowerCase() !== input.passportId
  ) {
    throw new AnchorRequestError(
      400,
      'INVALID_PASSPORT',
      'passport fingerprint and passportId must match the requested fingerprint and passportId.',
    );
  }
  let recomputed: string;
  try {
    recomputed = fingerprint(passportBody(passport));
  } catch {
    throw new AnchorRequestError(
      400,
      'INVALID_PASSPORT',
      'passport body cannot be canonicalised; the passport cannot be verified.',
    );
  }
  if (recomputed !== passport.fingerprint) {
    throw new AnchorRequestError(
      400,
      'INVALID_PASSPORT',
      'passport fingerprint does not match its contents; the passport was tampered with.',
    );
  }
  const issuerKey = passport.signature.publicKey;
  if (!issuerKey || !verifyPassportSignature(passport, issuerKey)) {
    throw new AnchorRequestError(
      401,
      'INVALID_SIGNATURE',
      'passport signature does not verify against the key the passport names as its signer; the passport is not genuine.',
    );
  }
  const authorization = raw.authorization as AnchorAuthorization;
  const shapeError = checkAnchorAuthorizationShape(
    authorization,
    new Date().toISOString(),
  );
  if (shapeError !== null) {
    throw new AnchorRequestError(
      400,
      'INVALID_AUTHORIZATION',
      `Anchor authorization rejected: ${shapeError}.`,
    );
  }
  const authInput = {
    passportFingerprint: input.fingerprint,
    passportId: input.passportId,
    nonce: authorization.nonce,
    expiry: authorization.expiry,
  };
  if (!verifyAnchorAuthorization(authInput, authorization, issuerKey)) {
    throw new AnchorRequestError(
      401,
      'INVALID_AUTHORIZATION',
      'Anchor authorization signature does not verify against the passport issuer key. Only the issuer can authorise an anchor.',
    );
  }
  return { passport, issuerKey, authorization };
}

export function createAnchorHandler(
  deps: AnchorHandlerDeps = {},
): (req: PublicVerifierRequest, res: PublicVerifierResponse) => Promise<void> {
  const env = deps.env ?? process.env;
  const getSender =
    deps.getSender ??
    ((): AnchorSender | null => {
      const config = anchorConfigFromEnv(env);
      if (!config) return null;
      try {
        return createGrpcAnchorSender(config);
      } catch (error) {
        console.error(
          `[rootline-anchor] anchor sender could not be built: ${error instanceof Error ? error.message : String(error)}`,
        );
        return null;
      }
    });
  const getRegistryClient =
    deps.getRegistryClient ?? ((): AnchorRegistryClient => new RegistryClient());
  const fetchSpend =
    deps.fetchSpend ??
    ((address: string) => fetchTodaysSpendMicroCcd(address));
  const usedNonces = deps.usedAnchorNonces ?? new Set<string>();
  return async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'content-type');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }

    if (req.method === 'GET') {
      const raw = req.query?.txHash;
      const txHash = Array.isArray(raw) ? raw[0] : raw;
      if (txHash === undefined) {
        res.status(200).json({
          service: 'rootline-anchor',
          status: 'ok',
          network: 'concordium-testnet',
          sender: 'facilitator',
          anchorConfigured: anchorConfigFromEnv(env, true) !== null,
          disabled: spendDisabled(env, ANCHOR_DISABLED_ENV),
          post: 'POST /api/anchor with {fingerprint, passportId, passport, authorization} to send one RegisterData anchor from the facilitator account. The passport must be a genuine Authority Passport whose signature verifies against its issuer key, and authorization must be that issuer key\'s signature over the canonical rootline/anchor-auth/1 message (passportFingerprint, passportId, nonce, expiry inside 600s). An already-anchored fingerprint answers 409 ALREADY_ANCHORED; the facilitator daily spend cap (ROOTLINE_FACILITATOR_DAILY_CAP_CCD, default 25 CCD) answers 429 SPEND_CAP_REACHED when reached; ROOTLINE_ANCHOR_DISABLED=1 answers 503 ANCHOR_DISABLED. The answer carries the real transaction hash and finalised false; poll GET /api/anchor?txHash=<hash> until finalised is true. Nothing is labelled anchored before finalisation.',
        });
        return;
      }
      if (typeof txHash !== 'string' || !TX_HASH_RE.test(txHash)) {
        res.status(400).json({
          error: 'INVALID_INPUT',
          explanation: 'txHash must be 64 hex characters.',
        });
        return;
      }
      const sender = getSender();
      if (!sender) {
        res.status(503).json({
          error: 'ANCHOR_NOT_CONFIGURED',
          explanation:
            'No facilitator account is configured on this host, so the anchor status cannot be read.',
        });
        return;
      }
      try {
        const { status, finalised } = await sender.getTxStatus(txHash.toLowerCase());
        res.status(200).json({
          txHash: txHash.toLowerCase(),
          status,
          finalised,
          ccdscan: `https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=${txHash.toLowerCase()}`,
        });
      } catch (error) {
        console.error(
          `[rootline-anchor] status read failed: ${error instanceof Error ? error.message : String(error)}`,
        );
        res.status(502).json({
          error: 'REGISTRY_UNAVAILABLE',
          explanation:
            'The transaction status could not be read from the testnet node. The anchor may still finalise; poll again later.',
        });
      }
      return;
    }

    if (req.method !== 'POST') {
      res.status(405).json({
        error: 'METHOD_NOT_ALLOWED',
        explanation: 'Use GET for status or POST to send an anchor.',
      });
      return;
    }

    // Kill switch: the operator disables the endpoint outright, before
    // any validation. GET status reads are unaffected (they spend nothing).
    if (spendDisabled(env, ANCHOR_DISABLED_ENV)) {
      res.status(503).json({
        error: 'ANCHOR_DISABLED',
        explanation:
          'Anchoring is disabled on this host (ROOTLINE_ANCHOR_DISABLED=1). No anchor was sent.',
      });
      return;
    }

    let input: { fingerprint: string; passportId: string };
    try {
      input = validateAnchorInput(req.body);
    } catch (error) {
      res.status(400).json({
        error: 'INVALID_INPUT',
        explanation: error instanceof Error ? error.message : String(error),
      });
      return;
    }

    // Passport genuineness + signed authorization, both bound to the
    // passport's issuer key. 400 for a malformed body, 401 for a bad
    // signature; nothing below runs for an unauthenticated caller.
    let authorization: AnchorAuthorization;
    try {
      ({ authorization } = validateAnchorAuth(input, req.body));
    } catch (error) {
      if (error instanceof AnchorRequestError) {
        res.status(error.status).json({
          error: error.code,
          explanation: error.message,
        });
        return;
      }
      throw error;
    }

    const config = anchorConfigFromEnv(env, true);
    if (!config) {
      res.status(503).json({
        error: 'ANCHOR_NOT_CONFIGURED',
        explanation:
          'No facilitator account is configured on this host, so no anchor was sent. Nothing was marked anchored.',
      });
      return;
    }
    const sender = getSender();
    if (!sender) {
      res.status(503).json({
        error: 'ANCHOR_NOT_CONFIGURED',
        explanation:
          'No facilitator account is configured on this host, so no anchor was sent. Nothing was marked anchored.',
      });
      return;
    }

    // Duplicate check, before any spend: an already-anchored
    // fingerprint is never sent twice. A proxy read that fails fails
    // closed — a duplicate check that cannot be read is not a check.
    let alreadyAnchored: boolean;
    try {
      alreadyAnchored = await getRegistryClient().hasAnchor(
        input.fingerprint,
        config.facilitatorAddress,
      );
    } catch (error) {
      console.error(
        `[rootline-anchor] duplicate check failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'REGISTRY_UNAVAILABLE',
        explanation:
          'The anchor duplicate check could not be read from the wallet proxy. Failing closed; no anchor was sent.',
      });
      return;
    }
    if (alreadyAnchored) {
      res.status(409).json({
        error: 'ALREADY_ANCHORED',
        explanation: `Passport ${input.passportId} is already anchored from the facilitator account. No second anchor was sent.`,
      });
      return;
    }

    // Replay check AFTER the duplicate check on purpose: a retry after
    // a lost response gets the accurate 409 above instead of a
    // confusing replay error, and a fresh authorization always works.
    if (usedNonces.has(authorization.nonce)) {
      res.status(401).json({
        error: 'REPLAYED_AUTHORIZATION',
        explanation: `Anchor authorization nonce ${authorization.nonce} has already been used. Sign a fresh authorization to anchor.`,
      });
      return;
    }

    // Daily facilitator spend cap, read off the chain (wallet proxy).
    // A proxy read that fails fails closed.
    const capMicroCcd =
      dailyCapMicroCcdFromEnv(env, ANCHOR_DAILY_CAP_ENV) ??
      ANCHOR_DEFAULT_DAILY_CAP_MICRO_CCD;
    let spent: { spentMicroCcd: bigint; pageFullToday: boolean };
    try {
      spent = await fetchSpend(config.facilitatorAddress);
    } catch (error) {
      console.error(
        `[rootline-anchor] facilitator spend read failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'REGISTRY_UNAVAILABLE',
        explanation:
          'The facilitator spend today could not be read from the wallet proxy. Failing closed; no anchor was sent.',
      });
      return;
    }
    if (
      spent.pageFullToday ||
      spent.spentMicroCcd + ANCHOR_ESTIMATED_FEE_MICRO_CCD > capMicroCcd
    ) {
      res.status(429).json({
        error: 'SPEND_CAP_REACHED',
        explanation:
          `The facilitator has spent ${(Number(spent.spentMicroCcd) / 1e6).toFixed(6)} CCD today against a ${(Number(capMicroCcd) / 1e6).toFixed(2)} CCD daily cap; one more anchor (~${(Number(ANCHOR_ESTIMATED_FEE_MICRO_CCD) / 1e6).toFixed(1)} CCD estimated) would pass it. No anchor was sent.`,
      });
      return;
    }

    // Reserve the nonce before sending so a concurrent retry with the
    // same authorization cannot double-send; released if the send
    // fails, so the caller can retry with the same authorization.
    usedNonces.add(authorization.nonce);
    try {
      const { txHash, feeMicroCcd } = await sender.sendAnchor(input);
      res.status(200).json({
        anchored: false,
        txHash,
        status: 'submitted',
        finalised: false,
        feeMicroCcd: feeMicroCcd.toString(),
        passportId: input.passportId,
        fingerprint: input.fingerprint,
        ccdscan: `https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=${txHash}`,
        explanation:
          'The RegisterData anchor was submitted from the facilitator account. It is NOT finalised yet. Poll GET /api/anchor?txHash=<hash> until finalised is true; only then is the anchor done.',
      });
    } catch (error) {
      usedNonces.delete(authorization.nonce);
      console.error(
        `[rootline-anchor] anchor send failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'ANCHOR_FAILED',
        explanation:
          'The anchor transaction could not be sent on testnet. Nothing was marked anchored.',
      });
      return;
    }
  };
}

/** Default export: the live handler, sending from the facilitator. */
export default createAnchorHandler();
