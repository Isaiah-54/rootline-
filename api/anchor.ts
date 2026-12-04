/**
 * Anchor endpoint: POST /api/anchor with
 * {fingerprint, passportId} (passportId is "rl_" + the first 16 hex of
 * the fingerprint, per src/passport/canonical.ts).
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
 * Fail closed throughout: malformed input is 400, an unconfigured
 * endpoint is 503, a send that cannot complete is 502. No transaction
 * hash is ever invented.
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
import { parseAnchorPayload, REGISTER_DATA_MAX_BYTES } from '../src/registry/client.js';
import type {
  PublicVerifierRequest,
  PublicVerifierResponse,
} from './verify-authority.js';

/** Testnet gRPC node, same as scripts/send-anchor-registerdata.ts. */
export const ANCHOR_GRPC_HOST = 'grpc.testnet.concordium.com';
export const ANCHOR_GRPC_PORT = 20000;
/** Hard fee cap for one anchor, in microCCD (10 CCD). */
export const ANCHOR_MAX_FEE_MICRO_CCD = 10_000_000n;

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
}

export function createAnchorHandler(
  deps: AnchorHandlerDeps = {},
): (req: PublicVerifierRequest, res: PublicVerifierResponse) => Promise<void> {
  const getSender =
    deps.getSender ??
    ((): AnchorSender | null => {
      const config = anchorConfigFromEnv(process.env);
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
          anchorConfigured: anchorConfigFromEnv(process.env, true) !== null,
          post: 'POST /api/anchor with {fingerprint, passportId} to send one RegisterData anchor from the facilitator account. The answer carries the real transaction hash and finalised false; poll GET /api/anchor?txHash=<hash> until finalised is true. Nothing is labelled anchored before finalisation.',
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

    const sender = getSender();
    if (!sender) {
      res.status(503).json({
        error: 'ANCHOR_NOT_CONFIGURED',
        explanation:
          'No facilitator account is configured on this host, so no anchor was sent. Nothing was marked anchored.',
      });
      return;
    }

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
