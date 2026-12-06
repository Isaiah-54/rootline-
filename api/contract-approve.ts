/**
 * Signed authorisation endpoint: POST /api/contract-approve with
 * {agent, action, amountCcd, recipient, walletContract, resourceId?,
 * passports} (passports leaf first, root last).
 *
 * This is the bridge between the off-chain ROOTLINE verifier and the
 * on-chain contract wallet (contracts/spend-wallet/): the verifier
 * checks the passport chain for real, through the same code path as
 * the public verifier (api/verify-authority.ts:
 * verifyChainAgainstRegistry — the same engine plus the same
 * RegistryClient), and when the chain allows, it SIGNS an
 * authorisation the contract verifies on-chain before it releases
 * funds. A DENY is a successful answer (200), never a signature.
 *
 * What the authorisation binds (src/contract-wallet/approval.ts, 248
 * fixed bytes): the Concordium network (genesis block hash) and the
 * spend-wallet contract address (no cross-network or cross-contract
 * replay), the wallet identifier (the agent's on-chain wallet account,
 * read live from the registry — never a caller-supplied address), the
 * agent identifier, the permitted action, the exact amount and the
 * recipient, a unique nonce, the expiry timestamp (5 minutes), and the
 * order/resource identifier where applicable (the dataset id for a
 * merchant purchase). The contract pays ONLY the authorised recipient.
 *
 * Key custody: the verifier signing key (ROOTLINE_VERIFIER_SIGNING_KEY,
 * 128 hex chars, the 64-byte Ed25519 secret key) lives server-side only, in a
 * Vercel env var like the facilitator key. It is never in the repo,
 * never in the frontend, never in an API response, never in a log.
 * Missing key answers 503 VERIFIER_NOT_CONFIGURED, never a signature.
 * Rotation is a two-step owner operation on the contract
 * (propose, then confirm after a delay); the procedure is documented
 * in docs/key-rotation.md.
 *
 * Defence in depth: this endpoint only proves the verifier approved
 * the request. The contract enforces its OWN spending limits
 * independently and a valid signature never overrides them: an
 * authorisation above the remaining budget, above the per-transaction
 * maximum, or above the daily limit is rejected on-chain. The
 * signature proves the verifier approved the request, not that the
 * chain is independently valid. Residual trust, stated plainly: the
 * contract does not independently verify the underlying agent passport
 * chain or revocation records. It trusts cryptographically signed
 * authorisations issued by this verifier. If the verifier's signing
 * key is compromised, an attacker may issue fraudulent authorisations
 * and spend available funds within the contract's enforced limits and
 * recipient restrictions. The spending limits reduce potential losses
 * but do not eliminate this trusted-issuer risk.
 *
 * Fail closed throughout: malformed input is 400, a registry that
 * cannot be reached is 502, a missing signing key is 503. No
 * authorisation is ever guessed. The endpoint signs only for the
 * spend-wallet contract configured in ROOTLINE_SPEND_WALLET_CONTRACT:
 * a request for any other contract answers 400 CONTRACT_MISMATCH, and
 * a missing or malformed configuration answers 503
 * SPEND_WALLET_NOT_CONFIGURED.
 *
 * Deployment: Vercel picks this file up automatically as a serverless
 * function at /api/contract-approve, same as api/verify-authority.ts.
 */
import { z } from 'zod';
import { RegistryClient, tokenIdFromHex } from '../src/registry/client.js';
import {
  verifyChainAgainstRegistry,
  type PublicVerifierClient,
  type PublicVerifierRequest,
  type PublicVerifierResponse,
} from './verify-authority.js';
import { passportSchema, tokenAddressSchema } from '../src/verifier/mcp.js';
import type { Passport, TokenAddress } from '../src/passport/types.js';
import { ccdToMicroCcd } from '../src/engine/money.js';
import {
  AUTHORISATION_MAX_TTL_SECONDS,
  TESTNET_GENESIS_HASH,
  VERIFIER_SIGNING_KEY_ENV,
  accountAddressBytes,
  createAuthorisation,
  publicKeyFromSecretKey,
  signAuthorisation,
  type SpendAuthorisation,
} from '../src/contract-wallet/approval.js';
import {
  MAX_ACTION_LENGTH,
  MAX_PASSPORT_CHAIN_LENGTH,
  MAX_REQUEST_BODY_BYTES,
  requestBodyTooLarge,
} from '../src/http/request-limits.js';

/** Env var holding the verifier's Ed25519 secret key (64 hex chars). Server-side only. */
export const VERIFIER_SIGNING_KEY_ENV_NAME = VERIFIER_SIGNING_KEY_ENV;
/** Env var holding the spend-wallet contract address, `<index>,<subindex>`. */
export const SPEND_WALLET_CONTRACT_ENV = 'ROOTLINE_SPEND_WALLET_CONTRACT';

/** The verifier signing key is a full Ed25519 secret key: 64 bytes, 128 hex chars (unlike the 32-byte facilitator/payer seeds). */
const HEX128 = /^[0-9a-fA-F]{128}$/;

/** The registry reads the authorisation endpoint needs, on top of the public verifier client. */
export interface ContractApproveClient extends PublicVerifierClient {
  /** The agent's on-chain wallet account (the CIS-8004 agentOf address), or undefined when the token has none. */
  getAgentWallet(tokenId: string): Promise<string | undefined>;
}

const contractApproveBody = z.object({
  agent: tokenAddressSchema,
  action: z.string().min(1).max(MAX_ACTION_LENGTH),
  amountCcd: z.number(),
  /** Concordium account address of the payee (base58). The contract pays only this recipient. */
  recipient: z.string().min(1),
  /** The spend-wallet contract this authorisation is for. Must match the configured contract. */
  walletContract: z.object({
    index: z.number().int().nonnegative(),
    subindex: z.number().int().nonnegative(),
  }),
  /** Order/resource identifier where applicable (dataset id for a merchant purchase). */
  resourceId: z.string().max(256).optional(),
  passports: z.array(passportSchema).min(1).max(MAX_PASSPORT_CHAIN_LENGTH),
});

export interface ContractApproveDeps {
  client: ContractApproveClient;
  /** Injectable environment for tests. Defaults to process.env. */
  env?: NodeJS.ProcessEnv;
  /** Injectable clock for tests. Defaults to Date.now. */
  nowMs?: () => number;
}

/** Parse a `<index>,<subindex>` contract address from the environment. Returns null when unset or malformed. */
export function spendWalletContractFromEnv(
  env: NodeJS.ProcessEnv,
): { index: number; subindex: number } | null {
  const raw = env[SPEND_WALLET_CONTRACT_ENV];
  if (!raw) return null;
  const match = /^(\d+),(\d+)$/.exec(raw.trim());
  if (!match) return null;
  return { index: Number(match[1]), subindex: Number(match[2]) };
}

/** One parsed authorisation request: the fields the issuer needs, after schema validation. */
export interface ContractAuthorisationRequest {
  agent: TokenAddress;
  action: string;
  amountCcd: number;
  recipient: string;
  walletContract: { index: number; subindex: number };
  resourceId: string;
  passports: Passport[];
}

/** The issuer's answer: an ALLOW with the signed authorisation, a DENY, or a failure to answer at all. */
export type IssueContractAuthorisationResult =
  | {
      kind: 'allow';
      reason: string;
      explanation: string;
      authorisation: SpendAuthorisation;
      signature: string;
      verifierPublicKey: string;
      expiresAt: string;
    }
  | { kind: 'deny'; reason: string; explanation: string }
  | { kind: 'error'; status: number; error: string; explanation: string };

/**
 * Issue a signed spending authorisation for a verified request. Shared by
 * the HTTP endpoint below and by api/contract-purchase.ts, so both sign
 * through the same code path and the same checks.
 *
 * Order matters. The configured-contract binding is checked BEFORE any
 * registry read: a request for a contract other than the one this
 * deployment serves is refused without spending registry reads on it,
 * and the issuer never signs for a contract it was not configured to
 * serve. The contract itself also checks its own address, so a
 * mis-issued authorisation could not drain the deployed wallet; the
 * binding is the server-side boundary that must match the claim.
 * A missing or malformed configured contract answers 503
 * SPEND_WALLET_NOT_CONFIGURED, the same pattern as the missing signing
 * key; a mismatched requested contract answers 400 CONTRACT_MISMATCH.
 */
export async function issueContractAuthorisation(
  deps: { client: ContractApproveClient; env: NodeJS.ProcessEnv; nowMs: () => number },
  req: ContractAuthorisationRequest,
): Promise<IssueContractAuthorisationResult> {
  const { client, env, nowMs } = deps;
  const { agent, action, amountCcd, recipient, walletContract, resourceId, passports } = req;

  if (accountAddressBytes(recipient) === null) {
    return {
      kind: 'error',
      status: 400,
      error: 'INVALID_INPUT',
      explanation: 'The recipient is not a valid Concordium account address.',
    };
  }

  const amountMicroCcd = ccdToMicroCcd(amountCcd);
  if (amountMicroCcd === null || amountMicroCcd <= 0n) {
    return {
      kind: 'error',
      status: 400,
      error: 'INVALID_AMOUNT',
      explanation: 'The amount is not a positive CCD amount representable in whole microCCD.',
    };
  }

  // The configured contract is the only contract this deployment may
  // sign for. Missing or malformed configuration means no signature.
  const configured = spendWalletContractFromEnv(env);
  if (configured === null) {
    return {
      kind: 'error',
      status: 503,
      error: 'SPEND_WALLET_NOT_CONFIGURED',
      explanation:
        'The spend-wallet contract is not configured on this deployment, so no authorisation can be issued.',
    };
  }
  if (walletContract.index !== configured.index || walletContract.subindex !== configured.subindex) {
    return {
      kind: 'error',
      status: 400,
      error: 'CONTRACT_MISMATCH',
      explanation: `The requested contract ${walletContract.index},${walletContract.subindex} is not the configured spend-wallet contract ${configured.index},${configured.subindex}, so no authorisation is issued for it.`,
    };
  }

  // Step 1: verify the chain for real, at the amount actually charged.
  let decision;
  try {
    decision = await verifyChainAgainstRegistry(client, agent, action, amountCcd, passports);
  } catch (error) {
    console.error(
      `[rootline-contract-approve] registry read failed: ${error instanceof Error ? error.message : String(error)}`,
    );
    return {
      kind: 'error',
      status: 502,
      error: 'REGISTRY_UNAVAILABLE',
      explanation: 'The registry could not be reached while gathering chain facts. Failing closed.',
    };
  }
  if (decision.decision === 'DENY') {
    return { kind: 'deny', reason: decision.reason, explanation: decision.explanation };
  }

  // Step 2: the agent's wallet comes from the registry, never the caller.
  let agentAccount: string | undefined;
  try {
    agentAccount = await client.getAgentWallet(agent.tokenId);
  } catch (error) {
    console.error(
      `[rootline-contract-approve] getAgentWallet failed: ${error instanceof Error ? error.message : String(error)}`,
    );
    return {
      kind: 'error',
      status: 502,
      error: 'REGISTRY_UNAVAILABLE',
      explanation: 'The agent wallet could not be read from the registry. Failing closed.',
    };
  }
  if (!agentAccount) {
    return {
      kind: 'deny',
      reason: 'AGENT_WALLET_UNKNOWN',
      explanation: `Agent ${agent.tokenId} has no wallet account on the registry, so no authorisation can bind a spend to it.`,
    };
  }

  // Step 3: the signing key. Missing or malformed means no signature.
  const signingKey = env[VERIFIER_SIGNING_KEY_ENV_NAME];
  if (typeof signingKey !== 'string' || !HEX128.test(signingKey)) {
    return {
      kind: 'error',
      status: 503,
      error: 'VERIFIER_NOT_CONFIGURED',
      explanation:
        'The verifier signing key is not configured on this deployment, so no authorisation can be issued.',
    };
  }

  // Step 4: sign the authorisation. Every bound field comes from the
  // verified chain or the validated request; the network id is the
  // testnet genesis hash, so the authorisation cannot be replayed on
  // another network or another contract. The wallet contract bound here
  // is the configured one: the binding check above already refused any
  // other address.
  const authorisation = createAuthorisation({
    agentContractIndex: agent.registryContract.index,
    agentContractSubindex: agent.registryContract.subindex,
    agentTokenId: tokenIdFromHex(agent.tokenId),
    agentAccount,
    action,
    amountMicroCcd,
    recipient,
    networkId: TESTNET_GENESIS_HASH,
    walletContractIndex: configured.index,
    walletContractSubindex: configured.subindex,
    resourceId,
    expiryUnixSeconds:
      BigInt(Math.floor(nowMs() / 1000)) + BigInt(AUTHORISATION_MAX_TTL_SECONDS),
  });
  let signature: string;
  try {
    signature = signAuthorisation(authorisation, signingKey);
  } catch (error) {
    console.error(
      `[rootline-contract-approve] signing failed: ${error instanceof Error ? error.message : String(error)}`,
    );
    return {
      kind: 'error',
      status: 502,
      error: 'SIGNING_FAILED',
      explanation: 'The authorisation could not be signed. Failing closed.',
    };
  }
  return {
    kind: 'allow',
    reason: decision.reason,
    explanation: decision.explanation,
    authorisation,
    signature,
    verifierPublicKey: publicKeyFromSecretKey(signingKey),
    expiresAt: new Date(Number(authorisation.expiryUnixSeconds) * 1000).toISOString(),
  };
}

export function createContractApproveHandler(
  deps: ContractApproveDeps,
): (req: PublicVerifierRequest, res: PublicVerifierResponse) => Promise<void> {
  const env = deps.env ?? process.env;
  const nowMs = deps.nowMs ?? Date.now;
  return async (req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'content-type');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }

    if (req.method === 'GET') {
      const signingKey = env[VERIFIER_SIGNING_KEY_ENV_NAME];
      const configured = typeof signingKey === 'string' && HEX128.test(signingKey);
      let verifierPublicKey: string | null = null;
      if (configured) {
        try {
          verifierPublicKey = publicKeyFromSecretKey(signingKey!);
        } catch {
          verifierPublicKey = null;
        }
      }
      res.status(200).json({
        service: 'rootline-contract-approve',
        status: 'ok',
        network: 'concordium-testnet',
        registryContract: { index: 12802, subindex: 0 },
        verifierConfigured: configured,
        verifierPublicKey,
        spendWalletContract: spendWalletContractFromEnv(env),
        authorisationTtlSeconds: AUTHORISATION_MAX_TTL_SECONDS,
        approve:
          'POST /api/contract-approve with {agent, action, amountCcd, recipient, walletContract, resourceId?, passports} (passports leaf first, root last). The verifier checks the chain and, when it allows, signs a 5-minute authorisation the contract wallet verifies on-chain.',
      });
      return;
    }

    if (req.method !== 'POST') {
      res.status(405).json({ error: 'METHOD_NOT_ALLOWED', explanation: 'Use GET for status or POST to request a signed authorisation.' });
      return;
    }

    if (requestBodyTooLarge(req.body)) {
      res.status(413).json({
        error: 'REQUEST_TOO_LARGE',
        explanation: `Request body exceeds the ${MAX_REQUEST_BODY_BYTES / 1024}KB limit.`,
      });
      return;
    }

    const parsed = contractApproveBody.safeParse(req.body);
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

    const { agent, action, amountCcd, recipient, walletContract, resourceId, passports } = parsed.data;
    const result = await issueContractAuthorisation(
      { client: deps.client, env, nowMs },
      {
        agent,
        action,
        amountCcd,
        recipient,
        walletContract,
        resourceId: resourceId ?? '',
        passports: passports as Passport[],
      },
    );
    if (result.kind === 'error') {
      res.status(result.status).json({ error: result.error, explanation: result.explanation });
      return;
    }
    if (result.kind === 'deny') {
      res.status(200).json({
        decision: 'DENY',
        reason: result.reason,
        explanation: result.explanation,
      });
      return;
    }
    const authorisation = result.authorisation;
    res.status(200).json({
      decision: 'ALLOW',
      reason: result.reason,
      explanation: result.explanation,
      authorisation: {
        agentContractIndex: authorisation.agentContractIndex,
        agentContractSubindex: authorisation.agentContractSubindex,
        agentTokenId: authorisation.agentTokenId.toString(),
        agentAccount: authorisation.agentAccount,
        action: authorisation.action,
        amountMicroCcd: authorisation.amountMicroCcd.toString(),
        recipient: authorisation.recipient,
        expiryUnixSeconds: authorisation.expiryUnixSeconds.toString(),
        nonce: authorisation.nonce,
        networkId: authorisation.networkId,
        walletContractIndex: authorisation.walletContractIndex,
        walletContractSubindex: authorisation.walletContractSubindex,
        resourceId: authorisation.resourceId,
      },
      signature: result.signature,
      verifierPublicKey: result.verifierPublicKey,
      expiresAt: result.expiresAt,
    });
  };
}

/** Default export: the live handler, reading the public testnet registry. */
export default createContractApproveHandler({ client: new RegistryClient() as ContractApproveClient });
