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
 * authorisation is ever guessed.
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
} from '../src/contract-wallet/approval.js';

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
  action: z.string().min(1),
  amountCcd: z.number(),
  /** Concordium account address of the payee (base58). The contract pays only this recipient. */
  recipient: z.string().min(1),
  /** The spend-wallet contract this authorisation is for. */
  walletContract: z.object({
    index: z.number().int().nonnegative(),
    subindex: z.number().int().nonnegative(),
  }),
  /** Order/resource identifier where applicable (dataset id for a merchant purchase). */
  resourceId: z.string().max(256).optional(),
  passports: z.array(passportSchema).min(1),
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

    if (accountAddressBytes(recipient) === null) {
      res.status(400).json({
        error: 'INVALID_INPUT',
        explanation: 'The recipient is not a valid Concordium account address.',
      });
      return;
    }

    const amountMicroCcd = ccdToMicroCcd(amountCcd);
    if (amountMicroCcd === null || amountMicroCcd <= 0n) {
      res.status(400).json({
        error: 'INVALID_AMOUNT',
        explanation: 'The amount is not a positive CCD amount representable in whole microCCD.',
      });
      return;
    }

    // Step 1: verify the chain for real, at the amount actually charged.
    let decision;
    try {
      decision = await verifyChainAgainstRegistry(
        deps.client,
        agent,
        action,
        amountCcd,
        passports as Passport[],
      );
    } catch (error) {
      console.error(
        `[rootline-contract-approve] registry read failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'REGISTRY_UNAVAILABLE',
        explanation: 'The registry could not be reached while gathering chain facts. Failing closed.',
      });
      return;
    }
    if (decision.decision === 'DENY') {
      res.status(200).json({
        decision: 'DENY',
        reason: decision.reason,
        explanation: decision.explanation,
      });
      return;
    }

    // Step 2: the agent's wallet comes from the registry, never the caller.
    let agentAccount: string | undefined;
    try {
      agentAccount = await deps.client.getAgentWallet(agent.tokenId);
    } catch (error) {
      console.error(
        `[rootline-contract-approve] getAgentWallet failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'REGISTRY_UNAVAILABLE',
        explanation: 'The agent wallet could not be read from the registry. Failing closed.',
      });
      return;
    }
    if (!agentAccount) {
      res.status(200).json({
        decision: 'DENY',
        reason: 'AGENT_WALLET_UNKNOWN',
        explanation: `Agent ${agent.tokenId} has no wallet account on the registry, so no authorisation can bind a spend to it.`,
      });
      return;
    }

    // Step 3: the signing key. Missing or malformed means no signature.
    const signingKey = env[VERIFIER_SIGNING_KEY_ENV_NAME];
    if (typeof signingKey !== 'string' || !HEX128.test(signingKey)) {
      res.status(503).json({
        error: 'VERIFIER_NOT_CONFIGURED',
        explanation:
          'The verifier signing key is not configured on this deployment, so no authorisation can be issued.',
      });
      return;
    }

    // Step 4: sign the authorisation. Every bound field comes from the
    // verified chain or the validated request; the network id is the
    // testnet genesis hash, so the authorisation cannot be replayed on
    // another network or another contract.
    const authorisation = createAuthorisation({
      agentContractIndex: agent.registryContract.index,
      agentContractSubindex: agent.registryContract.subindex,
      agentTokenId: tokenIdFromHex(agent.tokenId),
      agentAccount,
      action,
      amountMicroCcd,
      recipient,
      networkId: TESTNET_GENESIS_HASH,
      walletContractIndex: walletContract.index,
      walletContractSubindex: walletContract.subindex,
      resourceId: resourceId ?? '',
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
      res.status(502).json({
        error: 'SIGNING_FAILED',
        explanation: 'The authorisation could not be signed. Failing closed.',
      });
      return;
    }
    res.status(200).json({
      decision: 'ALLOW',
      reason: decision.reason,
      explanation: decision.explanation,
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
      signature,
      verifierPublicKey: publicKeyFromSecretKey(signingKey),
      expiresAt: new Date(Number(authorisation.expiryUnixSeconds) * 1000).toISOString(),
    });
  };
}

/** Default export: the live handler, reading the public testnet registry. */
export default createContractApproveHandler({ client: new RegistryClient() as ContractApproveClient });
