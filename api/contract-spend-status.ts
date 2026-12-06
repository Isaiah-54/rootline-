/**
 * GET /api/contract-spend-status — read the contract wallet's on-chain
 * state for the dashboard panel.
 *
 * Reads the spend-wallet contract (contracts/spend-wallet/) through
 * the Concordium testnet node: the contract's paused flag, balance,
 * trusted verifier key, pending key rotation, and per-agent budgets
 * (total, per-transaction maximum, daily limit, spent, daily spent,
 * live reservations, revoked flag). The contract's view functions
 * return fixed little-endian layouts (see contracts/spend-wallet/
 * DESIGN.md and the layout constants below), so the read needs no
 * schema: the bytes are decoded directly.
 *
 * The contract address comes from the environment
 * (ROOTLINE_SPEND_WALLET_CONTRACT, `<index>,<subindex>`), set when
 * the contract is deployed. No contract configured answers 503
 * CONTRACT_NOT_CONFIGURED: the panel says the contract wallet is not
 * deployed yet. A node read failure answers 502, never a stale
 * state. Query `?agents=1703,1704` (decimal token ids) lists the
 * agents to report budgets for; without it, no budgets are returned.
 *
 * Read only: it never spends, never signs, never settles, and never
 * returns a secret.
 */
import { ConcordiumGRPCClient } from '@concordium/node-sdk';
import { GrpcWebFetchTransport } from '@protobuf-ts/grpcweb-transport';
import type { Buffer as SdkBuffer } from 'buffer/';
import { DEFAULT_GRPC_WEB_URL } from '../src/registry/client.js';
import { SPEND_WALLET_CONTRACT_ENV } from './contract-approve.js';

/** The contract name, as declared in the Rust contract: receive names are `spend-wallet.<entrypoint>`. */
export const SPEND_WALLET_CONTRACT_NAME = 'spend-wallet';
/** The agent registry the budgets are keyed by. */
export const SPEND_WALLET_REGISTRY_INDEX = 12802;
export const SPEND_WALLET_REGISTRY_SUBINDEX = 0;
/** Node read timeout: the gRPC-web transport hangs instead of failing on this VM, so a bare await would stall. */
export const CONTRACT_STATUS_TIMEOUT_MS = 10_000;

/** getStatus return layout: 97 bytes. */
export const GET_STATUS_LENGTH = 97;
/** getBudget return layout: 7 u64s + 1 revoked byte = 57 bytes. */
export const GET_BUDGET_LENGTH = 57;

function sdkBuffer(bytes: Buffer): SdkBuffer {
  return bytes as unknown as SdkBuffer;
}

function writeU64LE(out: Buffer, offset: number, value: bigint): void {
  out.writeBigUInt64LE(value, offset);
}

/** Parse a `<index>,<subindex>` contract address. Returns null when malformed. */
export function parseContractAddress(
  raw: string | undefined,
): { index: bigint; subindex: bigint } | null {
  if (!raw) return null;
  const match = /^(\d+),(\d+)$/.exec(raw.trim());
  if (!match) return null;
  return { index: BigInt(match[1]), subindex: BigInt(match[2]) };
}

/** Decode a getStatus return (97 bytes) into its fields. Throws when the length is wrong. */
export function decodeGetStatus(bytes: Buffer): {
  paused: boolean;
  balanceMicroCcd: bigint;
  verifierPublicKey: string;
  pendingVerifierPublicKey: string | null;
  pendingSinceUnixSeconds: bigint;
  keyRotationDelaySeconds: bigint;
  nextReservationId: bigint;
} {
  if (bytes.length !== GET_STATUS_LENGTH) {
    throw new Error(`getStatus must return ${GET_STATUS_LENGTH} bytes, got ${bytes.length}`);
  }
  const pendingKey = bytes.subarray(41, 73);
  const pendingSince = bytes.readBigUInt64LE(73);
  return {
    paused: bytes[0] === 1,
    balanceMicroCcd: bytes.readBigUInt64LE(1),
    verifierPublicKey: bytes.subarray(9, 41).toString('hex'),
    pendingVerifierPublicKey: pendingKey.equals(Buffer.alloc(32)) ? null : pendingKey.toString('hex'),
    pendingSinceUnixSeconds: pendingSince,
    keyRotationDelaySeconds: bytes.readBigUInt64LE(81),
    nextReservationId: bytes.readBigUInt64LE(89),
  };
}

/** Decode a getBudget return (57 bytes) into its fields. Throws when the length is wrong. */
export function decodeGetBudget(bytes: Buffer): {
  totalMicroCcd: bigint;
  perTxMaxMicroCcd: bigint;
  dailyLimitMicroCcd: bigint;
  spentMicroCcd: bigint;
  dailySpentMicroCcd: bigint;
  reservedMicroCcd: bigint;
  dayStartUnixSeconds: bigint;
  revoked: boolean;
} {
  if (bytes.length !== GET_BUDGET_LENGTH) {
    throw new Error(`getBudget must return ${GET_BUDGET_LENGTH} bytes, got ${bytes.length}`);
  }
  return {
    totalMicroCcd: bytes.readBigUInt64LE(0),
    perTxMaxMicroCcd: bytes.readBigUInt64LE(8),
    dailyLimitMicroCcd: bytes.readBigUInt64LE(16),
    spentMicroCcd: bytes.readBigUInt64LE(24),
    dailySpentMicroCcd: bytes.readBigUInt64LE(32),
    reservedMicroCcd: bytes.readBigUInt64LE(40),
    dayStartUnixSeconds: bytes.readBigUInt64LE(48),
    revoked: bytes[56] === 1,
  };
}

/** Encode the getBudget parameter: agent registry index, subindex, token id, all u64 little-endian. */
export function encodeGetBudgetParam(
  registryIndex: number,
  registrySubindex: number,
  tokenId: bigint,
): Buffer {
  const out = Buffer.alloc(24);
  writeU64LE(out, 0, BigInt(registryIndex));
  writeU64LE(out, 8, BigInt(registrySubindex));
  writeU64LE(out, 16, tokenId);
  return out;
}

/** Render a microCCD amount as a CCD string with up to 6 decimals. */
export function microCcdToCcdString(micro: bigint): string {
  const negative = micro < 0n;
  const abs = negative ? -micro : micro;
  const whole = abs / 1_000_000n;
  const frac = abs % 1_000_000n;
  const fracStr = frac.toString().padStart(6, '0').replace(/0+$/, '');
  return `${negative ? '-' : ''}${whole.toString()}${fracStr === '' ? '' : `.${fracStr}`}`;
}

export interface ContractSpendStatusDeps {
  /** Injectable environment for tests. Defaults to process.env. */
  env?: NodeJS.ProcessEnv;
  /** Injectable node invoker for tests. Defaults to the live testnet node. */
  invoke?: (method: string, parameter: Buffer) => Promise<Buffer>;
  grpcWebUrl?: string;
}

export function createContractSpendStatusHandler(deps: ContractSpendStatusDeps = {}) {
  const env = deps.env ?? process.env;
  const grpcWebUrl = deps.grpcWebUrl ?? process.env.CONCORDIUM_GRPC_WEB_URL ?? DEFAULT_GRPC_WEB_URL;
  const invoke =
    deps.invoke ??
    (async (method: string, parameter: Buffer): Promise<Buffer> => {
      const client = new ConcordiumGRPCClient(new GrpcWebFetchTransport({ baseUrl: grpcWebUrl }));
      const contract = parseContractAddress(env[SPEND_WALLET_CONTRACT_ENV]);
      if (!contract) throw new Error('spend wallet contract is not configured');
      const result = await client.invokeContract({
        contract: { index: contract.index, subindex: contract.subindex },
        method: `${SPEND_WALLET_CONTRACT_NAME}.${method}`,
        parameter: sdkBuffer(parameter),
        energy: 10000n,
      });
      if (result.tag !== 'success' || result.returnValue === undefined) {
        throw new Error(
          `${method} failed: ${result.tag === 'failure' ? JSON.stringify(result.reason) : 'no return value'}`,
        );
      }
      return Buffer.from(result.returnValue, 'hex');
    });
  const withTimeout = async <T>(promise: Promise<T>, label: string): Promise<T> => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        promise,
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(
            () => reject(new Error(`${label} timed out after ${CONTRACT_STATUS_TIMEOUT_MS}ms`)),
            CONTRACT_STATUS_TIMEOUT_MS,
          );
        }),
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  };
  return async (req: any, res: any) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'content-type');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    if (req.method !== 'GET') {
      res.status(405).json({
        error: 'METHOD_NOT_ALLOWED',
        explanation: 'Use GET for the contract spend status.',
      });
      return;
    }
    const contract = parseContractAddress(env[SPEND_WALLET_CONTRACT_ENV]);
    if (!contract) {
      res.status(503).json({
        error: 'CONTRACT_NOT_CONFIGURED',
        explanation:
          'The spend-wallet contract is not configured on this deployment, so no contract state can be read. The contract wallet is not deployed yet.',
      });
      return;
    }
    const rawAgents = req.query?.agents;
    const agentsParam = Array.isArray(rawAgents) ? rawAgents[0] : rawAgents;
    const tokenIds: bigint[] = [];
    if (typeof agentsParam === 'string' && agentsParam.trim() !== '') {
      for (const part of agentsParam.split(',')) {
        const trimmed = part.trim();
        if (!/^\d+$/.test(trimmed)) {
          res.status(400).json({
            error: 'INVALID_INPUT',
            explanation: 'The agents query parameter must be a comma-separated list of decimal token ids.',
          });
          return;
        }
        tokenIds.push(BigInt(trimmed));
      }
    }
    try {
      const statusBytes = await withTimeout(invoke('getStatus', Buffer.alloc(0)), 'getStatus');
      const status = decodeGetStatus(statusBytes);
      const budgets = [];
      for (const tokenId of tokenIds) {
        const budgetBytes = await withTimeout(
          invoke(
            'getBudget',
            encodeGetBudgetParam(SPEND_WALLET_REGISTRY_INDEX, SPEND_WALLET_REGISTRY_SUBINDEX, tokenId),
          ),
          `getBudget(${tokenId})`,
        );
        const budget = decodeGetBudget(budgetBytes);
        budgets.push({
          agent: `${SPEND_WALLET_REGISTRY_INDEX},${SPEND_WALLET_REGISTRY_SUBINDEX},${tokenId.toString()}`,
          tokenId: tokenId.toString(),
          totalCcd: microCcdToCcdString(budget.totalMicroCcd),
          perTxMaxCcd: microCcdToCcdString(budget.perTxMaxMicroCcd),
          dailyLimitCcd: microCcdToCcdString(budget.dailyLimitMicroCcd),
          spentCcd: microCcdToCcdString(budget.spentMicroCcd),
          dailySpentCcd: microCcdToCcdString(budget.dailySpentMicroCcd),
          reservedCcd: microCcdToCcdString(budget.reservedMicroCcd),
          remainingCcd: microCcdToCcdString(
            budget.totalMicroCcd - budget.spentMicroCcd - budget.reservedMicroCcd,
          ),
          dayStartUnixSeconds: budget.dayStartUnixSeconds.toString(),
          revoked: budget.revoked,
        });
      }
      res.status(200).json({
        service: 'rootline-contract-spend-status',
        status: 'ok',
        network: 'concordium-testnet',
        contract: {
          index: Number(contract.index),
          subindex: Number(contract.subindex),
        },
        paused: status.paused,
        balanceCcd: microCcdToCcdString(status.balanceMicroCcd),
        verifierPublicKey: status.verifierPublicKey,
        pendingVerifierPublicKey: status.pendingVerifierPublicKey,
        pendingSinceUnixSeconds: status.pendingSinceUnixSeconds.toString(),
        keyRotationDelaySeconds: status.keyRotationDelaySeconds.toString(),
        nextReservationId: status.nextReservationId.toString(),
        budgets,
      });
    } catch (error) {
      res.status(502).json({
        error: 'CONTRACT_STATUS_UNAVAILABLE',
        explanation: `The contract state could not be read: ${error instanceof Error ? error.message : String(error)}. No contract state is shown rather than a stale one.`,
      });
    }
  };
}

/** Default export: the live handler, reading the testnet node. */
export default createContractSpendStatusHandler();
