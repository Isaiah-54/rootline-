/**
 * Submit spend-wallet calls (reserve, settle, release) and read the
 * contract's budget state, over the Concordium testnet node.
 *
 * Used by api/contract-purchase.ts, the endpoint that settles one
 * merchant purchase through the contract wallet. The endpoint never
 * calls the node directly: it talks to a SpendWalletSubmitter, which
 * the tests replace with a stub and the live harness replaces with a
 * native-client submitter of the same shape.
 *
 * The default implementation is the gRPC-web client, the same transport
 * the registry client and the spend-status endpoint use on Vercel
 * (ConcordiumGRPCClient over GrpcWebFetchTransport). It mirrors
 * RegistryClient.sendUpdate exactly: build the header (next nonce from
 * the node, 10-minute expiry), sign with the facilitator key, send,
 * then poll the wallet proxy for finalisation instead of the SDK's
 * waitForTransactionFinalization, which is flaky from this network.
 * The proxy answer carries the outcome and the reject reason, so a
 * rejected call is reported with its reason instead of only a hash.
 *
 * Energy: every call is capped at 5,000 NRG by default. Measured usage
 * is 1,562 to 1,720 NRG for reserve and settle, so 5,000 is generous;
 * the cap matters because the node refuses a submission whose worst
 * case fee exceeds the sender balance, and the facilitator holds about
 * 119 CCD. A 10,000 cap would also pass today, but 5,000 leaves more
 * headroom and still covers every measured call twice over.
 *
 * The getBudget/getStatus wire layouts are the contract's fixed
 * little-endian layouts (contracts/spend-wallet/DESIGN.md). The same
 * layouts are decoded by api/contract-spend-status.ts for the dashboard;
 * the two copies must stay in step if the contract ever changes.
 */
import {
  AccountAddress,
  AccountTransactionType,
  CcdAmount,
  ConcordiumGRPCClient,
  TransactionExpiry,
  buildBasicAccountSigner,
  signTransaction,
} from '@concordium/node-sdk';
import type { AccountTransaction } from '@concordium/node-sdk';
import { GrpcWebFetchTransport } from '@protobuf-ts/grpcweb-transport';
import type { Buffer as SdkBuffer } from 'buffer/';
import { DEFAULT_GRPC_WEB_URL, DEFAULT_WALLET_PROXY_URL } from '../registry/client.js';
import { actionHash, authorisationBytes, type SpendAuthorisation } from './approval.js';

function sdkBuffer(bytes: Buffer): SdkBuffer {
  return bytes as unknown as SdkBuffer;
}

/** The spend-wallet contract name, as declared in the Rust contract. */
export const SPEND_WALLET_CONTRACT_NAME = 'spend-wallet';
/** The agent registry the budgets are keyed by. */
export const SPEND_WALLET_REGISTRY_INDEX = 12802;
export const SPEND_WALLET_REGISTRY_SUBINDEX = 0;
/** getStatus return layout: 97 bytes. getBudget return layout: 57 bytes. */
export const GET_STATUS_LENGTH = 97;
export const GET_BUDGET_LENGTH = 57;
/** Default max energy for a spend-wallet call. See the header note. */
export const SPEND_WALLET_MAX_ENERGY = 5000n;
/** Node call timeout: the gRPC-web transport hangs instead of failing, so a bare await would stall. */
export const SPEND_WALLET_NODE_TIMEOUT_MS = 10_000;
/** Finalisation poll: how long to wait for a submitted call, and how often to ask. */
export const SPEND_WALLET_FINALISATION_TIMEOUT_MS = 120_000;
export const SPEND_WALLET_FINALISATION_POLL_MS = 5_000;

/** One submitted contract call, finalised on chain. */
export interface SpendWalletCallResult {
  transactionHash: string;
  costMicroCcd: bigint;
}

/** A rejected contract call: finalised, but the contract refused it. */
export interface SpendWalletRejected {
  transactionHash: string;
  costMicroCcd: bigint;
  rejectReason: string;
}

/** The outcome of one submitted call: success, or a rejection with its reason. */
export type SpendWalletCallOutcome =
  | ({ ok: true } & SpendWalletCallResult)
  | ({ ok: false } & SpendWalletRejected);

/** The contract's budget state for one agent. All amounts in microCCD. */
export interface SpendWalletBudget {
  totalMicroCcd: bigint;
  perTxMaxMicroCcd: bigint;
  dailyLimitMicroCcd: bigint;
  spentMicroCcd: bigint;
  dailySpentMicroCcd: bigint;
  reservedMicroCcd: bigint;
  dayStartUnixSeconds: bigint;
  revoked: boolean;
}

/** The contract's global state, from getStatus. */
export interface SpendWalletStatus {
  paused: boolean;
  balanceMicroCcd: bigint;
  verifierPublicKey: string;
  pendingVerifierPublicKey: string | null;
  pendingSinceUnixSeconds: bigint;
  keyRotationDelaySeconds: bigint;
  nextReservationId: bigint;
}

/**
 * The submitter the purchase endpoint depends on. `updateContract`
 * sends one signed update call and waits for finalisation; `invokeContract`
 * reads one view function. Both throw on transport failure, so the
 * endpoint can fail closed; a contract rejection is an outcome, not a
 * throw, because the transaction finalised and cost a fee.
 */
export interface SpendWalletSubmitter {
  updateContract(input: {
    sender: string;
    signerKeyHex: string;
    contract: { index: bigint; subindex: bigint };
    receiveName: string;
    message: Buffer;
    amountMicroCcd?: bigint;
    maxEnergy?: bigint;
  }): Promise<SpendWalletCallOutcome>;
  invokeContract(input: {
    contract: { index: bigint; subindex: bigint };
    method: string;
    parameter: Buffer;
  }): Promise<Buffer>;
}

/** Encode a reserve parameter: 248-byte authorisation + 64-byte signature + 32-byte action hash. */
export function encodeReserveParam(
  authorisation: SpendAuthorisation,
  signatureHex: string,
): Buffer {
  const params = Buffer.alloc(344);
  authorisationBytes(authorisation).copy(params, 0);
  Buffer.from(signatureHex, 'hex').copy(params, 248);
  actionHash(authorisation.action).copy(params, 312);
  return params;
}

/** Encode a settle or release parameter: one u64 little-endian reservation id. */
export function encodeReservationIdParam(reservationId: bigint): Buffer {
  const params = Buffer.alloc(8);
  params.writeBigUInt64LE(reservationId, 0);
  return params;
}

/** Encode the getBudget parameter: agent registry index, subindex, token id, all u64 little-endian. */
export function encodeGetBudgetParam(
  registryIndex: number,
  registrySubindex: number,
  tokenId: bigint,
): Buffer {
  const out = Buffer.alloc(24);
  out.writeBigUInt64LE(BigInt(registryIndex), 0);
  out.writeBigUInt64LE(BigInt(registrySubindex), 8);
  out.writeBigUInt64LE(tokenId, 16);
  return out;
}

/** Decode a getStatus return (97 bytes). Throws when the length is wrong. */
export function decodeSpendWalletStatus(bytes: Buffer): SpendWalletStatus {
  if (bytes.length !== GET_STATUS_LENGTH) {
    throw new Error(`getStatus must return ${GET_STATUS_LENGTH} bytes, got ${bytes.length}`);
  }
  const pendingKey = bytes.subarray(41, 73);
  return {
    paused: bytes[0] === 1,
    balanceMicroCcd: bytes.readBigUInt64LE(1),
    verifierPublicKey: bytes.subarray(9, 41).toString('hex'),
    pendingVerifierPublicKey: pendingKey.equals(Buffer.alloc(32))
      ? null
      : pendingKey.toString('hex'),
    pendingSinceUnixSeconds: bytes.readBigUInt64LE(73),
    keyRotationDelaySeconds: bytes.readBigUInt64LE(81),
    nextReservationId: bytes.readBigUInt64LE(89),
  };
}

/** Decode a getBudget return (57 bytes). Throws when the length is wrong. */
export function decodeSpendWalletBudget(bytes: Buffer): SpendWalletBudget {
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

/** Read one agent's budget through a submitter. Throws on a transport failure. */
export async function readSpendWalletBudget(
  submitter: SpendWalletSubmitter,
  contract: { index: bigint; subindex: bigint },
  tokenNumber: bigint,
): Promise<SpendWalletBudget> {
  const bytes = await submitter.invokeContract({
    contract,
    method: 'getBudget',
    parameter: encodeGetBudgetParam(
      SPEND_WALLET_REGISTRY_INDEX,
      SPEND_WALLET_REGISTRY_SUBINDEX,
      tokenNumber,
    ),
  });
  return decodeSpendWalletBudget(bytes);
}

/** Read the contract's global state through a submitter. Throws on a transport failure. */
export async function readSpendWalletStatus(
  submitter: SpendWalletSubmitter,
  contract: { index: bigint; subindex: bigint },
): Promise<SpendWalletStatus> {
  const bytes = await submitter.invokeContract({
    contract,
    method: 'getStatus',
    parameter: Buffer.alloc(0),
  });
  return decodeSpendWalletStatus(bytes);
}

/**
 * Reserve one payment inside the contract. Reads getStatus first to
 * learn the reservation id the contract will assign (the next id),
 * then submits reserve. Returns the id on success so the caller can
 * settle it, and the rejection reason on failure.
 */
export async function reserveSpend(
  submitter: SpendWalletSubmitter,
  input: {
    sender: string;
    signerKeyHex: string;
    contract: { index: bigint; subindex: bigint };
    authorisation: SpendAuthorisation;
    signatureHex: string;
    /** Max energy for the reserve call. Defaults to the submitter default (5,000 NRG). */
    maxEnergy?: bigint;
  },
): Promise<
  | ({ ok: true; reservationId: bigint } & SpendWalletCallResult)
  | ({ ok: false } & SpendWalletRejected)
> {
  const status = await readSpendWalletStatus(submitter, input.contract);
  const outcome = await submitter.updateContract({
    sender: input.sender,
    signerKeyHex: input.signerKeyHex,
    contract: input.contract,
    receiveName: 'reserve',
    message: encodeReserveParam(input.authorisation, input.signatureHex),
    ...(input.maxEnergy !== undefined ? { maxEnergy: input.maxEnergy } : {}),
  });
  if (!outcome.ok) return outcome;
  return { ...outcome, reservationId: status.nextReservationId };
}

/** Settle one reservation inside the contract. */
export async function settleSpend(
  submitter: SpendWalletSubmitter,
  input: {
    sender: string;
    signerKeyHex: string;
    contract: { index: bigint; subindex: bigint };
    reservationId: bigint;
    /** Max energy for the settle call. Defaults to the submitter default (5,000 NRG). */
    maxEnergy?: bigint;
  },
): Promise<SpendWalletCallOutcome> {
  return submitter.updateContract({
    sender: input.sender,
    signerKeyHex: input.signerKeyHex,
    contract: input.contract,
    receiveName: 'settle',
    message: encodeReservationIdParam(input.reservationId),
    ...(input.maxEnergy !== undefined ? { maxEnergy: input.maxEnergy } : {}),
  });
}

/** Release one reservation inside the contract, freeing its budget. */
export async function releaseSpend(
  submitter: SpendWalletSubmitter,
  input: {
    sender: string;
    signerKeyHex: string;
    contract: { index: bigint; subindex: bigint };
    reservationId: bigint;
    /** Max energy for the release call. Defaults to the submitter default (5,000 NRG). */
    maxEnergy?: bigint;
  },
): Promise<SpendWalletCallOutcome> {
  return submitter.updateContract({
    sender: input.sender,
    signerKeyHex: input.signerKeyHex,
    contract: input.contract,
    receiveName: 'release',
    message: encodeReservationIdParam(input.reservationId),
    ...(input.maxEnergy !== undefined ? { maxEnergy: input.maxEnergy } : {}),
  });
}

/** Poll the wallet proxy until a transaction is finalised, then report its outcome. */
export async function pollSubmissionStatus(
  proxyUrl: string,
  transactionHash: string,
  timeoutMs = SPEND_WALLET_FINALISATION_TIMEOUT_MS,
): Promise<{ outcome: string; rejectReason?: string; costMicroCcd: bigint }> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const res = await fetch(`${proxyUrl}/v0/submissionStatus/${transactionHash}`);
    if (!res.ok) {
      throw new Error(`wallet proxy submissionStatus returned HTTP ${res.status}`);
    }
    const body = (await res.json()) as {
      status?: unknown;
      outcome?: unknown;
      rejectReason?: unknown;
      cost?: unknown;
    };
    if (body.status === 'finalized') {
      const cost =
        typeof body.cost === 'bigint'
          ? body.cost
          : typeof body.cost === 'number' || typeof body.cost === 'string'
            ? BigInt(body.cost)
            : 0n;
      return {
        outcome: typeof body.outcome === 'string' ? body.outcome : 'unknown',
        rejectReason:
          body.rejectReason === undefined || body.rejectReason === null
            ? undefined
            : typeof body.rejectReason === 'string'
              ? body.rejectReason
              : JSON.stringify(body.rejectReason).slice(0, 300),
        costMicroCcd: cost,
      };
    }
    if (Date.now() > deadline) {
      throw new Error(
        `transaction ${transactionHash} not finalised within ${timeoutMs}ms`,
      );
    }
    await new Promise((resolve) => setTimeout(resolve, SPEND_WALLET_FINALISATION_POLL_MS));
  }
}

/**
 * The gRPC-web submitter: the default for the purchase endpoint on
 * Vercel. Built lazily so a test that injects its own submitter never
 * opens a transport.
 */
export function createGrpcWebSpendWalletSubmitter(options: {
  grpcWebUrl?: string;
  walletProxyUrl?: string;
} = {}): SpendWalletSubmitter {
  const grpcWebUrl =
    options.grpcWebUrl ?? process.env.CONCORDIUM_GRPC_WEB_URL ?? DEFAULT_GRPC_WEB_URL;
  const walletProxyUrl =
    options.walletProxyUrl ?? process.env.CONCORDIUM_WALLET_PROXY_URL ?? DEFAULT_WALLET_PROXY_URL;
  let client: ConcordiumGRPCClient | null = null;
  const node = (): ConcordiumGRPCClient => {
    if (client === null) {
      client = new ConcordiumGRPCClient(new GrpcWebFetchTransport({ baseUrl: grpcWebUrl }));
    }
    return client;
  };
  const withTimeout = async <T>(promise: Promise<T>, ms: number, label: string): Promise<T> => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        promise,
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(
            () => reject(new Error(`${label} timed out after ${ms}ms (node ${grpcWebUrl} unreachable?)`)),
            ms,
          );
        }),
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  };

  return {
    async updateContract(input) {
      const nonce = (
        await withTimeout(
          node().getNextAccountNonce(new AccountAddress(input.sender)),
          SPEND_WALLET_NODE_TIMEOUT_MS,
          'getNextAccountNonce',
        )
      ).nonce;
      const transaction: AccountTransaction = {
        type: AccountTransactionType.Update,
        header: {
          sender: new AccountAddress(input.sender),
          nonce,
          expiry: new TransactionExpiry(new Date(Date.now() + 10 * 60 * 1000)),
        },
        payload: {
          amount: new CcdAmount(input.amountMicroCcd ?? 0n),
          address: { index: input.contract.index, subindex: input.contract.subindex },
          receiveName: `${SPEND_WALLET_CONTRACT_NAME}.${input.receiveName}`,
          message: sdkBuffer(input.message),
          maxContractExecutionEnergy: input.maxEnergy ?? SPEND_WALLET_MAX_ENERGY,
        },
      };
      const signature = await signTransaction(
        transaction,
        buildBasicAccountSigner(input.signerKeyHex),
      );
      let transactionHash: string;
      try {
        transactionHash = await withTimeout(
          node().sendAccountTransaction(transaction, signature),
          60_000,
          'sendAccountTransaction',
        );
      } catch (error) {
        throw new Error(
          `sendAccountTransaction failed (${grpcWebUrl}): ${error instanceof Error ? error.message : String(error)}. ` +
            'The signed transaction was not submitted; no CCD moved.',
        );
      }
      const finalised = await pollSubmissionStatus(walletProxyUrl, transactionHash);
      if (finalised.outcome === 'success') {
        return { ok: true, transactionHash, costMicroCcd: finalised.costMicroCcd };
      }
      return {
        ok: false,
        transactionHash,
        costMicroCcd: finalised.costMicroCcd,
        rejectReason: finalised.rejectReason ?? `outcome ${finalised.outcome}`,
      };
    },

    async invokeContract(input) {
      const result = await withTimeout(
        node().invokeContract({
          contract: { index: input.contract.index, subindex: input.contract.subindex },
          method: `${SPEND_WALLET_CONTRACT_NAME}.${input.method}`,
          parameter: sdkBuffer(input.parameter),
          energy: 10000n,
        }),
        SPEND_WALLET_NODE_TIMEOUT_MS,
        `invokeContract ${input.method}`,
      );
      if (result.tag !== 'success' || result.returnValue === undefined) {
        throw new Error(
          `${input.method} failed: ${result.tag === 'failure' ? JSON.stringify(result.reason) : 'no return value'}`,
        );
      }
      return Buffer.from(result.returnValue, 'hex');
    },
  };
}
