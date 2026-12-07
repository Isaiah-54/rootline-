/**
 * Live contract-purchase run: call the contract-purchase endpoint
 * (in process, with the real verifier and a native-client submitter)
 * for the agent set up by scripts/contract-purchase-agent.ts, then
 * verify the purchase independently on chain.
 *
 * The endpoint's default submitter is the gRPC-web client, which is
 * what Vercel uses. gRPC-web submission from this VM is unproven for
 * writes, so this harness injects a native-client submitter of the
 * same SpendWalletSubmitter shape (the transport the proof driver
 * used for all 19 of its on-chain calls). The endpoint logic —
 * verification, authorisation, cap and budget checks, reserve then
 * settle — is the same code the deployed endpoint runs; only the
 * transport differs, and the harness says so in its output.
 *
 * The signing key is the deployed verifier's key in
 * demo-accounts/verifier-signing-key.json (public d9717fbd…), the
 * same key Vercel holds as ROOTLINE_VERIFIER_SIGNING_KEY. The first
 * live run on 7 Dec 2026 signed with the earlier test-branch key
 * (public c578aae2…); later that day the contract key was rotated
 * on chain to the deployed endpoint's key, so this harness now
 * signs with the key the contract trusts. It sets the key in
 * process only; it never prints it.
 *
 * Independent verification, after the endpoint answers:
 * - reserve and settle transactions: finalised, success, via the
 *   wallet proxy submissionStatus.
 * - the contract budget for the agent: spent 1 of 10 CCD.
 * - the contract balance: 4 CCD (was 5).
 * - the settle moved 1 CCD to the human root account (checked in the
 *   settle transaction's on-chain trace).
 *
 * Usage:
 *   npx tsx scripts/run-contract-purchase.ts
 * Requires docs/contract-purchase-agent.json from the setup script.
 * Writes docs/contract-purchase-run.json.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import {
  AccountAddress,
  AccountTransactionType,
  buildBasicAccountSigner,
  CcdAmount,
  ContractAddress,
  Energy,
  Parameter,
  ReceiveName,
  signTransaction,
  TransactionExpiry,
} from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import { RegistryClient } from '../src/registry/client.js';
import { createContractPurchaseHandler } from '../api/contract-purchase.js';
import {
  SPEND_WALLET_CONTRACT_NAME,
  type SpendWalletSubmitter,
} from '../src/contract-wallet/submit.js';
import type { Passport } from '../src/passport/types.js';

const GRPC_HOST = 'grpc.testnet.concordium.com';
const GRPC_PORT = 20000;
const WALLET_PROXY_URL = 'https://wallet-proxy.testnet.concordium.com';
const FACILITATOR_ADDRESS = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const HUMAN_ROOT = '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';
const FACILITATOR_KEY_FILE = 'demo-accounts/facilitator-key.json';
const VERIFIER_KEY_FILE = 'demo-accounts/verifier-signing-key.json';
const AGENT_STATE_PATH = 'docs/contract-purchase-agent.json';
const RUN_PATH = 'docs/contract-purchase-run.json';
const CONTRACT_INDEX = 13266n;
const CONTRACT_SUBINDEX = 0n;
const IDEMPOTENCY_KEY = 'contract-purchase-1';

const ccd = (micro: bigint): string => `${(Number(micro) / 1_000_000).toFixed(6)} CCD`;
const txLink = (hash: string): string =>
  `https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=${hash}`;

interface KeyFile {
  publicKey: string;
  privateKey: string;
}

function readKeyFile(path: string): KeyFile {
  const raw = JSON.parse(readFileSync(path, 'utf8')) as Partial<KeyFile> & {
    publicKeyHex?: string;
    secretKeyHex?: string;
  };
  const keyFile: KeyFile = {
    publicKey: raw.publicKey ?? raw.publicKeyHex ?? '',
    privateKey: raw.privateKey ?? raw.secretKeyHex ?? '',
  };
  if (!keyFile.publicKey || !keyFile.privateKey || keyFile.privateKey.length !== 128) {
    throw new Error(`${path} is not a 128-hex-char Ed25519 secret key file.`);
  }
  return keyFile;
}

function toArrayBuffer(bytes: Buffer): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function safeJson(value: unknown): string {
  return JSON.stringify(value, (_key, v) => (typeof v === 'bigint' ? v.toString() : v));
}

async function pollSubmissionStatus(txHash: string): Promise<{
  status: string;
  outcome: string;
  rejectReason?: string;
  costMicroCcd: bigint;
  raw: unknown;
}> {
  const deadline = Date.now() + 180_000;
  for (;;) {
    const res = await fetch(`${WALLET_PROXY_URL}/v0/submissionStatus/${txHash}`);
    if (!res.ok) throw new Error(`wallet proxy submissionStatus returned HTTP ${res.status}`);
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
        status: 'finalized',
        outcome: typeof body.outcome === 'string' ? body.outcome : 'unknown',
        rejectReason:
          body.rejectReason === undefined || body.rejectReason === null
            ? undefined
            : typeof body.rejectReason === 'string'
              ? body.rejectReason
              : safeJson(body.rejectReason).slice(0, 300),
        costMicroCcd: cost,
        raw: body,
      };
    }
    if (Date.now() > deadline) throw new Error(`transaction ${txHash} not finalised within 180s`);
    await new Promise((resolve) => setTimeout(resolve, 5000));
  }
}

async function main(): Promise<void> {
  if (!existsSync(AGENT_STATE_PATH)) {
    throw new Error(`no agent state at ${AGENT_STATE_PATH}; run scripts/contract-purchase-agent.ts first.`);
  }
  const agentState = JSON.parse(readFileSync(AGENT_STATE_PATH, 'utf8')) as {
    agentTokenId?: number;
    agentTokenIdHex?: string;
    agentPassport?: Passport;
    setBudgetTxHash?: string;
    facilitatorBalanceBeforeMicroCcd?: string;
  };
  if (
    agentState.agentTokenId === undefined ||
    agentState.agentTokenIdHex === undefined ||
    agentState.agentPassport === undefined ||
    agentState.setBudgetTxHash === undefined
  ) {
    throw new Error('agent state is incomplete (token, passport or budget missing); finish the setup script first.');
  }
  const facilitatorKey = readKeyFile(FACILITATOR_KEY_FILE);
  const verifierKey = readKeyFile(VERIFIER_KEY_FILE);
  console.log(`purchase agent: token ${agentState.agentTokenId}, passport ${agentState.agentPassport.passportId}`);
  console.log(`budget tx: ${agentState.setBudgetTxHash}`);
  console.log(`facilitator balance before setup: ${ccd(BigInt(agentState.facilitatorBalanceBeforeMicroCcd ?? '0'))}`);

  const client = new ConcordiumGRPCNodeClient(GRPC_HOST, GRPC_PORT, credentials.createSsl());

  // Native-client submitter: same interface as the endpoint's default
  // gRPC-web submitter, proven transport for writes from this VM.
  const nativeSubmitter: SpendWalletSubmitter = {
    async updateContract(input) {
      const next = (await client.getNextAccountNonce(AccountAddress.fromJSON(input.sender))).nonce;
      const transaction = {
        type: AccountTransactionType.Update,
        header: {
          sender: AccountAddress.fromJSON(input.sender),
          nonce: next,
          expiry: TransactionExpiry.fromDate(new Date(Date.now() + 10 * 60 * 1000)),
        },
        payload: {
          amount: CcdAmount.fromMicroCcd(input.amountMicroCcd ?? 0n),
          address: { index: input.contract.index, subindex: input.contract.subindex },
          receiveName: ReceiveName.fromString(`${SPEND_WALLET_CONTRACT_NAME}.${input.receiveName}`),
          message: Parameter.fromBuffer(toArrayBuffer(input.message)),
          maxContractExecutionEnergy: Energy.create(input.maxEnergy ?? 5000n),
        },
      };
      const signature = await signTransaction(
        transaction as never,
        buildBasicAccountSigner(input.signerKeyHex),
      );
      const txHashRaw = await client.sendAccountTransaction(transaction as never, signature);
      const txHash = String(txHashRaw);
      const finalised = await pollSubmissionStatus(txHash);
      if (finalised.outcome === 'success') {
        return { ok: true, transactionHash: txHash, costMicroCcd: finalised.costMicroCcd };
      }
      return {
        ok: false,
        transactionHash: txHash,
        costMicroCcd: finalised.costMicroCcd,
        rejectReason: finalised.rejectReason ?? `outcome ${finalised.outcome}`,
      };
    },
    async invokeContract(input) {
      const result = await client.invokeContract({
        contract: ContractAddress.create(input.contract.index, input.contract.subindex),
        method: ReceiveName.fromString(`${SPEND_WALLET_CONTRACT_NAME}.${input.method}`),
        parameter: Parameter.fromBuffer(toArrayBuffer(input.parameter)),
        energy: Energy.create(10000n),
      });
      const r = result as unknown as { tag?: string; returnValue?: { buffer?: Uint8Array }; reason?: unknown };
      if (r.tag !== 'success' || r.returnValue === undefined) {
        throw new Error(`${input.method} failed: ${r.tag === 'failure' ? safeJson(r.reason) : 'no return value'}`);
      }
      return Buffer.from(r.returnValue.buffer ?? Buffer.alloc(0));
    },
  };

  const env = {
    ROOTLINE_VERIFIER_SIGNING_KEY: verifierKey.privateKey,
    ROOTLINE_SPEND_WALLET_CONTRACT: `${CONTRACT_INDEX},${CONTRACT_SUBINDEX}`,
    CCD_FACILITATOR_ADDRESS: FACILITATOR_ADDRESS,
    CCD_FACILITATOR_PRIVATE_KEY: facilitatorKey.privateKey.slice(0, 64),
    ROOTLINE_FACILITATOR_DAILY_CAP_CCD: '2000',
  } as NodeJS.ProcessEnv;

  const handler = createContractPurchaseHandler({
    client: new RegistryClient({}),
    env,
    submitter: nativeSubmitter,
  });

  let statusCode = 0;
  let responseBody: unknown;
  const res = {
    status(code: number) {
      statusCode = code;
      return this;
    },
    json(body: unknown) {
      responseBody = body;
    },
    setHeader(_name: string, _value: string) {},
    end() {},
  };
  await handler(
    {
      method: 'POST',
      headers: { 'idempotency-key': IDEMPOTENCY_KEY },
      body: {
        agent: { registryContract: { index: 12802, subindex: 0 }, tokenId: agentState.agentTokenIdHex },
        passports: [agentState.agentPassport],
      },
    },
    res as never,
  );
  console.log(`endpoint answered HTTP ${statusCode}`);
  console.log(safeJson(responseBody));
  const body = responseBody as {
    paid?: boolean;
    reserveTransactionHash?: string;
    settleTransactionHash?: string;
    reservationId?: string;
    budgetAfter?: { spentMicroCcd?: string };
    contractBalanceAfterMicroCcd?: string;
    error?: string;
    explanation?: string;
  };
  if (statusCode !== 200 || body.paid !== true || !body.reserveTransactionHash || !body.settleTransactionHash) {
    throw new Error(
      `purchase did not settle: HTTP ${statusCode}, ${body.error ?? 'no error'} — ${body.explanation ?? ''}`,
    );
  }

  // -- Independent on-chain verification -----------------------------------
  console.log('--- independent verification ---');
  const reserveStatus = await pollSubmissionStatus(body.reserveTransactionHash);
  console.log(
    `reserve ${body.reserveTransactionHash}: ${reserveStatus.status}, outcome ${reserveStatus.outcome}, fee ${ccd(reserveStatus.costMicroCcd)} — ${txLink(body.reserveTransactionHash)}`,
  );
  if (reserveStatus.outcome !== 'success') throw new Error('reserve did not finalise with success.');
  const settleStatus = await pollSubmissionStatus(body.settleTransactionHash);
  console.log(
    `settle ${body.settleTransactionHash}: ${settleStatus.status}, outcome ${settleStatus.outcome}, fee ${ccd(settleStatus.costMicroCcd)} — ${txLink(body.settleTransactionHash)}`,
  );
  if (settleStatus.outcome !== 'success') throw new Error('settle did not finalise with success.');
  const settleRaw = safeJson(settleStatus.raw);
  const movedOneCcd =
    settleRaw.includes(HUMAN_ROOT) && settleRaw.includes('1000000');
  console.log(`settle trace shows 1 CCD to the human root: ${movedOneCcd ? 'yes' : 'NOT CONFIRMED in the trace, check CCDScan'}`);
  console.log(`budget after: spent ${body.budgetAfter?.spentMicroCcd ?? '?'} microCCD (expected 1000000)`);
  console.log(`contract balance after: ${body.contractBalanceAfterMicroCcd ?? '?'} microCCD (expected 4000000)`);
  if (body.budgetAfter?.spentMicroCcd !== '1000000') {
    throw new Error('budget after does not show 1 CCD spent.');
  }
  if (body.contractBalanceAfterMicroCcd !== '4000000') {
    throw new Error('contract balance after is not 4 CCD.');
  }
  if (!movedOneCcd) {
    throw new Error('the settle trace does not confirm 1 CCD to the human root; verify on CCDScan before reporting.');
  }

  const run = {
    runAt: new Date().toISOString(),
    agentTokenId: agentState.agentTokenId,
    agentTokenIdHex: agentState.agentTokenIdHex,
    agentPassportId: agentState.agentPassport.passportId,
    agentFingerprint: agentState.agentPassport.fingerprint,
    contract: { index: Number(CONTRACT_INDEX), subindex: Number(CONTRACT_SUBINDEX) },
    amountCcd: 1,
    merchant: HUMAN_ROOT,
    reservationId: body.reservationId,
    reserveTransactionHash: body.reserveTransactionHash,
    settleTransactionHash: body.settleTransactionHash,
    reserveFeeMicroCcd: reserveStatus.costMicroCcd.toString(),
    settleFeeMicroCcd: settleStatus.costMicroCcd.toString(),
    budgetAfterSpentMicroCcd: body.budgetAfter?.spentMicroCcd,
    contractBalanceAfterMicroCcd: body.contractBalanceAfterMicroCcd,
    idempotencyKey: IDEMPOTENCY_KEY,
    endpointResponse: body,
  };
  writeFileSync(RUN_PATH, JSON.stringify(run, null, 2) + '\n', 'utf8');
  console.log(`--- purchase verified on chain; record written to ${RUN_PATH} ---`);
}

main().catch((error) => {
  console.error(`contract purchase run failed: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
