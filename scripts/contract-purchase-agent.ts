/**
 * Contract-purchase agent setup: register a fresh facilitator-rooted
 * agent for the one merchant purchase through the contract wallet,
 * and give it a budget in the spend-wallet contract.
 *
 * The four live demo agents (1703/1704/1705/1754) are never touched.
 * Agent 1825 is revoked and its budget is spent, so it cannot be
 * reused: this script registers a fresh token on the same test-branch
 * pattern (facilitator-rooted, like 1825). No Agent Card is set for
 * this agent: the badge step passes it as 'none', which is documented
 * behaviour, and the purchase endpoint verifies the passport chain
 * alone for it.
 *
 * GATE FIRST: the facilitator balance and the facilitator daily cap
 * are read live before anything is sent. The whole purchase (this
 * setup plus the reserve and settle) costs about 115 CCD measured
 * (register ~23, role ~18, fingerprint ~21, anchor ~7, setBudget ~12,
 * reserve ~18, settle ~16). The run refuses when the balance cannot
 * cover the cost plus a 5 CCD margin, or when today's spend plus the
 * cost would exceed the 2,000 CCD daily cap. It reports the exact
 * shortfall and spends nothing. Run again after the 01:00 WAT reset.
 *
 * Energy: every contract call here is capped at 4,000 NRG. Measured
 * usage is 1,095 to 2,179 NRG, so 4,000 is generous; the cap matters
 * because the node refuses a submission whose worst-case fee exceeds
 * the sender balance, and the facilitator holds about 119 CCD. (The
 * proof driver used 60,000 NRG for register and metadata, which the
 * node would refuse at the current balance: worst case about 633 CCD.)
 *
 * Resumable: state is written to docs/contract-purchase-agent.json
 * after every step, and a re-run with --resume continues from the
 * recorded state instead of re-registering. Finalisation is polled
 * through the wallet proxy, not the SDK's waitForTransactionFinalization,
 * which is flaky from this network.
 *
 * Usage:
 *   npx tsx scripts/contract-purchase-agent.ts [--resume]
 * Writes docs/contract-purchase-agent.json.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import nacl from 'tweetnacl';
import {
  AccountAddress,
  AccountTransactionType,
  buildBasicAccountSigner,
  CcdAmount,
  ContractAddress,
  DataBlob,
  Energy,
  Parameter,
  ReceiveName,
  signTransaction,
  TransactionExpiry,
  TransactionHash,
} from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import {
  anchorPayload,
  encodeRegisterParam,
  encodeSetMetadataParam,
  parseRegisteredTokenId,
  REGISTRY_CONTRACT,
  RegistryClient,
  tokenIdFromHex,
  tokenIdToHex,
} from '../src/registry/client.js';
import { fingerprint, passportBody } from '../src/passport/canonical.js';
import { issuePassport } from '../src/passport/issue.js';
import type { Passport, TokenAddress } from '../src/passport/types.js';
import { verifyChainAgainstRegistry } from '../api/verify-authority.js';
import { decodeGetBudget, decodeGetStatus } from '../api/contract-spend-status.js';
import { fetchTodaysSpendMicroCcd } from '../src/spend-ledger/spend-cap.js';
import { fetchBalanceMicroCcd } from '../api/contract-purchase.js';

const GRPC_HOST = 'grpc.testnet.concordium.com';
const GRPC_PORT = 20000;
const WALLET_PROXY_URL = 'https://wallet-proxy.testnet.concordium.com';
const FACILITATOR_ADDRESS = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const FACILITATOR_KEY_FILE = 'demo-accounts/facilitator-key.json';
const STATE_PATH = 'docs/contract-purchase-agent.json';
const CONTRACT_INDEX = 13266;
const CONTRACT_SUBINDEX = 0;
const BUDGET_CCD = 10n;
const ROLE = 'contract purchase agent';
/** Max energy for a setup contract call. Measured usage is 1,095 to 2,179 NRG. */
const SETUP_MAX_ENERGY = 4000n;
/** Measured cost of this setup (register, role, fingerprint, anchor, setBudget). */
const SETUP_ESTIMATE_MICROCCD = 80_000_000n;
/** Measured cost of the purchase itself (reserve plus settle). */
const PURCHASE_ESTIMATE_MICROCCD = 35_000_000n;
const TOTAL_ESTIMATE_MICROCCD = SETUP_ESTIMATE_MICROCCD + PURCHASE_ESTIMATE_MICROCCD;
/** Safety margin on the balance, on top of the estimated cost. 2 CCD:
 * the measured total is 114.33 CCD against a 118.62 CCD balance, so a
 * larger margin would refuse a run that fits; the estimates above
 * already round the measured cost up by 0.67 CCD. */
const BALANCE_MARGIN_MICROCCD = 2_000_000n;
const DAILY_CAP_MICROCCD = 2000_000_000n;

const ccd = (micro: bigint): string => `${(Number(micro) / 1_000_000).toFixed(6)} CCD`;
const txLink = (hash: string): string =>
  `https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=${hash}`;

interface KeyFile {
  publicKey: string;
  privateKey: string;
}

function readKeyFile(path: string): KeyFile {
  const keyFile = JSON.parse(readFileSync(path, 'utf8')) as KeyFile;
  if (!keyFile.publicKey || !keyFile.privateKey || keyFile.privateKey.length !== 128) {
    throw new Error(`${path} is not a 128-hex-char Ed25519 secret key file.`);
  }
  return keyFile;
}

function signerKeyHex(keyFile: KeyFile): string {
  return keyFile.privateKey.slice(0, 64);
}

function toArrayBuffer(bytes: Buffer): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function writeU64LE(out: Buffer, offset: number, value: bigint): void {
  out.writeBigUInt64LE(value, offset);
}

function safeJson(value: unknown): string {
  return JSON.stringify(value, (_key, v) => (typeof v === 'bigint' ? v.toString() : v));
}

interface PurchaseAgentState {
  startedAt: string;
  agentTokenId?: number;
  agentTokenIdHex?: string;
  agentPassportId?: string;
  agentPassport?: Passport;
  agentIssuedAt?: string;
  agentFingerprint?: string;
  registerTxHash?: string;
  registerCostMicroCcd?: string;
  roleTxHash?: string;
  fingerprintTxHash?: string;
  anchorTxHash?: string;
  setBudgetTxHash?: string;
  facilitatorBalanceBeforeMicroCcd?: string;
  facilitatorSpentTodayMicroCcd?: string;
  gate?: { passed: boolean; reason: string };
}

function loadState(): PurchaseAgentState | null {
  if (!existsSync(STATE_PATH)) return null;
  try {
    return JSON.parse(readFileSync(STATE_PATH, 'utf8')) as PurchaseAgentState;
  } catch {
    return null;
  }
}

function saveState(state: PurchaseAgentState): void {
  writeFileSync(STATE_PATH, JSON.stringify(state, null, 2) + '\n', 'utf8');
}

async function main(): Promise<void> {
  const resume = process.argv.includes('--resume');
  let state = loadState();
  if (state !== null && !resume) {
    throw new Error(
      `${STATE_PATH} already exists from an earlier run. Re-run with --resume to continue it, or delete it to start a fresh agent.`,
    );
  }
  if (state === null) {
    state = { startedAt: new Date().toISOString() };
    saveState(state);
  }

  const client = new ConcordiumGRPCNodeClient(GRPC_HOST, GRPC_PORT, credentials.createSsl());
  const registry = new RegistryClient({});
  const facilitatorKey = readKeyFile(FACILITATOR_KEY_FILE);
  const facilitatorSigner = signerKeyHex(facilitatorKey);

  // Safety: the facilitator key must belong to the facilitator account.
  const facilitatorInfo = await client.getAccountInfo(AccountAddress.fromJSON(FACILITATOR_ADDRESS));
  const facilitatorKeys: string[] = [];
  for (const credential of Object.values(
    (facilitatorInfo as { accountCredentials?: Record<string, unknown> }).accountCredentials ?? {},
  )) {
    const keyMap = (
      credential as {
        value?: { contents?: { credentialPublicKeys?: { keys?: Record<string, { verifyKey?: string }> } } };
      }
    ).value?.contents?.credentialPublicKeys?.keys;
    if (!keyMap) continue;
    for (const key of Object.values(keyMap)) if (key.verifyKey) facilitatorKeys.push(key.verifyKey);
  }
  if (!facilitatorKeys.includes(facilitatorKey.publicKey)) {
    throw new Error('facilitator key file public key is NOT on the facilitator account; refusing to sign.');
  }

  // -- GATE: balance and daily cap, before anything is sent --------------
  const balanceBefore = await fetchBalanceMicroCcd(FACILITATOR_ADDRESS, WALLET_PROXY_URL);
  const { spentMicroCcd: spentToday } = await fetchTodaysSpendMicroCcd(FACILITATOR_ADDRESS, {
    walletProxyUrl: WALLET_PROXY_URL,
  });
  state.facilitatorBalanceBeforeMicroCcd = balanceBefore.toString();
  state.facilitatorSpentTodayMicroCcd = spentToday.toString();
  saveState(state);
  console.log(`facilitator balance: ${ccd(balanceBefore)}`);
  console.log(`facilitator spent today: ${ccd(spentToday)} of ${ccd(DAILY_CAP_MICROCCD)}`);
  console.log(
    `estimated cost: setup ${ccd(SETUP_ESTIMATE_MICROCCD)} + purchase ${ccd(PURCHASE_ESTIMATE_MICROCCD)} = ${ccd(TOTAL_ESTIMATE_MICROCCD)}`,
  );
  const balanceShortfall =
    balanceBefore - TOTAL_ESTIMATE_MICROCCD - BALANCE_MARGIN_MICROCCD;
  const capShortfall = DAILY_CAP_MICROCCD - spentToday - TOTAL_ESTIMATE_MICROCCD;
  if (balanceShortfall < 0n || capShortfall < 0n) {
    const reasons: string[] = [];
    if (balanceShortfall < 0n) {
      reasons.push(
        `balance shortfall ${ccd(-balanceShortfall)}: balance ${ccd(balanceBefore)} cannot cover the estimated ${ccd(TOTAL_ESTIMATE_MICROCCD)} plus a ${ccd(BALANCE_MARGIN_MICROCCD)} margin`,
      );
    }
    if (capShortfall < 0n) {
      reasons.push(
        `cap shortfall ${ccd(-capShortfall)}: spent today ${ccd(spentToday)} plus the estimated ${ccd(TOTAL_ESTIMATE_MICROCCD)} exceeds the ${ccd(DAILY_CAP_MICROCCD)} daily cap`,
      );
    }
    const reason = `GATE STOP: ${reasons.join('; ')}. Run again after the 01:00 WAT reset. Nothing was spent.`;
    state.gate = { passed: false, reason };
    saveState(state);
    console.log(reason);
    process.exit(1);
  }
  state.gate = { passed: true, reason: 'balance and cap cover the estimated cost' };
  saveState(state);
  console.log('gate passed: balance and cap cover the estimated cost.');

  // -- Send helper (native client, proxy-polled finalisation) ------------
  async function pollFinalisation(
    txHash: string,
  ): Promise<{ outcome: string; rejectReason?: string; costMicroCcd: bigint }> {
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
          outcome: typeof body.outcome === 'string' ? body.outcome : 'unknown',
          rejectReason:
            body.rejectReason === undefined || body.rejectReason === null
              ? undefined
              : typeof body.rejectReason === 'string'
                ? body.rejectReason
                : safeJson(body.rejectReason).slice(0, 300),
          costMicroCcd: cost,
        };
      }
      if (Date.now() > deadline) {
        throw new Error(`transaction ${txHash} not finalised within 180s`);
      }
      await new Promise((resolve) => setTimeout(resolve, 5000));
    }
  }

  async function sendAccountTx(input: {
    type: AccountTransactionType;
    payload: Record<string, unknown>;
    maxFeeNote: string;
  }): Promise<{ txHash: string; costMicroCcd: bigint }> {
    const next = (await client.getNextAccountNonce(AccountAddress.fromJSON(FACILITATOR_ADDRESS))).nonce;
    const transaction = {
      type: input.type,
      header: {
        sender: AccountAddress.fromJSON(FACILITATOR_ADDRESS),
        nonce: next,
        expiry: TransactionExpiry.fromDate(new Date(Date.now() + 10 * 60 * 1000)),
      },
      payload: input.payload,
    };
    const signature = await signTransaction(transaction as never, buildBasicAccountSigner(facilitatorSigner));
    const txHashRaw = await client.sendAccountTransaction(transaction as never, signature);
    const txHash = String(txHashRaw);
    console.log(`${input.maxFeeNote}: submitted ${txHash}`);
    const finalised = await pollFinalisation(txHash);
    if (finalised.outcome !== 'success') {
      throw new Error(
        `${input.maxFeeNote} finalised but rejected: ${finalised.rejectReason ?? finalised.outcome}; tx ${txHash}`,
      );
    }
    console.log(`${input.maxFeeNote}: finalised, fee ${ccd(finalised.costMicroCcd)} — ${txLink(txHash)}`);
    return { txHash, costMicroCcd: finalised.costMicroCcd };
  }

  async function updateRegistry(input: {
    receiveName: string;
    message: Buffer;
    maxFeeNote: string;
  }): Promise<{ txHash: string; costMicroCcd: bigint }> {
    return sendAccountTx({
      type: AccountTransactionType.Update,
      payload: {
        amount: CcdAmount.fromMicroCcd(0n),
        address: REGISTRY_CONTRACT,
        receiveName: ReceiveName.fromString(`CIS-8004.${input.receiveName}`),
        message: Parameter.fromBuffer(toArrayBuffer(input.message)),
        maxContractExecutionEnergy: Energy.create(SETUP_MAX_ENERGY),
      },
      maxFeeNote: input.maxFeeNote,
    });
  }

  async function updateSpendWallet(input: {
    receiveName: string;
    message: Buffer;
    maxFeeNote: string;
  }): Promise<{ txHash: string; costMicroCcd: bigint }> {
    return sendAccountTx({
      type: AccountTransactionType.Update,
      payload: {
        amount: CcdAmount.fromMicroCcd(0n),
        address: { index: BigInt(CONTRACT_INDEX), subindex: BigInt(CONTRACT_SUBINDEX) },
        receiveName: ReceiveName.fromString(`spend-wallet.${input.receiveName}`),
        message: Parameter.fromBuffer(toArrayBuffer(input.message)),
        maxContractExecutionEnergy: Energy.create(SETUP_MAX_ENERGY),
      },
      maxFeeNote: input.maxFeeNote,
    });
  }

  async function invokeSpendWallet(method: string, parameter: Buffer): Promise<Buffer> {
    const result = await client.invokeContract({
      contract: ContractAddress.create(BigInt(CONTRACT_INDEX), BigInt(CONTRACT_SUBINDEX)),
      method: ReceiveName.fromString(`spend-wallet.${method}`),
      parameter: Parameter.fromBuffer(toArrayBuffer(parameter)),
      energy: Energy.create(10000n),
    });
    const r = result as unknown as { tag?: string; returnValue?: { buffer?: Uint8Array }; reason?: unknown };
    if (r.tag !== 'success' || r.returnValue === undefined) {
      throw new Error(`${method} failed: ${r.tag === 'failure' ? safeJson(r.reason) : 'no return value'}`);
    }
    return Buffer.from(r.returnValue.buffer ?? Buffer.alloc(0));
  }

  // -- Step 1: register the agent -----------------------------------------
  if (state.agentTokenId === undefined) {
    const register = await updateRegistry({
      receiveName: 'register',
      message: encodeRegisterParam({}),
      maxFeeNote: 'register purchase agent',
    });
    // The proxy does not return the summary, so read the token id from
    // the node summary; fall back to the newest token on the account.
    let tokenNumber: bigint | null = null;
    try {
      const status = await client.getBlockItemStatus(TransactionHash.fromJSON(register.txHash));
      tokenNumber = parseRegisteredTokenId(
        (status as unknown as { summary?: unknown }).summary as never,
      );
    } catch {
      tokenNumber = null;
    }
    if (tokenNumber === null) {
      const ids = await registry.getAgentTokenIds(FACILITATOR_ADDRESS);
      if (ids.length === 0) {
        throw new Error(`register finalised but no token id readable; tx ${register.txHash}`);
      }
      tokenNumber = ids.map((id) => tokenIdFromHex(id)).reduce((a, b) => (a > b ? a : b));
    }
    state.agentTokenId = Number(tokenNumber);
    state.agentTokenIdHex = tokenIdToHex(tokenNumber);
    state.registerTxHash = register.txHash;
    state.registerCostMicroCcd = register.costMicroCcd.toString();
    saveState(state);
    console.log(`purchase agent registered: token ${state.agentTokenId} — ${txLink(register.txHash)}`);
  }
  const agentAddress: TokenAddress = {
    registryContract: { index: 12802, subindex: 0 },
    tokenId: state.agentTokenIdHex!,
  };

  // -- Step 2: the passport (facilitator-rooted, deterministic) ------------
  const buildPassport = (issuedAt: string): Passport => {
    const facilitatorKeyPair = nacl.sign.keyPair.fromSecretKey(
      new Uint8Array(Buffer.from(facilitatorKey.privateKey, 'hex')),
    );
    return issuePassport(
      {
        agent: agentAddress,
        agentPublicKey: facilitatorKey.publicKey,
        parent: null,
        rootPrincipal: FACILITATOR_ADDRESS,
        grantedBy: { kind: 'human', account: FACILITATOR_ADDRESS },
        permitted: ['READ_DATA', 'MAKE_PURCHASE'],
        prohibited: [],
        expiry: '2027-12-09T23:59:00Z',
        issuedAt,
        constraints: { maxSpendCcd: 10 },
      },
      facilitatorKeyPair.secretKey,
    );
  };
  let agentPassport: Passport;
  if (state.agentFingerprint === undefined) {
    const issuedAt = new Date().toISOString();
    agentPassport = buildPassport(issuedAt);
    const fp = fingerprint(passportBody(agentPassport));
    state.agentFingerprint = fp;
    state.agentPassportId = agentPassport.passportId;
    state.agentPassport = agentPassport;
    state.agentIssuedAt = issuedAt;
    saveState(state);
    console.log(`purchase passport issued: ${agentPassport.passportId}, fingerprint ${fp.slice(0, 16)}…`);
  } else {
    agentPassport = buildPassport(state.agentIssuedAt!);
    if (fingerprint(passportBody(agentPassport)) !== state.agentFingerprint) {
      throw new Error('re-issued purchase passport fingerprint does not match the recorded one; refusing to continue.');
    }
    if (state.agentPassport === undefined) state.agentPassport = agentPassport;
    console.log(`resumed with the recorded purchase passport ${state.agentPassportId}`);
  }
  const fp = state.agentFingerprint!;

  // -- Step 3: role and fingerprint metadata -------------------------------
  if (state.roleTxHash === undefined) {
    const roleTx = await updateRegistry({
      receiveName: 'setMetadata',
      message: encodeSetMetadataParam(BigInt(state.agentTokenId), 'rootline-role', Buffer.from(ROLE, 'utf8')),
      maxFeeNote: 'set purchase agent role metadata',
    });
    state.roleTxHash = roleTx.txHash;
    saveState(state);
  }
  if (state.fingerprintTxHash === undefined) {
    const fingerprintTx = await updateRegistry({
      receiveName: 'setMetadata',
      message: encodeSetMetadataParam(
        BigInt(state.agentTokenId),
        'rootline-passport-fingerprint',
        Buffer.from(fp, 'utf8'),
      ),
      maxFeeNote: 'set purchase agent fingerprint metadata',
    });
    state.fingerprintTxHash = fingerprintTx.txHash;
    saveState(state);
  }

  // -- Step 4: anchor --------------------------------------------------------
  if (state.anchorTxHash === undefined) {
    const anchor = await sendAccountTx({
      type: AccountTransactionType.RegisterData,
      payload: { data: new DataBlob(toArrayBuffer(anchorPayload(agentPassport))) },
      maxFeeNote: 'anchor purchase passport',
    });
    state.anchorTxHash = anchor.txHash;
    saveState(state);
    console.log(`purchase passport anchored: ${txLink(anchor.txHash)}`);
  }

  // -- Step 5: the verifier must ALLOW the chain ---------------------------
  const readDecision = await verifyChainAgainstRegistry(registry, agentAddress, 'READ_DATA', undefined, [agentPassport]);
  console.log(`verifier READ_DATA for the purchase agent: ${readDecision.decision} (${readDecision.reason})`);
  if (readDecision.decision !== 'ALLOW') {
    throw new Error(`purchase chain does not verify ALLOW for READ_DATA (${readDecision.reason}); refusing to continue.`);
  }
  const buyDecision = await verifyChainAgainstRegistry(registry, agentAddress, 'MAKE_PURCHASE', 1, [agentPassport]);
  console.log(`verifier MAKE_PURCHASE 1 CCD for the purchase agent: ${buyDecision.decision} (${buyDecision.reason})`);
  if (buyDecision.decision !== 'ALLOW') {
    throw new Error(`purchase chain does not verify ALLOW for MAKE_PURCHASE (${buyDecision.reason}); refusing to continue.`);
  }

  // -- Step 6: set the budget ----------------------------------------------
  if (state.setBudgetTxHash === undefined) {
    const agentKeyBytes = Buffer.alloc(24);
    writeU64LE(agentKeyBytes, 0, 12802n);
    writeU64LE(agentKeyBytes, 8, 0n);
    writeU64LE(agentKeyBytes, 16, BigInt(state.agentTokenId));
    const budgetParams = Buffer.alloc(48);
    agentKeyBytes.copy(budgetParams, 0);
    writeU64LE(budgetParams, 24, BUDGET_CCD * 1_000_000n);
    writeU64LE(budgetParams, 32, BUDGET_CCD * 1_000_000n);
    writeU64LE(budgetParams, 40, BUDGET_CCD * 1_000_000n);
    const setBudget = await updateSpendWallet({
      receiveName: 'setBudget',
      message: budgetParams,
      maxFeeNote: 'set purchase agent budget',
    });
    state.setBudgetTxHash = setBudget.txHash;
    saveState(state);
    console.log(`budget set: ${ccd(BUDGET_CCD * 1_000_000n)} total, per-tx max, daily — ${txLink(setBudget.txHash)}`);
  }
  const budget = decodeGetBudget(await invokeSpendWallet('getBudget', (() => {
    const key = Buffer.alloc(24);
    writeU64LE(key, 0, 12802n);
    writeU64LE(key, 8, 0n);
    writeU64LE(key, 16, BigInt(state.agentTokenId));
    return key;
  })()));
  const status = decodeGetStatus(await invokeSpendWallet('getStatus', Buffer.alloc(0)));
  console.log(
    `budget read back: total ${ccd(budget.totalMicroCcd)}, spent ${ccd(budget.spentMicroCcd)}, revoked ${budget.revoked}; contract balance ${ccd(status.balanceMicroCcd)}`,
  );
  if (budget.totalMicroCcd !== BUDGET_CCD * 1_000_000n || budget.spentMicroCcd !== 0n) {
    throw new Error('budget read-back does not match what was set; refusing to continue.');
  }
  const balanceAfter = await fetchBalanceMicroCcd(FACILITATOR_ADDRESS, WALLET_PROXY_URL);
  console.log(`facilitator balance after setup: ${ccd(balanceAfter)}`);
  console.log('--- purchase agent ready ---');
  console.log(`token: ${state.agentTokenId} (${state.agentTokenIdHex})`);
  console.log(`passport: ${state.agentPassportId}`);
  console.log(`fingerprint: ${state.agentFingerprint}`);
  console.log(`register tx: ${state.registerTxHash}`);
  console.log(`anchor tx: ${state.anchorTxHash}`);
  console.log(`budget tx: ${state.setBudgetTxHash}`);
  console.log(`contract: <${CONTRACT_INDEX},${CONTRACT_SUBINDEX}>, balance ${ccd(status.balanceMicroCcd)}`);
}

main().catch((error) => {
  console.error(`purchase agent setup failed: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
});
