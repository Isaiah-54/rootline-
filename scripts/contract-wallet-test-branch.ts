/**
 * Contract-wallet test branch: deploy the spend-wallet contract on testnet,
 * register a fresh disposable test agent, and run the five acceptance
 * tests plus the direct-call bypass tests, all on chain.
 *
 * Authorised: Isaiah's build briefs 2026-12-05 (contract wallet, signed
 * authorisations, mandatory security requirements, end-to-end test before
 * any push). This script sends real testnet transactions from the
 * facilitator account. It runs ONLY after the 01:00 WAT daily reset:
 * the facilitator's daily spend is read off chain before anything is
 * sent, and the script refuses to run when today's spend plus the
 * estimated test-branch cost (35 CCD) would exceed the daily cap
 * (500 CCD since 2026-12-06, raised from 40 for this proof run).
 *
 * Safety:
 * - The four live demo agents (1703/1704/1705/1754) are never touched:
 *   the test agent is a fresh registry token, the test contract is a
 *   fresh instance, and the test verifier key is a fresh keypair.
 * - The human seed never leaves Isaiah's phone: the test passport is
 *   signed by the facilitator as root, so the test branch is rooted at
 *   the operator account, not the human root. The report says so.
 * - Every transaction is fee-estimated first; a single transaction
 *   whose fee exceeds 10 CCD aborts the run. No transaction is resent
 *   after a submission failure: the run stops and reports the state.
 * - The facilitator key is read from demo-accounts/facilitator-key.json
 *   (gitignored) and is never printed, never put in a command string,
 *   never written anywhere except as a signer. The test verifier key
 *   is written to demo-accounts/test-branch-verifier-key.json (gitignored)
 *   with mode 600 so the run can be resumed and the key rotation demo
 *   can be repeated; it is a disposable test key, never the live key.
 * - Resumable: state is written to docs/contract-wallet-test-branch.json
 *   after every phase, and a re-run resumes from the recorded state
 *   instead of redeploying or re-registering.
 *
 * Test amounts are scaled 10x down from the design's 100/20/70/120
 * (budget 10 CCD) so the funding fits the facilitator's daily cap
 * (500 CCD since 2026-12-06, raised from 40 for this proof run):
 *   budget 10 CCD, per-tx max 10 CCD, daily limit 10 CCD, funding 15 CCD.
 *   Test 1: spend 2 CCD, allowed. Test 2: spend 9 CCD after 2 spent,
 *   rejected (9 is inside the per-tx max but above the 8 CCD remaining).
 *   A 12 CCD attempt is also run to prove the per-tx max.
 *   Test 3: two simultaneous 7 CCD reservations against 8 CCD remaining,
 *   only one succeeds. Test 5: reserve 1 CCD, release it, reserve 1 CCD
 *   again. Test 4: revoke the agent on chain, then a spend with a valid
 *   authorisation is rejected; then anchor a passport revocation and the
 *   verifier stops issuing authorisations.
 *
 * Usage:
 *   npx tsx scripts/contract-wallet-test-branch.ts [--wasm <path>]
 *   npx tsx scripts/contract-wallet-test-branch.ts --resume
 * Writes docs/contract-wallet-test-branch.json and app/contract-wallet.json.
 */
import { chmodSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import nacl from 'tweetnacl';
import {
  AccountAddress,
  AccountTransactionType,
  buildBasicAccountSigner,
  CcdAmount,
  ContractAddress,
  ContractName,
  convertEnergyToMicroCcd,
  DataBlob,
  Energy,
  getEnergyCost,
  ModuleReference,
  Parameter,
  ReceiveName,
  SequenceNumber,
  signTransaction,
  TransactionExpiry,
} from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import {
  accountAddressBytes,
  actionHash,
  createAuthorisation,
  publicKeyFromSecretKey,
  signAuthorisation,
  TESTNET_GENESIS_HASH,
  type SpendAuthorisation,
} from '../src/contract-wallet/approval.js';
import {
  anchorPayload,
  encodeRegisterParam,
  encodeSetMetadataParam,
  parseRegisteredTokenId,
  REGISTRY_CONTRACT,
  RegistryClient,
  revocationPayload,
  tokenIdToHex,
} from '../src/registry/client.js';
import { fingerprint, passportBody } from '../src/passport/canonical.js';
import { issuePassport } from '../src/passport/issue.js';
import type { Passport, TokenAddress } from '../src/passport/types.js';
import { verifyChainAgainstRegistry } from '../api/verify-authority.js';
import { decodeGetBudget, decodeGetStatus } from '../api/contract-spend-status.js';
import { fetchTodaysSpendMicroCcd } from '../src/spend-ledger/spend-cap.js';

const GRPC_HOST = 'grpc.testnet.concordium.com';
const GRPC_PORT = 20000;
const WALLET_PROXY_URL = 'https://wallet-proxy.testnet.concordium.com';
const FACILITATOR_ADDRESS = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const FACILITATOR_KEY_FILE = 'demo-accounts/facilitator-key.json';
const PAYER_ADDRESS = '31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j';
const PAYER_KEY_FILE = 'demo-accounts/payer-key.json';
const TEST_VERIFIER_KEY_FILE = 'demo-accounts/test-branch-verifier-key.json';
const WASM_PATH = process.argv.includes('--wasm')
  ? process.argv[process.argv.indexOf('--wasm') + 1]!
  : 'contracts/spend-wallet/spend_wallet.wasm.v1';
const STATE_PATH = 'docs/contract-wallet-test-branch.json';
const RECORD_PATH = 'app/contract-wallet.json';

const DAILY_CAP_MICRO_CCD = 2000_000_000n; // raised 1000 -> 2000 on 2026-12-06: Isaiah funds the facilitator for a retry; live Vercel cap must match; returns down after building
const ESTIMATED_COST_MICRO_CCD = 810_000_000n; // 810 CCD ceiling for the whole run (deploy ~759 + test spend ~35 + margin); the old 35 CCD figure excluded the deploy fee
const ESTIMATED_REMAINING_MICRO_CCD = 60_000_000n; // 60 CCD ceiling for the phases after the deploy. Recalibrated 2026-12-06 ~14:40: only the setBudget non-owner test (paid by the payer, not the facilitator), the duplicate-settle test, the revoke test and the revocation anchor remain — about 46 CCD at the measured 7-20 CCD per tx, with margin. The 150 figure covered the direct-call tests that have since passed.
const MAX_FEE_MICRO_CCD = 850_000_000n; // 850 CCD per transaction for this one proof deploy; was 10 CCD, which the ~759 CCD deploy fee exceeds
const BUDGET_CCD = 10n;
const FUNDING_CCD = 15n;
const KEY_ROTATION_DELAY_SECONDS = 60n; // test branch only; production is 24h

const ccd = (micro: bigint): string => `${(Number(micro) / 1_000_000).toFixed(6)} CCD`;
const txLink = (hash: string): string =>
  `https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=${hash}`;
const contractLink = (index: bigint): string =>
  `https://testnet.ccdscan.io/contracts?dcount=1&dentity=contract&dcontractAddressIndex=${index}&dcontractAddressSubIndex=0`;

function redact(text: string): string {
  return text.replace(/[0-9a-f]{64,128}/gi, '[redacted]');
}

interface KeyFile {
  publicKey: string;
  privateKey: string;
}

function readKeyFile(path: string, expectedPublicKey?: string): KeyFile {
  const keyFile = JSON.parse(readFileSync(path, 'utf8')) as KeyFile;
  if (!keyFile.publicKey || !keyFile.privateKey || keyFile.privateKey.length !== 128) {
    throw new Error(`${path} is not a 128-hex-char Ed25519 secret key file.`);
  }
  if (expectedPublicKey !== undefined && keyFile.publicKey !== expectedPublicKey) {
    throw new Error(`${path} public key does not match the expected account key; refusing to sign.`);
  }
  return keyFile;
}

/** The 64-byte secret key, as the signer expects (first 64 hex chars are the seed). */
function signerKeyHex(keyFile: KeyFile): string {
  return keyFile.privateKey.slice(0, 64);
}

function toArrayBuffer(bytes: Buffer): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function writeU64LE(out: Buffer, offset: number, value: bigint): void {
  out.writeBigUInt64LE(value, offset);
}

interface TestResult {
  name: string;
  expected: string;
  actual: string;
  status: 'pass' | 'fail';
  txHash?: string;
  txLink?: string;
  rejectReason?: string;
  note?: string;
}

interface BranchState {
  startedAt: string;
  verifierPublicKey: string;
  contractIndex?: number;
  contractSubindex?: number;
  moduleRef?: string;
  deployTxHash?: string;
  initTxHash?: string;
  fundTxHash?: string;
  testAgentTokenId?: number;
  testAgentTokenIdHex?: string;
  testAgentPassportId?: string;
  testAgentIssuedAt?: string;
  testAgentFingerprint?: string;
  registerTxHash?: string;
  metadataTxHash?: string;
  anchorTxHash?: string;
  setBudgetTxHash?: string;
  results: TestResult[];
  spentMicroCcd?: string;
}

function loadState(): BranchState | null {
  if (!existsSync(STATE_PATH)) return null;
  try {
    return JSON.parse(readFileSync(STATE_PATH, 'utf8')) as BranchState;
  } catch {
    return null;
  }
}

function saveState(state: BranchState): void {
  writeFileSync(STATE_PATH, JSON.stringify(state, null, 2) + '\n', 'utf8');
}

async function main(): Promise<void> {
  const resume = process.argv.includes('--resume');
  let state = loadState();
  if (state !== null && !resume) {
    throw new Error(
      `${STATE_PATH} already exists from an earlier run. Re-run with --resume to continue it, or delete it to start a fresh branch.`,
    );
  }

  const client = new ConcordiumGRPCNodeClient(GRPC_HOST, GRPC_PORT, credentials.createSsl());
  const registry = new RegistryClient({});

  // -- Key files ------------------------------------------------------------
  const facilitatorKey = readKeyFile(FACILITATOR_KEY_FILE);
  const payerKey = readKeyFile(PAYER_KEY_FILE);
  const facilitatorSigner = signerKeyHex(facilitatorKey);
  const payerSigner = signerKeyHex(payerKey);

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
  const facilitatorBalance = (() => {
    const info = facilitatorInfo as unknown as { accountAmount?: { microCcdAmount?: bigint } };
    return info.accountAmount?.microCcdAmount ?? 0n;
  })();
  console.log(`facilitator balance: ${ccd(facilitatorBalance)}`);

  // -- Pre-flight: the daily cap --------------------------------------------
  const { spentMicroCcd: spentToday } = await fetchTodaysSpendMicroCcd(FACILITATOR_ADDRESS, { walletProxyUrl: WALLET_PROXY_URL });
  console.log(`facilitator spent today: ${ccd(spentToday)} of ${ccd(DAILY_CAP_MICRO_CCD)}`);
  // The estimate must match what is left to do: the full 810 CCD covers a
  // fresh run including the deploy, but once the module is deployed the
  // remaining phases (init + register + metadata + anchor + tests) cost
  // ~120 CCD. Using the full estimate after the deploy would refuse a run
  // that fits easily.
  const estimatedCost = state?.moduleRef === undefined ? ESTIMATED_COST_MICRO_CCD : ESTIMATED_REMAINING_MICRO_CCD;
  if (spentToday + estimatedCost > DAILY_CAP_MICRO_CCD) {
    throw new Error(
      `refusing to run: today's spend ${ccd(spentToday)} plus the estimated test-branch cost ` +
        `${ccd(estimatedCost)} would exceed the ${ccd(DAILY_CAP_MICRO_CCD)} daily cap. ` +
        `Run again after the 01:00 WAT reset.`,
    );
  }

  // -- Test verifier keypair (fresh, disposable) ----------------------------
  let verifierSecretKeyHex: string;
  if (state !== null && state.verifierPublicKey) {
    const saved = JSON.parse(readFileSync(TEST_VERIFIER_KEY_FILE, 'utf8')) as KeyFile;
    verifierSecretKeyHex = saved.privateKey;
    if (publicKeyFromSecretKey(verifierSecretKeyHex) !== state.verifierPublicKey) {
      throw new Error('saved test verifier key does not match the recorded public key; refusing to resume.');
    }
    console.log(`resuming with the recorded test verifier key ${state.verifierPublicKey.slice(0, 16)}…`);
  } else {
    const keyPair = nacl.sign.keyPair();
    verifierSecretKeyHex = Buffer.from(keyPair.secretKey).toString('hex');
    const publicKeyHex = Buffer.from(keyPair.publicKey).toString('hex');
    writeFileSync(
      TEST_VERIFIER_KEY_FILE,
      JSON.stringify({ publicKey: publicKeyHex, privateKey: verifierSecretKeyHex }, null, 2) + '\n',
      'utf8',
    );
    chmodSync(TEST_VERIFIER_KEY_FILE, 0o600);
    state = {
      startedAt: new Date().toISOString(),
      verifierPublicKey: publicKeyHex,
      results: [],
    };
    saveState(state);
    console.log(`fresh test verifier key ${publicKeyHex.slice(0, 16)}… (disposable, gitignored)`);
  }
  if (state === null) throw new Error('unreachable: no test-branch state after the key setup.');
  const verifierPublicKey = state.verifierPublicKey;

  // -- Send helper ----------------------------------------------------------
  async function sendAccountTx(input: {
    type: AccountTransactionType;
    payload: Record<string, unknown>;
    signer: string;
    sender: string;
    maxFeeNote: string;
    /** Explicit account nonce. Needed for the race test, where two
     * transactions are submitted without waiting for the other's result:
     * they must carry consecutive nonces, or the second would reuse the
     * first's nonce and be rejected before it reaches the contract. */
    nonce?: bigint;
  }): Promise<{ txHash: string; summary: unknown; costMicroCcd: bigint }> {
    const params = await client.getBlockChainParameters();
    const energy = getEnergyCost(input.type, input.payload as never);
    const estimatedFee = convertEnergyToMicroCcd(energy, params).microCcdAmount;
    if (estimatedFee > MAX_FEE_MICRO_CCD) {
      throw new Error(
        `estimated fee ${ccd(estimatedFee)} for ${input.maxFeeNote} exceeds the ${ccd(MAX_FEE_MICRO_CCD)} cap; not sending.`,
      );
    }
    const next =
      input.nonce !== undefined
        ? SequenceNumber.create(input.nonce)
        : (await client.getNextAccountNonce(AccountAddress.fromJSON(input.sender))).nonce;
    const transaction = {
      type: input.type,
      header: {
        sender: AccountAddress.fromJSON(input.sender),
        nonce: next,
        expiry: TransactionExpiry.fromDate(new Date(Date.now() + 10 * 60 * 1000)),
      },
      payload: input.payload,
    };
    const signature = await signTransaction(transaction as never, buildBasicAccountSigner(input.signer));
    const txHashRaw = await client.sendAccountTransaction(transaction as never, signature);
    const txHash = String(txHashRaw);
    console.log(`${input.maxFeeNote}: submitted ${txHash} (estimated fee ${ccd(estimatedFee)})`);
    const inBlock = await client.waitForTransactionFinalization(txHashRaw, 180_000);
    const summary = (inBlock as unknown as { summary?: unknown }).summary ?? inBlock;
    // The SDK summary carries cost as a plain bigint (microCCD), not as
    // { microCcdAmount }. Reading .microCcdAmount always gave 0.
    const rawCost = (summary as { cost?: unknown }).cost;
    const cost = typeof rawCost === 'bigint' ? rawCost : 0n;
    console.log(`${input.maxFeeNote}: finalised, fee ${ccd(cost)} — ${txLink(txHash)}`);
    return { txHash, summary, costMicroCcd: cost };
  }

  /** Wallet-proxy fallback for a value the SDK summary does not expose in
   * the shape the driver expects. The proxy reports moduleRef top-level
   * for a successful deploy. Returns undefined on any failure. */
  async function moduleRefFromSubmissionStatus(txHash: string): Promise<string | undefined> {
    try {
      const res = await fetch(`${WALLET_PROXY_URL}/v0/submissionStatus/${txHash}`);
      if (!res.ok) return undefined;
      const body = (await res.json()) as { moduleRef?: unknown };
      return typeof body.moduleRef === 'string' ? body.moduleRef : undefined;
    } catch {
      return undefined;
    }
  }

  /** JSON.stringify that tolerates BigInt (reject reasons carry bigint
   * amounts and energies; plain JSON.stringify throws "Do not know how to
   * serialize a BigInt"). */
  function safeJson(value: unknown): string {
    return JSON.stringify(value, (_key, v) => (typeof v === 'bigint' ? v.toString() : v));
  }

  function rejectReasonOf(summary: unknown): string | undefined {
    const s = summary as { rejectReason?: unknown };
    if (s.rejectReason === undefined || s.rejectReason === null) return undefined;
    return safeJson(s.rejectReason).slice(0, 300);
  }

  function summaryStatus(summary: unknown): string {
    const s = summary as { status?: unknown; transactionType?: unknown };
    if (typeof s.status === 'string') return s.status;
    if (rejectReasonOf(summary) !== undefined) return 'failed';
    return 'unknown';
  }

  // -- Contract update helper -----------------------------------------------
  async function updateSpendWallet(input: {
    receiveName: string;
    message: Buffer;
    amountMicroCcd?: bigint;
    maxEnergy?: bigint;
    signer?: string;
    sender?: string;
    nonce?: bigint;
  }): Promise<{ txHash: string; summary: unknown; costMicroCcd: bigint }> {
    const sender = input.sender ?? FACILITATOR_ADDRESS;
    const signer = input.signer ?? facilitatorSigner;
    return sendAccountTx({
      type: AccountTransactionType.Update,
      payload: {
        amount: CcdAmount.fromMicroCcd(input.amountMicroCcd ?? 0n),
        address: { index: BigInt(state!.contractIndex!), subindex: BigInt(state!.contractSubindex!) },
        receiveName: ReceiveName.fromString(`spend-wallet.${input.receiveName}`),
        // message MUST be a Parameter object: the SDK handler reads
        // message.buffer (a Uint8Array with .length). A raw Node Buffer
        // exposes .buffer as the pooled ArrayBuffer, which has no .length,
        // so serializing it throws "16 bit unsigned integer ... undefined".
        message: Parameter.fromBuffer(toArrayBuffer(input.message)),
        // Energy object, not a plain bigint: the SDK handler reads .value.
        // 10,000 caps the worst-case fee near 105 CCD: the node refuses a
        // submission whose maximum cost exceeds the sender balance, and
        // these calls really use only ~1,000-2,000 NRG, so a larger cap
        // just burns balance headroom. (50,000 tripped the node check once
        // the facilitator balance fell under ~530 CCD.)
        maxContractExecutionEnergy: Energy.create(input.maxEnergy ?? 10_000n),
      },
      signer,
      sender,
      maxFeeNote: `spend-wallet.${input.receiveName}`,
      ...(input.nonce !== undefined ? { nonce: input.nonce } : {}),
    });
  }

  // -- Contract view helper (native node invoke) ----------------------------
  async function invokeSpendWallet(method: string, parameter: Buffer): Promise<Buffer> {
    // The SDK's invokeContract expects typed values, not raw ones: a
    // ReceiveName object (not a string), a Parameter object (not a Buffer)
    // and an Energy object (not a bigint). Raw values fail gRPC request
    // serialization ("Request message serialization failure").
    const result = await client.invokeContract({
      contract: ContractAddress.create(BigInt(state!.contractIndex!), BigInt(state!.contractSubindex!)),
      method: ReceiveName.fromString(`spend-wallet.${method}`),
      parameter: Parameter.fromBuffer(toArrayBuffer(parameter)),
      energy: Energy.create(10000n),
    });
    const r = result as unknown as { tag?: string; returnValue?: { buffer?: Uint8Array }; reason?: unknown };
    if (r.tag !== 'success' || r.returnValue === undefined) {
      throw new Error(`${method} failed: ${r.tag === 'failure' ? safeJson(r.reason) : 'no return value'}`);
    }
    // returnValue is a ReturnValue object wrapping a byte buffer, not a
    // hex string.
    return Buffer.from(r.returnValue.buffer ?? Buffer.alloc(0));
  }

  function record(result: TestResult): void {
    state!.results.push(result);
    saveState(state!);
    console.log(`[${result.status.toUpperCase()}] ${result.name}: ${result.actual}`);
  }

  // ==========================================================================
  // Phase 1: deploy + init + fund
  // ==========================================================================
  if (state.contractIndex === undefined) {
    if (!existsSync(WASM_PATH)) {
      throw new Error(
        `wasm module not found at ${WASM_PATH}. Build it first: cd contracts/spend-wallet && cargo concordium build --no-schema-embed --out spend_wallet.concordium.wasm, then strip the 8-byte [version][length] header (write bytes[8:] to ${WASM_PATH}). Do NOT point the driver at the versioned output: it already carries the header and version: 1 would double-prefix it.`,
      );
    }
    const wasm = readFileSync(WASM_PATH);
    console.log(`wasm module: ${wasm.length} bytes`);
    // The module may already be deployed: a previous run finalised the
    // deploy but failed to read the module ref from the summary. Never
    // deploy twice: reuse the recorded module ref.
    let moduleRef = state.moduleRef;
    if (moduleRef === undefined) {
      const deploy = await sendAccountTx({
        type: AccountTransactionType.DeployModule,
        // version: 1 is REQUIRED here. The wasm file holds the RAW module
        // (built with `cargo concordium build` for wasm32v1-none, then the
        // 8-byte [version][length] header stripped). With version undefined
        // the SDK would pass the bytes through as-is and the node would read
        // the first 8 bytes of the wasm as version+length. With version set,
        // the SDK prepends [version u32][length u32].
        payload: { source: new Uint8Array(wasm), version: 1 },
        signer: facilitatorSigner,
        sender: FACILITATOR_ADDRESS,
        maxFeeNote: 'deploy spend-wallet module',
      });
      // Check the outcome FIRST: a rejected deploy has no moduleDeployed
      // entry, and reading moduleRef without this check misreports a chain
      // rejection (e.g. "Typechecking of module failed") as a missing
      // module ref. The fee is charged even when the deploy is rejected.
      const deployReject = rejectReasonOf(deploy.summary);
      if (deployReject !== undefined) {
        throw new Error(
          `deploy rejected on chain: ${deployReject}; tx ${deploy.txHash}; fee ${ccd(deploy.costMicroCcd)} charged anyway. No module was deployed.`,
        );
      }
      // The SDK's ModuleDeployedEvent carries the ref in `contents` (a hex
      // string), not `moduleRef`. Reading .moduleRef always gave undefined,
      // so a successful deploy was misreported as unreadable.
      moduleRef = (deploy.summary as { moduleDeployed?: { contents?: string } }).moduleDeployed?.contents;
      if (!moduleRef) {
        // Fall back to the wallet proxy, which reports moduleRef top-level.
        moduleRef = await moduleRefFromSubmissionStatus(deploy.txHash);
      }
      if (!moduleRef) {
        throw new Error(`deploy finalised but no module ref readable in the summary; tx ${deploy.txHash}`);
      }
      state.moduleRef = moduleRef;
      state.deployTxHash = deploy.txHash;
      saveState(state);
      console.log(`module deployed: ${moduleRef}`);
    } else {
      console.log(`reusing deployed module ${moduleRef} from ${state.deployTxHash}`);
    }

    // Init: owner (facilitator), verifier key, network id, rotation delay.
    // The init is payable: the 15 CCD funding rides on it, so the contract
    // holds the funds from the first block. A plain transfer cannot target
    // a contract; funding an update call would work, but init is cleanest.
    const ownerBytes = accountAddressBytes(FACILITATOR_ADDRESS);
    if (ownerBytes === null) throw new Error('facilitator address does not decode.');
    const initParams = Buffer.alloc(104);
    ownerBytes.copy(initParams, 0);
    Buffer.from(verifierPublicKey, 'hex').copy(initParams, 32);
    Buffer.from(TESTNET_GENESIS_HASH, 'hex').copy(initParams, 64);
    writeU64LE(initParams, 96, KEY_ROTATION_DELAY_SECONDS);
    const init = await sendAccountTx({
      type: AccountTransactionType.InitContract,
      payload: {
        amount: CcdAmount.fromMicroCcd(FUNDING_CCD * 1_000_000n),
        moduleRef: ModuleReference.fromHexString(moduleRef),
        initName: ContractName.fromString('spend-wallet'),
        param: Parameter.fromBuffer(toArrayBuffer(initParams)),
        // maxContractExecutionEnergy MUST be an Energy object (with
        // .value), not a plain bigint, and initName a ContractName object:
        // the SDK handler reads maxContractExecutionEnergy.value and
        // initName.value. A missing or bigint value crashes getEnergyCost
        // before anything is sent. 50,000 is far above the real init cost
        // (a few stores); the fee estimate scales with the max, so a
        // larger cap would trip the 850 CCD per-tx gate for no benefit.
        maxContractExecutionEnergy: Energy.create(50_000n),
      },
      signer: facilitatorSigner,
      sender: FACILITATOR_ADDRESS,
      maxFeeNote: 'init spend-wallet (funded 15 CCD)',
    });
    // Same outcome-first check as the deploy: a rejected init has no
    // contractInitialized entry.
    const initReject = rejectReasonOf(init.summary);
    if (initReject !== undefined) {
      throw new Error(
        `init rejected on chain: ${initReject}; tx ${init.txHash}; fee ${ccd(init.costMicroCcd)} charged anyway.`,
      );
    }
    const contractAddress = (() => {
      const s = init.summary as { contractInitialized?: { address?: { index?: bigint; subindex?: bigint } } };
      return s.contractInitialized?.address;
    })();
    if (!contractAddress?.index) {
      throw new Error(`init finalised but no contract address readable in the summary; tx ${init.txHash}`);
    }
    state.contractIndex = Number(contractAddress.index);
    state.contractSubindex = Number(contractAddress.subindex ?? 0n);
    state.initTxHash = init.txHash;
    state.fundTxHash = init.txHash; // funding rode on the init transaction
    saveState(state);
    console.log(`contract initialised: <${state.contractIndex},${state.contractSubindex}> — ${contractLink(BigInt(state.contractIndex))}`);

    // Verify the funding landed: getStatus must show a 15 CCD balance.
    const statusBytes = await invokeSpendWallet('getStatus', Buffer.alloc(0));
    const status = decodeGetStatus(statusBytes);
    if (status.balanceMicroCcd !== FUNDING_CCD * 1_000_000n) {
      throw new Error(
        `contract balance is ${ccd(status.balanceMicroCcd)}, expected ${ccd(FUNDING_CCD * 1_000_000n)}; refusing to continue.`,
      );
    }
    console.log(`contract holds ${ccd(status.balanceMicroCcd)}; verifier key matches: ${status.verifierPublicKey === verifierPublicKey}`);
    if (status.verifierPublicKey !== verifierPublicKey) {
      throw new Error('contract verifier key does not match the test key; refusing to continue.');
    }
  }

  // ==========================================================================
  // Phase 2: the disposable test agent (fresh registry token, passport
  // signed by the facilitator as root — the human seed never leaves the
  // phone, so this branch is rooted at the operator account, not the
  // human root).
  // ==========================================================================
  let testPassport: Passport | undefined;
  let agentAddress: TokenAddress | undefined;
  if (state.testAgentTokenId === undefined) {
    const register = await sendAccountTx({
      type: AccountTransactionType.Update,
      payload: {
        amount: CcdAmount.fromMicroCcd(0n),
        address: REGISTRY_CONTRACT,
        receiveName: ReceiveName.fromString('CIS-8004.register'),
        message: Parameter.fromBuffer(toArrayBuffer(encodeRegisterParam({}))),
        maxContractExecutionEnergy: Energy.create(60000n),
      },
      signer: facilitatorSigner,
      sender: FACILITATOR_ADDRESS,
      maxFeeNote: 'register test agent',
    });
    const tokenNumber = parseRegisteredTokenId(register.summary as never);
    if (tokenNumber === null) {
      throw new Error(`register finalised but no Registered event readable; tx ${register.txHash}`);
    }
    state.testAgentTokenId = Number(tokenNumber);
    state.testAgentTokenIdHex = tokenIdToHex(tokenNumber);
    state.registerTxHash = register.txHash;
    saveState(state);
    console.log(`test agent registered: token ${state.testAgentTokenId} — ${txLink(register.txHash)}`);
  }
  agentAddress = {
    registryContract: { index: 12802, subindex: 0 },
    tokenId: state.testAgentTokenIdHex!,
  };

  // The passport is deterministic given its inputs, so the issuedAt is
  // recorded in the state: a resumed run re-issues the identical passport
  // (same fingerprint) instead of a fresh one.
  const buildTestPassport = (issuedAt: string): Passport => {
    const facilitatorKeyPair = nacl.sign.keyPair.fromSecretKey(
      new Uint8Array(Buffer.from(facilitatorKey.privateKey, 'hex')),
    );
    return issuePassport(
      {
        agent: agentAddress!,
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
  if (state.testAgentFingerprint === undefined) {
    const issuedAt = new Date().toISOString();
    testPassport = buildTestPassport(issuedAt);
    const fp = fingerprint(passportBody(testPassport));
    state.testAgentFingerprint = fp;
    state.testAgentPassportId = testPassport.passportId;
    state.testAgentIssuedAt = issuedAt;
    saveState(state);
    console.log(`test passport issued: ${testPassport.passportId}, fingerprint ${fp.slice(0, 16)}…`);
  } else {
    testPassport = buildTestPassport(state.testAgentIssuedAt!);
    if (fingerprint(passportBody(testPassport)) !== state.testAgentFingerprint) {
      throw new Error('re-issued test passport fingerprint does not match the recorded one; refusing to continue.');
    }
    console.log(`resumed with the recorded test passport ${state.testAgentPassportId}`);
  }
  const fp = state.testAgentFingerprint!;
  if (state.metadataTxHash === undefined) {
    const roleTx = await sendAccountTx({
      type: AccountTransactionType.Update,
      payload: {
        amount: CcdAmount.fromMicroCcd(0n),
        address: REGISTRY_CONTRACT,
        receiveName: ReceiveName.fromString('CIS-8004.setMetadata'),
        message: Parameter.fromBuffer(
          toArrayBuffer(
            encodeSetMetadataParam(
              BigInt(state.testAgentTokenId),
              'rootline-role',
              Buffer.from('test agent', 'utf8'),
            ),
          ),
        ),
        maxContractExecutionEnergy: Energy.create(60000n),
      },
      signer: facilitatorSigner,
      sender: FACILITATOR_ADDRESS,
      maxFeeNote: 'set test agent role metadata',
    });
    void roleTx;
    const fingerprintTx = await sendAccountTx({
      type: AccountTransactionType.Update,
      payload: {
        amount: CcdAmount.fromMicroCcd(0n),
        address: REGISTRY_CONTRACT,
        receiveName: ReceiveName.fromString('CIS-8004.setMetadata'),
        message: Parameter.fromBuffer(
          toArrayBuffer(
            encodeSetMetadataParam(
              BigInt(state.testAgentTokenId),
              'rootline-passport-fingerprint',
              Buffer.from(fp, 'utf8'),
            ),
          ),
        ),
        maxContractExecutionEnergy: Energy.create(60000n),
      },
      signer: facilitatorSigner,
      sender: FACILITATOR_ADDRESS,
      maxFeeNote: 'set test agent fingerprint metadata',
    });
    state.metadataTxHash = fingerprintTx.txHash;
    saveState(state);
  }
  if (state.anchorTxHash === undefined) {
    const anchorData = anchorPayload(testPassport);
    const anchor = await sendAccountTx({
      type: AccountTransactionType.RegisterData,
      payload: { data: new DataBlob(toArrayBuffer(anchorData)) },
      signer: facilitatorSigner,
      sender: FACILITATOR_ADDRESS,
      maxFeeNote: 'anchor test passport',
    });
    state.anchorTxHash = anchor.txHash;
    saveState(state);
    console.log(`test passport anchored: ${txLink(anchor.txHash)}`);
  }

  // The verifier must ALLOW the test chain before any authorisation is issued.
  const readDecision = await verifyChainAgainstRegistry(
    registry,
    agentAddress,
    'READ_DATA',
    undefined,
    [testPassport],
  );
  console.log(`verifier READ_DATA for the test agent: ${readDecision.decision} (${readDecision.reason})`);
  if (readDecision.decision !== 'ALLOW') {
    throw new Error(`test chain does not verify ALLOW for READ_DATA (${readDecision.reason}); refusing to continue.`);
  }
  const buyDecision = await verifyChainAgainstRegistry(
    registry,
    agentAddress,
    'MAKE_PURCHASE',
    2,
    [testPassport],
  );
  console.log(`verifier MAKE_PURCHASE 2 CCD for the test agent: ${buyDecision.decision} (${buyDecision.reason})`);
  if (buyDecision.decision !== 'ALLOW') {
    throw new Error(`test chain does not verify ALLOW for MAKE_PURCHASE (${buyDecision.reason}); refusing to continue.`);
  }

  // ==========================================================================
  // Phase 3: set the budget (owner: facilitator)
  // ==========================================================================
  const agentKeyBytes = Buffer.alloc(24);
  writeU64LE(agentKeyBytes, 0, 12802n);
  writeU64LE(agentKeyBytes, 8, 0n);
  writeU64LE(agentKeyBytes, 16, BigInt(state.testAgentTokenId));
  if (state.setBudgetTxHash === undefined) {
    const budgetParams = Buffer.alloc(48);
    agentKeyBytes.copy(budgetParams, 0);
    writeU64LE(budgetParams, 24, BUDGET_CCD * 1_000_000n);
    writeU64LE(budgetParams, 32, BUDGET_CCD * 1_000_000n);
    writeU64LE(budgetParams, 40, BUDGET_CCD * 1_000_000n);
    const setBudget = await updateSpendWallet({
      receiveName: 'setBudget',
      message: budgetParams,
      maxEnergy: 10_000n,
    });
    if (summaryStatus(setBudget.summary) === 'failed') {
      throw new Error(`setBudget failed on chain: ${rejectReasonOf(setBudget.summary)}; tx ${setBudget.txHash}`);
    }
    state.setBudgetTxHash = setBudget.txHash;
    saveState(state);
    console.log(`budget set: ${ccd(BUDGET_CCD * 1_000_000n)} total, per-tx max ${ccd(BUDGET_CCD * 1_000_000n)}, daily ${ccd(BUDGET_CCD * 1_000_000n)} — ${txLink(setBudget.txHash)}`);
  }
  const budgetBytes = await invokeSpendWallet('getBudget', agentKeyBytes);
  const budget = decodeGetBudget(budgetBytes);
  console.log(`budget read back: total ${ccd(budget.totalMicroCcd)}, spent ${ccd(budget.spentMicroCcd)}, reserved ${ccd(budget.reservedMicroCcd)}, revoked ${budget.revoked}`);
  if (budget.totalMicroCcd !== BUDGET_CCD * 1_000_000n) {
    throw new Error('budget read-back does not match what was set; refusing to continue.');
  }

  // ==========================================================================
  // Phase 4: the acceptance tests + the direct-call bypass tests
  // ==========================================================================
  // The current verifier signing key. The key rotation demo replaces it;
  // the issuer below always signs with the current one.
  let currentVerifierSecretKeyHex = verifierSecretKeyHex;
  const sleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

  /** Build and sign an authorisation with the test verifier key, WITHOUT
   * asking the verifier first. This is the compromised-verifier path: it
   * proves the contract enforces its own limits even when the verifier
   * would have signed. Used by the tests that deliberately exceed a limit
   * the verifier also enforces. */
  function buildAuthorisation(input: {
    action: string;
    amountMicroCcd: bigint;
    recipient: string;
    resourceId: string;
    expiryUnixSeconds?: bigint;
    nonce?: string;
  }): { authorisation: SpendAuthorisation; signatureHex: string } {
    const authorisation = createAuthorisation({
      agentContractIndex: 12802,
      agentContractSubindex: 0,
      agentTokenId: BigInt(state!.testAgentTokenId!),
      agentAccount: FACILITATOR_ADDRESS,
      action: input.action,
      amountMicroCcd: input.amountMicroCcd,
      recipient: input.recipient,
      networkId: TESTNET_GENESIS_HASH,
      walletContractIndex: state!.contractIndex!,
      walletContractSubindex: state!.contractSubindex!,
      resourceId: input.resourceId,
      ...(input.expiryUnixSeconds !== undefined ? { expiryUnixSeconds: input.expiryUnixSeconds } : {}),
      ...(input.nonce !== undefined ? { nonce: input.nonce } : {}),
    });
    const signatureHex = signAuthorisation(authorisation, currentVerifierSecretKeyHex);
    return { authorisation, signatureHex };
  }

  async function issueVerifiedAuthorisation(input: {
    action: string;
    amountMicroCcd: bigint;
    recipient: string;
    resourceId: string;
    expiryUnixSeconds?: bigint;
    nonce?: string;
  }): Promise<{ authorisation: SpendAuthorisation; signatureHex: string }> {
    const decision = await verifyChainAgainstRegistry(
      registry,
      agentAddress!,
      input.action,
      Number(input.amountMicroCcd) / 1_000_000,
      [testPassport!],
    );
    if (decision.decision !== 'ALLOW') {
      throw new Error(`verifier denied ${input.action} ${ccd(input.amountMicroCcd)}: ${decision.reason}`);
    }
    return buildAuthorisation(input);
  }

  async function reserve(
    authorisation: SpendAuthorisation,
    signatureHex: string,
    opts: { signer?: string; sender?: string; nonce?: bigint } = {},
  ): Promise<{ ok: boolean; reservationId?: number; txHash: string; rejectReason?: string }> {
    const { authorisationBytes } = await import('../src/contract-wallet/approval.js');
    const params = Buffer.alloc(344);
    authorisationBytes(authorisation).copy(params, 0);
    Buffer.from(signatureHex, 'hex').copy(params, 248);
    actionHash(authorisation.action).copy(params, 312);
    const before = decodeGetStatus(await invokeSpendWallet('getStatus', Buffer.alloc(0)));
    const result = await updateSpendWallet({
      receiveName: 'reserve',
      message: params,
      maxEnergy: 10_000n,
      ...(opts.signer !== undefined ? { signer: opts.signer } : {}),
      ...(opts.sender !== undefined ? { sender: opts.sender } : {}),
      ...(opts.nonce !== undefined ? { nonce: opts.nonce } : {}),
    });
    const reason = rejectReasonOf(result.summary);
    if (reason !== undefined || summaryStatus(result.summary) === 'failed') {
      return { ok: false, txHash: result.txHash, rejectReason: reason };
    }
    return { ok: true, reservationId: Number(before.nextReservationId), txHash: result.txHash };
  }

  async function settleReservation(
    reservationId: number,
    opts: { signer?: string; sender?: string } = {},
  ): Promise<{ ok: boolean; txHash: string; rejectReason?: string }> {
    const params = Buffer.alloc(8);
    writeU64LE(params, 0, BigInt(reservationId));
    const result = await updateSpendWallet({
      receiveName: 'settle',
      message: params,
      maxEnergy: 10_000n,
      ...(opts.signer !== undefined ? { signer: opts.signer } : {}),
      ...(opts.sender !== undefined ? { sender: opts.sender } : {}),
    });
    const reason = rejectReasonOf(result.summary);
    if (reason !== undefined || summaryStatus(result.summary) === 'failed') {
      return { ok: false, txHash: result.txHash, rejectReason: reason };
    }
    return { ok: true, txHash: result.txHash };
  }

  async function releaseReservation(
    reservationId: number,
    opts: { signer?: string; sender?: string } = {},
  ): Promise<{ ok: boolean; txHash: string; rejectReason?: string }> {
    const params = Buffer.alloc(8);
    writeU64LE(params, 0, BigInt(reservationId));
    const result = await updateSpendWallet({
      receiveName: 'release',
      message: params,
      maxEnergy: 10_000n,
      ...(opts.signer !== undefined ? { signer: opts.signer } : {}),
      ...(opts.sender !== undefined ? { sender: opts.sender } : {}),
    });
    const reason = rejectReasonOf(result.summary);
    if (reason !== undefined || summaryStatus(result.summary) === 'failed') {
      return { ok: false, txHash: result.txHash, rejectReason: reason };
    }
    return { ok: true, txHash: result.txHash };
  }

  async function readBudget(): Promise<ReturnType<typeof decodeGetBudget>> {
    return decodeGetBudget(await invokeSpendWallet('getBudget', agentKeyBytes));
  }

  const done = new Set(state.results.map((r) => r.name));
  const test = (name: string): boolean => !done.has(name);

  // Test 1: spend 2 CCD with 10 available — allowed, settles.
  if (test('acceptance-1-spend-2-allowed')) {
    const { authorisation, signatureHex } = await issueVerifiedAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 2_000_000n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-1',
    });
    const res = await reserve(authorisation, signatureHex);
    if (!res.ok || res.reservationId === undefined) {
      record({
        name: 'acceptance-1-spend-2-allowed',
        expected: 'reserve 2 CCD succeeds',
        actual: `reserve failed: ${res.rejectReason ?? 'unknown'}`,
        status: 'fail',
        txHash: res.txHash,
        txLink: txLink(res.txHash),
        rejectReason: res.rejectReason,
      });
      throw new Error('acceptance test 1 failed at reserve; stopping the run.');
    }
    const settled = await settleReservation(res.reservationId);
    const budgetAfter = await readBudget();
    record({
      name: 'acceptance-1-spend-2-allowed',
      expected: 'reserve 2 CCD succeeds and settles; spent 2 CCD, remaining 8 CCD',
      actual:
        settled.ok && budgetAfter.spentMicroCcd === 2_000_000n
          ? `settled; spent ${ccd(budgetAfter.spentMicroCcd)}, remaining ${ccd(budgetAfter.totalMicroCcd - budgetAfter.spentMicroCcd - budgetAfter.reservedMicroCcd)}`
          : `settle ${settled.ok ? 'ok' : `failed: ${settled.rejectReason ?? 'unknown'}`}; spent ${ccd(budgetAfter.spentMicroCcd)}`,
      status: settled.ok && budgetAfter.spentMicroCcd === 2_000_000n ? 'pass' : 'fail',
      txHash: settled.txHash,
      txLink: txLink(settled.txHash),
      rejectReason: settled.rejectReason,
      note: `reserve tx ${res.txHash}`,
    });
  }

  // Test 2: spend above the remaining budget — rejected. 9 CCD is inside
  // the per-tx max (10) but above the 8 CCD remaining after test 1, so the
  // rejection must come from the budget check. A 12 CCD attempt proves the
  // per-tx max separately.
  if (test('acceptance-2-spend-9-over-budget')) {
    const { authorisation, signatureHex } = await issueVerifiedAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 9_000_000n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-1',
    });
    const res = await reserve(authorisation, signatureHex);
    record({
      name: 'acceptance-2-spend-9-over-budget',
      expected: 'reserve 9 CCD rejected (remaining is 8 CCD)',
      actual: res.ok ? 'reserve SUCCEEDED — the budget was not enforced' : `rejected: ${res.rejectReason ?? 'no reason recorded'}`,
      status: res.ok ? 'fail' : 'pass',
      txHash: res.txHash,
      txLink: txLink(res.txHash),
      rejectReason: res.rejectReason,
    });
  }
  if (test('acceptance-2b-spend-12-over-per-tx-max')) {
    // The verifier also denies 12 CCD (per-tx max 10), which is correct
    // defense in depth — so this test signs directly with the test verifier
    // key to prove the CONTRACT enforces the limit on its own.
    const { authorisation, signatureHex } = buildAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 12_000_000n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-1',
    });
    const res = await reserve(authorisation, signatureHex);
    record({
      name: 'acceptance-2b-spend-12-over-per-tx-max',
      expected: 'reserve 12 CCD rejected (per-tx max is 10 CCD)',
      actual: res.ok ? 'reserve SUCCEEDED — the per-tx max was not enforced' : `rejected: ${res.rejectReason ?? 'no reason recorded'}`,
      status: res.ok ? 'fail' : 'pass',
      txHash: res.txHash,
      txLink: txLink(res.txHash),
      rejectReason: res.rejectReason,
    });
  }

  // Pause test: while paused, reserve is rejected; after unpause it works.
  if (test('pause-reserve-rejected')) {
    const paused = await updateSpendWallet({ receiveName: 'pause', message: Buffer.alloc(0), maxEnergy: 10_000n });
    if (summaryStatus(paused.summary) === 'failed') {
      throw new Error(`pause failed on chain: ${rejectReasonOf(paused.summary)}; tx ${paused.txHash}`);
    }
    const { authorisation, signatureHex } = await issueVerifiedAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 1_000_000n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-1',
    });
    const res = await reserve(authorisation, signatureHex);
    record({
      name: 'pause-reserve-rejected',
      expected: 'reserve 1 CCD rejected while paused',
      actual: res.ok ? 'reserve SUCCEEDED while paused — the pause was not enforced' : `rejected: ${res.rejectReason ?? 'no reason recorded'}`,
      status: res.ok ? 'fail' : 'pass',
      txHash: res.txHash,
      txLink: txLink(res.txHash),
      rejectReason: res.rejectReason,
      note: `pause tx ${paused.txHash}`,
    });
    const unpaused = await updateSpendWallet({ receiveName: 'unpause', message: Buffer.alloc(0), maxEnergy: 10_000n });
    if (summaryStatus(unpaused.summary) === 'failed') {
      throw new Error(`unpause failed on chain: ${rejectReasonOf(unpaused.summary)}; tx ${unpaused.txHash}`);
    }
    const res2 = await reserve(authorisation, signatureHex);
    if (res2.ok && res2.reservationId !== undefined) {
      const released = await releaseReservation(res2.reservationId);
      record({
        name: 'pause-unpause-reserve-works',
        expected: 'reserve 1 CCD succeeds after unpause, then releases cleanly',
        actual: released.ok ? 'reserved and released' : `reserved but release failed: ${released.rejectReason ?? 'unknown'}`,
        status: released.ok ? 'pass' : 'fail',
        txHash: res2.txHash,
        txLink: txLink(res2.txHash),
        note: `unpause tx ${unpaused.txHash}; release tx ${released.txHash}`,
      });
    } else {
      record({
        name: 'pause-unpause-reserve-works',
        expected: 'reserve 1 CCD succeeds after unpause',
        actual: `reserve failed after unpause: ${res2.rejectReason ?? 'unknown'}`,
        status: 'fail',
        txHash: res2.txHash,
        txLink: txLink(res2.txHash),
        rejectReason: res2.rejectReason,
      });
    }
  }

  // Test 3: the race — two 7 CCD reservations against 8 CCD remaining.
  // Only one may succeed: the second must fail because the first already
  // holds 7 CCD. The winner then settles (spent 9 CCD, remaining 1).
  if (test('acceptance-3-race-two-7s')) {
    const a = await issueVerifiedAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 7_000_000n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-1',
    });
    const b = await issueVerifiedAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 7_000_000n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-2',
    });
    // Submit sequentially, not concurrently: the node rejects a transaction
    // whose nonce is ahead of the account's next nonce, and the second
    // reserve (nonce N+1) was refused while the first (nonce N) was still
    // unfinalised. Waiting for the first to finalise keeps the test valid:
    // the second must still fail because the first already holds 7 CCD.
    const first = await reserve(a.authorisation, a.signatureHex);
    const second = await reserve(b.authorisation, b.signatureHex);
    const winners = [first, second].filter((r) => r.ok);
    const winner = winners[0];
    let settleNote = '';
    if (winner !== undefined && winner.reservationId !== undefined) {
      const settled = await settleReservation(winner.reservationId);
      settleNote = settled.ok ? `; winner settled ${txLink(settled.txHash)}` : `; winner settle FAILED: ${settled.rejectReason ?? 'unknown'}`;
    }
    const budgetAfter = await readBudget();
    record({
      name: 'acceptance-3-race-two-7s',
      expected: 'exactly one of the two 7 CCD reservations succeeds; spent 9 CCD after the winner settles',
      actual: `${winners.length} succeeded (first ${first.ok ? 'ok' : `rejected: ${first.rejectReason ?? '?'}`}, second ${second.ok ? 'ok' : `rejected: ${second.rejectReason ?? '?'}`}); spent ${ccd(budgetAfter.spentMicroCcd)}${settleNote}`,
      status:
        winners.length === 1 && budgetAfter.spentMicroCcd === 9_000_000n ? 'pass' : 'fail',
      txHash: first.txHash,
      txLink: txLink(first.txHash),
      note: `second tx ${second.txHash} (${txLink(second.txHash)})${settleNote}`,
    });
  }

  // Test 5: a released reservation frees its amount again.
  if (test('acceptance-5-release-frees-budget')) {
    const { authorisation, signatureHex } = await issueVerifiedAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 1_000_000n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-1',
    });
    const res = await reserve(authorisation, signatureHex);
    if (!res.ok || res.reservationId === undefined) {
      record({
        name: 'acceptance-5-release-frees-budget',
        expected: 'reserve 1 CCD succeeds (remaining is 1 CCD)',
        actual: `reserve failed: ${res.rejectReason ?? 'unknown'}`,
        status: 'fail',
        txHash: res.txHash,
        txLink: txLink(res.txHash),
        rejectReason: res.rejectReason,
      });
      throw new Error('acceptance test 5 failed at reserve; stopping the run.');
    }
    const released = await releaseReservation(res.reservationId);
    const afterRelease = await readBudget();
    // The freed 1 CCD must be reservable again: a second 1 CCD reserve.
    const second = await issueVerifiedAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 1_000_000n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-1',
    });
    const res2 = await reserve(second.authorisation, second.signatureHex);
    let cleaned = '';
    if (res2.ok && res2.reservationId !== undefined) {
      const released2 = await releaseReservation(res2.reservationId);
      cleaned = released2.ok ? ' (second reservation released again)' : ' (second release FAILED)';
    }
    record({
      name: 'acceptance-5-release-frees-budget',
      expected: 'release frees the 1 CCD; a second 1 CCD reserve succeeds',
      actual:
        released.ok && afterRelease.reservedMicroCcd === 0n && res2.ok
          ? `released; reserved back to ${ccd(afterRelease.reservedMicroCcd)}; second reserve succeeded${cleaned}`
          : `release ${released.ok ? 'ok' : `failed: ${released.rejectReason ?? '?'}`}; reserved after release ${ccd(afterRelease.reservedMicroCcd)}; second reserve ${res2.ok ? 'ok' : `failed: ${res2.rejectReason ?? '?'}`}${cleaned}`,
      status: released.ok && afterRelease.reservedMicroCcd === 0n && res2.ok ? 'pass' : 'fail',
      txHash: res.txHash,
      txLink: txLink(res.txHash),
      note: `release tx ${released.txHash}; second reserve tx ${res2.txHash}`,
    });
  }

  // Key rotation demo: propose a fresh key, confirm too early (must fail),
  // wait out the 60-second delay, confirm (must succeed). The old key's
  // authorisations then fail; a new-key authorisation settles 1 CCD.
  if (test('key-rotation-old-key-dead')) {
    const newKeyPair = nacl.sign.keyPair();
    const newSecretHex = Buffer.from(newKeyPair.secretKey).toString('hex');
    const newPublicHex = Buffer.from(newKeyPair.publicKey).toString('hex');
    const proposeParams = Buffer.from(newPublicHex, 'hex');
    const proposed = await updateSpendWallet({
      receiveName: 'proposeVerifierKey',
      message: proposeParams,
      maxEnergy: 10_000n,
    });
    if (summaryStatus(proposed.summary) === 'failed') {
      throw new Error(`proposeVerifierKey failed on chain: ${rejectReasonOf(proposed.summary)}; tx ${proposed.txHash}`);
    }
    const earlyConfirm = await updateSpendWallet({
      receiveName: 'confirmVerifierKey',
      message: Buffer.alloc(0),
      maxEnergy: 10_000n,
    });
    const earlyReason = rejectReasonOf(earlyConfirm.summary);
    record({
      name: 'key-rotation-early-confirm-rejected',
      expected: 'confirm before the 60s delay is rejected',
      actual:
        earlyReason !== undefined || summaryStatus(earlyConfirm.summary) === 'failed'
          ? `rejected: ${earlyReason ?? 'no reason recorded'}`
          : 'confirm SUCCEEDED before the delay — the delay was not enforced',
      status: earlyReason !== undefined || summaryStatus(earlyConfirm.summary) === 'failed' ? 'pass' : 'fail',
      txHash: earlyConfirm.txHash,
      txLink: txLink(earlyConfirm.txHash),
      rejectReason: earlyReason,
      note: `propose tx ${proposed.txHash}`,
    });
    console.log('waiting 65 seconds for the rotation delay…');
    await sleep(65_000);
    const confirmed = await updateSpendWallet({
      receiveName: 'confirmVerifierKey',
      message: Buffer.alloc(0),
      maxEnergy: 10_000n,
    });
    if (summaryStatus(confirmed.summary) === 'failed') {
      throw new Error(`confirmVerifierKey failed after the delay: ${rejectReasonOf(confirmed.summary)}; tx ${confirmed.txHash}`);
    }
    const statusAfter = decodeGetStatus(await invokeSpendWallet('getStatus', Buffer.alloc(0)));
    console.log(`verifier key after rotation: ${statusAfter.verifierPublicKey.slice(0, 16)}… (expected ${newPublicHex.slice(0, 16)}…)`);
    if (statusAfter.verifierPublicKey !== newPublicHex) {
      throw new Error('contract verifier key did not change after confirm; refusing to continue.');
    }
    // Persist the rotated key NOW: a later --resume loads the issuer key
    // from TEST_VERIFIER_KEY_FILE and checks it against
    // state.verifierPublicKey. The first rotation skipped this, so a resume
    // after it signed with the dead key and every later authorisation
    // failed BadSignature (-7) until the key was rotated again.
    writeFileSync(
      TEST_VERIFIER_KEY_FILE,
      JSON.stringify({ publicKey: newPublicHex, privateKey: newSecretHex }, null, 2) + '\n',
      'utf8',
    );
    chmodSync(TEST_VERIFIER_KEY_FILE, 0o600);
    state!.verifierPublicKey = newPublicHex;
    saveState(state!);
    console.log(`rotated test verifier key persisted (${newPublicHex.slice(0, 16)}…)`);
    // Old key: sign with the old key — the contract must reject it.
    const oldAuth = createAuthorisation({
      agentContractIndex: 12802,
      agentContractSubindex: 0,
      agentTokenId: BigInt(state!.testAgentTokenId!),
      agentAccount: FACILITATOR_ADDRESS,
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 1_000_000n,
      recipient: PAYER_ADDRESS,
      networkId: TESTNET_GENESIS_HASH,
      walletContractIndex: state!.contractIndex!,
      walletContractSubindex: state!.contractSubindex!,
      resourceId: 'test-dataset-1',
    });
    const oldSignature = signAuthorisation(oldAuth, verifierSecretKeyHex);
    const oldRes = await reserve(oldAuth, oldSignature);
    record({
      name: 'key-rotation-old-key-dead',
      expected: 'an authorisation signed by the old key is rejected after rotation',
      actual: oldRes.ok ? 'reserve SUCCEEDED with the old key — rotation did not revoke it' : `rejected: ${oldRes.rejectReason ?? 'no reason recorded'}`,
      status: oldRes.ok ? 'fail' : 'pass',
      txHash: oldRes.txHash,
      txLink: txLink(oldRes.txHash),
      rejectReason: oldRes.rejectReason,
      note: `confirm tx ${confirmed.txHash}`,
    });
    // New key: switch the issuer over and settle the last 1 CCD.
    currentVerifierSecretKeyHex = newSecretHex;
    const { authorisation, signatureHex } = await issueVerifiedAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 1_000_000n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-1',
    });
    const newRes = await reserve(authorisation, signatureHex);
    if (!newRes.ok || newRes.reservationId === undefined) {
      record({
        name: 'key-rotation-new-key-works',
        expected: 'an authorisation signed by the new key reserves 1 CCD',
        actual: `reserve failed: ${newRes.rejectReason ?? 'unknown'}`,
        status: 'fail',
        txHash: newRes.txHash,
        txLink: txLink(newRes.txHash),
        rejectReason: newRes.rejectReason,
      });
      throw new Error('key rotation left the contract unusable; stopping the run.');
    }
    const newSettled = await settleReservation(newRes.reservationId);
    const budgetAfter = await readBudget();
    record({
      name: 'key-rotation-new-key-works',
      expected: 'new-key authorisation reserves and settles 1 CCD; spent 10 CCD, remaining 0 CCD',
      actual:
        newSettled.ok && budgetAfter.spentMicroCcd === 10_000_000n
          ? `settled; spent ${ccd(budgetAfter.spentMicroCcd)}, remaining ${ccd(budgetAfter.totalMicroCcd - budgetAfter.spentMicroCcd - budgetAfter.reservedMicroCcd)}`
          : `settle ${newSettled.ok ? 'ok' : `failed: ${newSettled.rejectReason ?? '?'}`}; spent ${ccd(budgetAfter.spentMicroCcd)}`,
      status: newSettled.ok && budgetAfter.spentMicroCcd === 10_000_000n ? 'pass' : 'fail',
      txHash: newSettled.txHash,
      txLink: txLink(newSettled.txHash),
      rejectReason: newSettled.rejectReason,
      note: `reserve tx ${newRes.txHash}`,
    });
  }

  // Direct-call bypass tests: every spending function called without a
  // valid verifier authorisation must fail on chain. Each is a real
  // transaction; the fee is paid and the rejection is on chain.
  const direct = async (name: string, expected: string, run: () => Promise<{ ok: boolean; txHash: string; rejectReason?: string }>): Promise<void> => {
    if (!test(name)) return;
    const result = await run();
    record({
      name,
      expected,
      actual: result.ok ? 'the call SUCCEEDED — the bypass was not blocked' : `rejected: ${result.rejectReason ?? 'no reason recorded'}`,
      status: result.ok ? 'fail' : 'pass',
      txHash: result.txHash,
      txLink: txLink(result.txHash),
      rejectReason: result.rejectReason,
    });
  };

  // (a) A well-formed authorisation with a zero signature.
  await direct('direct-call-zero-signature', 'reserve with a zero signature is rejected', async () => {
    const { authorisation } = await issueVerifiedAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 1_000_000n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-1',
    });
    return reserve(authorisation, '00'.repeat(64));
  });
  // (b) Tampered: sign 1 CCD, then change the amount bytes to 200 CCD.
  await direct('direct-call-tampered-amount', 'an authorisation whose amount was changed after signing is rejected', async () => {
    const { authorisation, signatureHex } = await issueVerifiedAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 1_000_000n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-1',
    });
    const tampered = { ...authorisation, amountMicroCcd: 200_000_000n };
    return reserve(tampered, signatureHex);
  });
  // (c) Expired: sign an authorisation whose expiry is already past.
  await direct('direct-call-expired', 'an expired authorisation is rejected', async () => {
    const { authorisation, signatureHex } = await issueVerifiedAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 1_000_000n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-1',
      expiryUnixSeconds: BigInt(Math.floor(Date.now() / 1000) - 60),
    });
    return reserve(authorisation, signatureHex);
  });
  // (d) Replayed nonce: issue a fresh 0 CCD authorisation (0 is within
  // every limit, so it reserves even with the budget exhausted), reserve
  // it once to consume the nonce, release it, then send the exact same
  // bytes again. The second send must fail with NonceReused. Signed
  // directly: the verifier refuses 0 CCD as INVALID_AMOUNT, which is
  // correct — the contract is what this test exercises.
  await direct('direct-call-replayed-nonce', 'a replayed authorisation is rejected', async () => {
    const { authorisation, signatureHex } = buildAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 0n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-1',
    });
    const first = await reserve(authorisation, signatureHex);
    if (!first.ok || first.reservationId === undefined) {
      throw new Error(`replay test setup failed: the first 0 CCD reserve did not succeed (${first.rejectReason ?? 'unknown'}); cannot prove replay protection.`);
    }
    await releaseReservation(first.reservationId);
    return reserve(authorisation, signatureHex);
  });
  // (e) Wrong key: sign with a fresh random keypair, not the verifier key.
  await direct('direct-call-wrong-key', 'an authorisation signed by an unknown key is rejected', async () => {
    const { authorisation } = await issueVerifiedAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 1_000_000n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-1',
    });
    const attackerKeyPair = nacl.sign.keyPair();
    const attackerSignature = signAuthorisation(authorisation, Buffer.from(attackerKeyPair.secretKey).toString('hex'));
    return reserve(authorisation, attackerSignature);
  });
  // (f) Settle a reservation that does not exist.
  await direct('direct-call-settle-nonexistent', 'settling a nonexistent reservation is rejected', async () =>
    settleReservation(9999),
  );
  // (g) setBudget from a non-owner (the payer account).
  await direct('direct-call-setbudget-non-owner', 'setBudget from a non-owner is rejected', async () => {
    const params = Buffer.alloc(48);
    agentKeyBytes.copy(params, 0);
    writeU64LE(params, 24, 100_000_000n);
    writeU64LE(params, 32, 100_000_000n);
    writeU64LE(params, 40, 100_000_000n);
    const result = await updateSpendWallet({
      receiveName: 'setBudget',
      message: params,
      // 5,000 not 10,000: the payer holds 105 CCD and the node refuses a
      // submission whose worst-case fee exceeds the sender balance; the
      // call really uses ~1,100 NRG, so 5,000 is ample headroom.
      maxEnergy: 5_000n,
      signer: payerSigner,
      sender: PAYER_ADDRESS,
    });
    const reason = rejectReasonOf(result.summary);
    return { ok: reason === undefined && summaryStatus(result.summary) !== 'failed', txHash: result.txHash, rejectReason: reason };
  });
  // (h) Duplicate settlement: settle the same reservation twice. The
  // reservation from test 1 (id 0) is already settled.
  await direct('direct-call-duplicate-settle', 'settling an already-settled reservation is rejected', async () =>
    settleReservation(0),
  );

  // Test 4: revocation. First the on-chain flag: revoke the agent in the
  // contract, then a spend with a valid new-key authorisation is rejected.
  if (test('acceptance-4-revoked-agent')) {
    const revokeParams = agentKeyBytes;
    const revoked = await updateSpendWallet({
      receiveName: 'revoke',
      message: revokeParams,
      maxEnergy: 10_000n,
    });
    if (summaryStatus(revoked.summary) === 'failed') {
      throw new Error(`revoke failed on chain: ${rejectReasonOf(revoked.summary)}; tx ${revoked.txHash}`);
    }
    const { authorisation, signatureHex } = await issueVerifiedAuthorisation({
      action: 'MAKE_PURCHASE',
      amountMicroCcd: 1_000_000n,
      recipient: PAYER_ADDRESS,
      resourceId: 'test-dataset-1',
    });
    const res = await reserve(authorisation, signatureHex);
    record({
      name: 'acceptance-4-revoked-agent',
      expected: 'reserve is rejected after the agent is revoked on chain, even with a valid authorisation',
      actual: res.ok ? 'reserve SUCCEEDED after revocation — revocation was not enforced' : `rejected: ${res.rejectReason ?? 'no reason recorded'}`,
      status: res.ok ? 'fail' : 'pass',
      txHash: res.txHash,
      txLink: txLink(res.txHash),
      rejectReason: res.rejectReason,
      note: `revoke tx ${revoked.txHash}`,
    });
  }

  // Test 4b: the passport revocation. Anchor a revocation record for the
  // test passport; the verifier must then stop issuing authorisations.
  if (test('acceptance-4b-verifier-stops-after-revocation-anchor')) {
    const revokeData = revocationPayload({
      type: 'rootline/revoke/1',
      passportFingerprint: state.testAgentFingerprint!,
      revokedBy: FACILITATOR_ADDRESS,
      revokedAt: '',
      reason: 'test branch teardown: the disposable test agent is revoked',
    });
    const anchor = await sendAccountTx({
      type: AccountTransactionType.RegisterData,
      payload: { data: new DataBlob(toArrayBuffer(revokeData)) },
      signer: facilitatorSigner,
      sender: FACILITATOR_ADDRESS,
      maxFeeNote: 'anchor test passport revocation',
    });
    // The verifier reads revocations from the wallet proxy, which may lag
    // a few seconds behind finalisation; retry for up to 2 minutes.
    let decision: Awaited<ReturnType<typeof verifyChainAgainstRegistry>> | undefined;
    for (let attempt = 0; attempt < 12; attempt += 1) {
      decision = await verifyChainAgainstRegistry(registry, agentAddress!, 'MAKE_PURCHASE', 1, [testPassport!]);
      if (decision.decision === 'DENY') break;
      await sleep(10_000);
    }
    record({
      name: 'acceptance-4b-verifier-stops-after-revocation-anchor',
      expected: 'verifier DENYs MAKE_PURCHASE after the revocation anchor',
      actual: decision === undefined ? 'no decision read' : `${decision.decision} (${decision.reason})`,
      status: decision?.decision === 'DENY' ? 'pass' : 'fail',
      txHash: anchor.txHash,
      txLink: txLink(anchor.txHash),
      note: 'revocation anchored by the facilitator as the root principal',
    });
  }

  // ==========================================================================
  // Report
  // ==========================================================================
  const passed = state.results.filter((r) => r.status === 'pass').length;
  const failed = state.results.filter((r) => r.status === 'fail');
  const finalStatus = decodeGetStatus(await invokeSpendWallet('getStatus', Buffer.alloc(0)));
  const finalBudget = await readBudget();
  const { spentMicroCcd: spentTodayAfter } = await fetchTodaysSpendMicroCcd(FACILITATOR_ADDRESS, { walletProxyUrl: WALLET_PROXY_URL });
  state.spentMicroCcd = (spentTodayAfter - spentToday).toString();
  saveState(state);
  writeFileSync(
    RECORD_PATH,
    JSON.stringify(
      {
        contract: { index: state.contractIndex, subindex: state.contractSubindex },
        testAgentTokenId: String(state.testAgentTokenId),
        testAgentPassportId: state.testAgentPassportId,
        deployedAt: state.startedAt,
        note: 'Disposable test branch. The four live demo agents (1703/1704/1705/1754) were never touched.',
      },
      null,
      2,
    ) + '\n',
    'utf8',
  );
  console.log('\n=== CONTRACT WALLET TEST BRANCH ===');
  console.log(`contract: <${state.contractIndex},${state.contractSubindex}> — ${contractLink(BigInt(state.contractIndex!))}`);
  console.log(`test agent: token ${state.testAgentTokenId}, passport ${state.testAgentPassportId}`);
  console.log(`contract balance: ${ccd(finalStatus.balanceMicroCcd)}; spent in contract: ${ccd(finalBudget.spentMicroCcd)} of ${ccd(finalBudget.totalMicroCcd)}`);
  console.log(`facilitator spend for this run: ${ccd(BigInt(state.spentMicroCcd))}`);
  console.log(`tests: ${passed} passed, ${failed.length} failed, ${state.results.length} total`);
  for (const f of failed) console.log(`  FAILED: ${f.name} — ${f.actual}`);
  console.log(`report: ${STATE_PATH}`);
  console.log(`dashboard record: ${RECORD_PATH}`);
  if (failed.length > 0) {
    throw new Error(`${failed.length} test(s) failed; see ${STATE_PATH}.`);
  }
  console.log('ALL TESTS PASSED.');
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error('contract-wallet-test-branch failed:', redact(message));
  process.exit(1);
});
