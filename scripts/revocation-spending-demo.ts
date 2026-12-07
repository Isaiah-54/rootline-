/**
 * Revocation-against-spending demonstration, end to end on testnet.
 *
 * One continuous recorded flow on a disposable branch:
 *   1. A parent agent (token 1825, the contract-wallet test agent,
 *      reused with a FRESH passport) delegates to a child agent
 *      (token 1905, the contract-purchase agent, fresh passport).
 *      Both passports are anchored on chain (RegisterData).
 *   2. The child buys for 1 CCD: the verifier ALLOWs the chain,
 *      issues a signed authorisation, and the spend-wallet contract
 *      <13266,0> reserves and settles exactly 1 CCD to the merchant
 *      (the payer account; the human root is never touched).
 *   3. A second authorisation for the child is signed while authority
 *      is still valid (the pre-signed authorisation).
 *   4. The child is revoked in the contract (owner call) and the
 *      pre-signed authorisation is submitted: the contract rejects
 *      the reserve on chain. No funds move.
 *   5. The parent passport revocation is anchored on chain
 *      (RegisterData). The verifier then DENYs the child's next
 *      purchase with REVOKED_ANCESTOR and refuses to sign a new
 *      authorisation. No funds move.
 *
 * Both revocation layers are shown and claimed separately: the
 * contract revoked flag rejects even a validly signed authorisation,
 * and the verifier passport chain refuses new authorisations after
 * the parent revocation anchor.
 *
 * Funding: the facilitator held ~38 CCD, less than this flow's fees.
 * A disposable account (credential 2 under the existing mock testnet
 * identity, demo-accounts/revocation-demo-*) claimed the testnet
 * faucet drop and tops the facilitator up; the transfer is recorded
 * in the evidence. Testnet only, no real value.
 *
 * The four live demo agents (1703/1704/1705/1754) and the human root
 * account/keys are never touched. Resumable: state checkpoints to
 * docs/revocation-spending-demo.json after every step; re-run with
 * --resume. Finalisation is verified through the wallet proxy.
 *
 * Usage: npx tsx scripts/revocation-spending-demo.ts [--resume]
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
} from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import {
  anchorPayload,
  revocationPayload,
  RegistryClient,
  tokenIdToHex,
} from '../src/registry/client.js';
import { fingerprint, passportBody } from '../src/passport/canonical.js';
import { issuePassport } from '../src/passport/issue.js';
import type { Passport, TokenAddress } from '../src/passport/types.js';
import { verifyChainAgainstRegistry } from '../api/verify-authority.js';
import { issueContractAuthorisation } from '../api/contract-approve.js';
import { decodeGetBudget, decodeGetStatus } from '../api/contract-spend-status.js';
import { fetchBalanceMicroCcd } from '../api/contract-purchase.js';
import { encodeReserveParam, encodeReservationIdParam, encodeGetBudgetParam } from '../src/contract-wallet/submit.js';

const GRPC_HOST = 'grpc.testnet.concordium.com';
const GRPC_PORT = 20000;
const WALLET_PROXY_URL = 'https://wallet-proxy.testnet.concordium.com';
const FACILITATOR_ADDRESS = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const MERCHANT_ADDRESS = '31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j'; // payer account, demo merchant
const PARENT_TOKEN = 1825;
const CHILD_TOKEN = 1905;
const CONTRACT_INDEX = 13266;
const CONTRACT_SUBINDEX = 0;
const AMOUNT_MICROCCD = 1_000_000n;
const TOP_UP_MICROCCD = 300_000_000n;
const STATE_PATH = 'docs/revocation-spending-demo.json';
const MAX_ENERGY = 5000n;

const ccd = (micro: bigint): string => `${(Number(micro) / 1_000_000).toFixed(6)} CCD`;
const txLink = (hash: string): string =>
  `https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=${hash}`;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface KeyFile { publicKey: string; privateKey: string }
function readKeyFile(path: string): KeyFile {
  const k = JSON.parse(readFileSync(path, 'utf8')) as KeyFile;
  if (!k.publicKey || !k.privateKey || k.privateKey.length !== 128) throw new Error(`${path} malformed`);
  return k;
}
const toArrayBuffer = (b: Buffer): ArrayBuffer =>
  b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;

interface State {
  startedAt: string;
  funding?: Record<string, unknown>;
  parentPassport?: Passport;
  childPassport?: Passport;
  parentAnchorTxHash?: string;
  childAnchorTxHash?: string;
  verifyBefore?: Record<string, unknown>;
  balancesBefore?: Record<string, string>;
  budgetBefore?: Record<string, unknown>;
  purchase?: Record<string, unknown>;
  preSigned?: Record<string, unknown>;
  contractRevokeTxHash?: string;
  contractRevokeCostMicroCcd?: string;
  rejectedReserve?: Record<string, unknown>;
  parentRevocationAnchorTxHash?: string;
  parentRevocationAnchorCostMicroCcd?: string;
  verifyAfter?: Record<string, unknown>;
  authorisationAfter?: Record<string, unknown>;
  balancesAfter?: Record<string, string>;
  budgetAfter?: Record<string, unknown>;
  completedAt?: string;
}

let state: State;
function save(): void {
  writeFileSync(STATE_PATH, JSON.stringify(state, null, 2) + '\n', 'utf8');
}

async function main(): Promise<void> {
  const resume = process.argv.includes('--resume');
  if (existsSync(STATE_PATH) && !resume) {
    throw new Error(`${STATE_PATH} exists; re-run with --resume or delete it.`);
  }
  state = existsSync(STATE_PATH)
    ? (JSON.parse(readFileSync(STATE_PATH, 'utf8')) as State)
    : { startedAt: new Date().toISOString() };
  save();

  const client = new ConcordiumGRPCNodeClient(GRPC_HOST, GRPC_PORT, credentials.createSsl());
  const registry = new RegistryClient({});
  const facilitatorKey = readKeyFile('demo-accounts/facilitator-key.json');
  const facilitatorSigner = facilitatorKey.privateKey.slice(0, 64);
  const verifierKey = JSON.parse(readFileSync('demo-accounts/verifier-signing-key.json', 'utf8')) as {
    secretKeyHex: string; publicKeyHex: string;
  };
  const env = {
    ...process.env,
    ROOTLINE_SPEND_WALLET_CONTRACT: `${CONTRACT_INDEX},${CONTRACT_SUBINDEX}`,
    ROOTLINE_VERIFIER_SIGNING_KEY: verifierKey.secretKeyHex,
  };

  async function pollFinalisation(txHash: string): Promise<{ outcome: string; rejectReason?: string; costMicroCcd: bigint }> {
    const deadline = Date.now() + 240_000;
    for (;;) {
      const res = await fetch(`${WALLET_PROXY_URL}/v0/submissionStatus/${txHash}`);
      if (!res.ok) throw new Error(`submissionStatus HTTP ${res.status}`);
      const body = (await res.json()) as Record<string, unknown>;
      if (body['status'] === 'finalized') {
        return {
          outcome: String(body['outcome'] ?? 'unknown'),
          rejectReason: body['rejectReason'] == null ? undefined : JSON.stringify(body['rejectReason']).slice(0, 500),
          costMicroCcd: BigInt(String(body['cost'] ?? '0')),
        };
      }
      if (Date.now() > deadline) throw new Error(`tx ${txHash} not finalised in 240s`);
      await sleep(5000);
    }
  }

  async function sendTx(input: {
    sender: string; signerKeyHex: string; type: AccountTransactionType;
    payload: Record<string, unknown>; note: string; expectSuccess?: boolean;
  }): Promise<{ txHash: string; costMicroCcd: bigint; outcome: string; rejectReason?: string }> {
    const nonce = (await client.getNextAccountNonce(AccountAddress.fromJSON(input.sender))).nonce;
    const transaction = {
      type: input.type,
      header: {
        sender: AccountAddress.fromJSON(input.sender),
        nonce,
        expiry: TransactionExpiry.fromDate(new Date(Date.now() + 10 * 60 * 1000)),
      },
      payload: input.payload,
    };
    const signature = await signTransaction(transaction as never, buildBasicAccountSigner(input.signerKeyHex));
    const txHash = String(await client.sendAccountTransaction(transaction as never, signature));
    console.log(`${input.note}: submitted ${txHash}`);
    const fin = await pollFinalisation(txHash);
    console.log(`${input.note}: finalised ${fin.outcome}, fee ${ccd(fin.costMicroCcd)} — ${txLink(txHash)}`);
    if ((input.expectSuccess ?? true) && fin.outcome !== 'success') {
      throw new Error(`${input.note} rejected: ${fin.rejectReason ?? fin.outcome}; tx ${txHash}`);
    }
    return { txHash, ...fin };
  }

  const facilitatorTx = (type: AccountTransactionType, payload: Record<string, unknown>, note: string, expectSuccess = true) =>
    sendTx({ sender: FACILITATOR_ADDRESS, signerKeyHex: facilitatorSigner, type, payload, note, expectSuccess });

  const spendWalletUpdate = (receiveName: string, message: Buffer, note: string, expectSuccess = true) =>
    facilitatorTx(AccountTransactionType.Update, {
      amount: CcdAmount.fromMicroCcd(0n),
      address: { index: BigInt(CONTRACT_INDEX), subindex: BigInt(CONTRACT_SUBINDEX) },
      receiveName: ReceiveName.fromString(`spend-wallet.${receiveName}`),
      message: Parameter.fromBuffer(toArrayBuffer(message)),
      maxContractExecutionEnergy: Energy.create(MAX_ENERGY),
    }, note, expectSuccess);

  async function invoke(method: string, parameter: Buffer): Promise<Buffer> {
    const result = await client.invokeContract({
      contract: ContractAddress.create(BigInt(CONTRACT_INDEX), BigInt(CONTRACT_SUBINDEX)),
      method: ReceiveName.fromString(`spend-wallet.${method}`),
      parameter: Parameter.fromBuffer(toArrayBuffer(parameter)),
      energy: Energy.create(10000n),
    });
    const r = result as unknown as { tag?: string; returnValue?: { buffer?: Uint8Array }; reason?: unknown };
    if (r.tag !== 'success' || r.returnValue === undefined) throw new Error(`${method} invoke failed`);
    return Buffer.from(r.returnValue.buffer ?? Buffer.alloc(0));
  }
  const readBudget = async () => decodeGetBudget(await invoke('getBudget', encodeGetBudgetParam(12802, 0, BigInt(CHILD_TOKEN))));
  const readStatus = async () => decodeGetStatus(await invoke('getStatus', Buffer.alloc(0)));
  const budgetJson = (b: Awaited<ReturnType<typeof readBudget>>) => ({
    totalMicroCcd: b.totalMicroCcd.toString(), perTxMaxMicroCcd: b.perTxMaxMicroCcd.toString(),
    dailyLimitMicroCcd: b.dailyLimitMicroCcd.toString(), spentMicroCcd: b.spentMicroCcd.toString(),
    dailySpentMicroCcd: b.dailySpentMicroCcd.toString(), reservedMicroCcd: b.reservedMicroCcd.toString(),
    revoked: b.revoked,
  });

  // -- Step 0: faucet-funded top-up of the facilitator -------------------
  if (!state.funding) {
    const demoAccount = JSON.parse(readFileSync('demo-accounts/revocation-demo-account.json', 'utf8')) as { address: string; transactionHash: string };
    const demoKey = readKeyFile('demo-accounts/revocation-demo-key.json');
    const facilitatorBefore = await fetchBalanceMicroCcd(FACILITATOR_ADDRESS, WALLET_PROXY_URL);
    const transfer = await sendTx({
      sender: demoAccount.address, signerKeyHex: demoKey.privateKey.slice(0, 64),
      type: AccountTransactionType.Transfer,
      payload: { amount: CcdAmount.fromMicroCcd(TOP_UP_MICROCCD), toAddress: AccountAddress.fromJSON(FACILITATOR_ADDRESS) },
      note: 'faucet account tops up facilitator',
    });
    const facilitatorAfter = await fetchBalanceMicroCcd(FACILITATOR_ADDRESS, WALLET_PROXY_URL);
    state.funding = {
      disposableAccount: demoAccount.address,
      credentialDeploymentTxHash: demoAccount.transactionHash,
      faucet: 'wallet-proxy testnetGTUDrop, 20000 CCD, claimed 2026-12-07',
      topUpMicroCcd: TOP_UP_MICROCCD.toString(),
      topUpTxHash: transfer.txHash,
      topUpFeeMicroCcd: transfer.costMicroCcd.toString(),
      facilitatorBalanceBeforeMicroCcd: facilitatorBefore.toString(),
      facilitatorBalanceAfterMicroCcd: facilitatorAfter.toString(),
    };
    save();
    console.log(`facilitator balance ${ccd(facilitatorBefore)} -> ${ccd(facilitatorAfter)}`);
  }

  // -- Step 1: parent and child passports, anchored ----------------------
  const facilitatorKeyPair = nacl.sign.keyPair.fromSecretKey(new Uint8Array(Buffer.from(facilitatorKey.privateKey, 'hex')));
  const parentAddress: TokenAddress = { registryContract: { index: 12802, subindex: 0 }, tokenId: tokenIdToHex(BigInt(PARENT_TOKEN)) };
  const childAddress: TokenAddress = { registryContract: { index: 12802, subindex: 0 }, tokenId: tokenIdToHex(BigInt(CHILD_TOKEN)) };
  if (!state.parentPassport || !state.childPassport) {
    const issuedAt = new Date().toISOString();
    const parent = issuePassport({
      agent: parentAddress, agentPublicKey: facilitatorKey.publicKey, parent: null,
      rootPrincipal: FACILITATOR_ADDRESS, grantedBy: { kind: 'human', account: FACILITATOR_ADDRESS },
      permitted: ['READ_DATA', 'MAKE_PURCHASE'], prohibited: [],
      expiry: '2027-12-09T23:59:00Z', issuedAt, constraints: { maxSpendCcd: 10 },
    }, facilitatorKeyPair.secretKey);
    const child = issuePassport({
      agent: childAddress, agentPublicKey: facilitatorKey.publicKey, parent,
      rootPrincipal: FACILITATOR_ADDRESS, grantedBy: { kind: 'agent', tokenId: parentAddress.tokenId },
      permitted: ['READ_DATA', 'MAKE_PURCHASE'], prohibited: [],
      expiry: '2027-12-09T23:59:00Z', issuedAt, constraints: { maxSpendCcd: 5 },
    }, facilitatorKeyPair.secretKey);
    state.parentPassport = parent;
    state.childPassport = child;
    save();
    console.log(`parent passport ${parent.passportId} fp ${fingerprint(passportBody(parent)).slice(0, 16)}…`);
    console.log(`child passport ${child.passportId} fp ${fingerprint(passportBody(child)).slice(0, 16)}…`);
  }
  const parent = state.parentPassport;
  const child = state.childPassport;
  if (!state.parentAnchorTxHash) {
    const a = await facilitatorTx(AccountTransactionType.RegisterData,
      { data: new DataBlob(toArrayBuffer(anchorPayload(parent))) }, 'anchor parent passport');
    state.parentAnchorTxHash = a.txHash; save();
  }
  if (!state.childAnchorTxHash) {
    const a = await facilitatorTx(AccountTransactionType.RegisterData,
      { data: new DataBlob(toArrayBuffer(anchorPayload(child))) }, 'anchor child passport');
    state.childAnchorTxHash = a.txHash; save();
  }

  // -- Step 2: verifier ALLOW + balances/budget before -------------------
  if (!state.verifyBefore) {
    let decision;
    for (let i = 0; i < 12; i++) {
      decision = await verifyChainAgainstRegistry(registry, childAddress, 'MAKE_PURCHASE', 1, [child, parent]);
      if (decision.decision === 'ALLOW') break;
      console.log(`verifier not ALLOW yet (${decision.reason}); retrying (anchor indexing lag)`);
      await sleep(10000);
    }
    if (!decision || decision.decision !== 'ALLOW') throw new Error(`verifier did not ALLOW before purchase: ${decision?.reason}`);
    state.verifyBefore = { decision: decision.decision, reason: decision.reason, explanation: decision.explanation };
    state.balancesBefore = {
      merchantMicroCcd: (await fetchBalanceMicroCcd(MERCHANT_ADDRESS, WALLET_PROXY_URL)).toString(),
      contractMicroCcd: (await readStatus()).balanceMicroCcd.toString(),
    };
    state.budgetBefore = budgetJson(await readBudget());
    save();
    console.log(`verifier before: ALLOW; contract balance ${ccd(BigInt(state.balancesBefore.contractMicroCcd))}; child budget spent ${ccd(BigInt(String(state.budgetBefore.spentMicroCcd)))}`);
  }

  const issueAuth = async (resourceId: string) => {
    const issued = await issueContractAuthorisation({ client: registry, env, nowMs: Date.now }, {
      agent: childAddress, action: 'MAKE_PURCHASE', amountCcd: 1, recipient: MERCHANT_ADDRESS,
      walletContract: { index: CONTRACT_INDEX, subindex: CONTRACT_SUBINDEX },
      resourceId, passports: [child, parent],
    });
    return issued;
  };

  // -- Step 3: child purchase settles through the contract ---------------
  if (!state.purchase) {
    const issued = await issueAuth('revocation-demo-purchase');
    if (issued.kind !== 'allow') throw new Error(`authorisation not issued: ${JSON.stringify(issued)}`);
    const statusBefore = await readStatus();
    const reserve = await spendWalletUpdate('reserve',
      encodeReserveParam(issued.authorisation, issued.signature), 'child purchase reserve');
    const reservationId = statusBefore.nextReservationId;
    const settle = await spendWalletUpdate('settle',
      encodeReservationIdParam(reservationId), 'child purchase settle');
    const statusAfter = await readStatus();
    const budgetAfter = await readBudget();
    state.purchase = {
      amountMicroCcd: AMOUNT_MICROCCD.toString(), merchant: MERCHANT_ADDRESS,
      reservationId: reservationId.toString(),
      reserveTxHash: reserve.txHash, reserveFeeMicroCcd: reserve.costMicroCcd.toString(),
      settleTxHash: settle.txHash, settleFeeMicroCcd: settle.costMicroCcd.toString(),
      contractBalanceBeforeMicroCcd: statusBefore.balanceMicroCcd.toString(),
      contractBalanceAfterMicroCcd: statusAfter.balanceMicroCcd.toString(),
      merchantBalanceAfterMicroCcd: (await fetchBalanceMicroCcd(MERCHANT_ADDRESS, WALLET_PROXY_URL)).toString(),
      budgetAfter: budgetJson(budgetAfter),
      authorisationExpiresAt: issued.expiresAt,
    };
    save();
    console.log(`purchase settled: contract ${ccd(statusBefore.balanceMicroCcd)} -> ${ccd(statusAfter.balanceMicroCcd)}`);
  }

  // -- Step 4: pre-sign second authorisation, revoke in contract, reject -
  if (!state.rejectedReserve) {
    const issued = await issueAuth('revocation-demo-second-purchase');
    if (issued.kind !== 'allow') throw new Error(`pre-signed authorisation not issued: ${JSON.stringify(issued)}`);
    state.preSigned = {
      resourceId: 'revocation-demo-second-purchase',
      amountMicroCcd: AMOUNT_MICROCCD.toString(), merchant: MERCHANT_ADDRESS,
      expiresAt: issued.expiresAt, signedWhileAuthorityValid: true,
    };
    save();
    const contractBefore = (await readStatus()).balanceMicroCcd;
    const merchantBefore = await fetchBalanceMicroCcd(MERCHANT_ADDRESS, WALLET_PROXY_URL);
    const revoke = await spendWalletUpdate('revoke',
      encodeGetBudgetParam(12802, 0, BigInt(CHILD_TOKEN)), 'revoke child in contract');
    state.contractRevokeTxHash = revoke.txHash;
    state.contractRevokeCostMicroCcd = revoke.costMicroCcd.toString();
    save();
    const rejected = await spendWalletUpdate('reserve',
      encodeReserveParam(issued.authorisation, issued.signature),
      'pre-signed reserve after contract revocation', false);
    const contractAfter = (await readStatus()).balanceMicroCcd;
    const merchantAfter = await fetchBalanceMicroCcd(MERCHANT_ADDRESS, WALLET_PROXY_URL);
    if (rejected.outcome === 'success') throw new Error('reserve SUCCEEDED after contract revocation — enforcement failed');
    state.rejectedReserve = {
      txHash: rejected.txHash, outcome: rejected.outcome,
      rejectReason: rejected.rejectReason ?? null,
      feeMicroCcd: rejected.costMicroCcd.toString(),
      contractBalanceBeforeMicroCcd: contractBefore.toString(),
      contractBalanceAfterMicroCcd: contractAfter.toString(),
      merchantBalanceBeforeMicroCcd: merchantBefore.toString(),
      merchantBalanceAfterMicroCcd: merchantAfter.toString(),
      fundsMoved: contractBefore !== contractAfter || merchantBefore !== merchantAfter,
    };
    save();
    console.log(`pre-signed reserve rejected on chain; contract balance unchanged ${ccd(contractAfter)}`);
  }

  // -- Step 5: anchor parent revocation; verifier denies -----------------
  if (!state.parentRevocationAnchorTxHash) {
    const data = revocationPayload({
      type: 'rootline/revoke/1',
      passportFingerprint: parent.fingerprint,
      revokedBy: FACILITATOR_ADDRESS,
      revokedAt: '',
      reason: 'parent authority revoked (spending demo)',
    });
    const anchor = await facilitatorTx(AccountTransactionType.RegisterData,
      { data: new DataBlob(toArrayBuffer(data)) }, 'anchor parent passport revocation');
    state.parentRevocationAnchorTxHash = anchor.txHash;
    state.parentRevocationAnchorCostMicroCcd = anchor.costMicroCcd.toString();
    save();
  }
  if (!state.verifyAfter) {
    let decision;
    for (let i = 0; i < 18; i++) {
      decision = await verifyChainAgainstRegistry(registry, childAddress, 'MAKE_PURCHASE', 1, [child, parent]);
      if (decision.decision === 'DENY') break;
      console.log(`verifier not DENY yet (${decision.reason}); retrying (revocation indexing lag)`);
      await sleep(10000);
    }
    if (!decision || decision.decision !== 'DENY') throw new Error(`verifier did not DENY after parent revocation: ${decision?.reason}`);
    state.verifyAfter = { decision: decision.decision, reason: decision.reason, explanation: decision.explanation };
    const issued = await issueAuth('revocation-demo-third-purchase');
    state.authorisationAfter = issued.kind === 'allow'
      ? { kind: 'allow', unexpected: true }
      : { kind: issued.kind, reason: 'reason' in issued ? issued.reason : issued.error, explanation: issued.explanation };
    state.balancesAfter = {
      merchantMicroCcd: (await fetchBalanceMicroCcd(MERCHANT_ADDRESS, WALLET_PROXY_URL)).toString(),
      contractMicroCcd: (await readStatus()).balanceMicroCcd.toString(),
    };
    state.budgetAfter = budgetJson(await readBudget());
    state.completedAt = new Date().toISOString();
    save();
    console.log(`verifier after: DENY (${decision.reason}); authorisation: ${JSON.stringify(state.authorisationAfter)}`);
  }

  console.log('=== REVOCATION AGAINST SPENDING DEMO COMPLETE ===');
  console.log(`parent token ${PARENT_TOKEN} passport ${parent.passportId}; child token ${CHILD_TOKEN} passport ${child.passportId}`);
  console.log(`purchase settle tx ${String(state.purchase?.['settleTxHash'])}`);
  console.log(`rejected reserve tx ${String(state.rejectedReserve?.['txHash'])}`);
  console.log(`parent revocation anchor tx ${state.parentRevocationAnchorTxHash}`);
  console.log(`evidence: ${STATE_PATH}`);
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error('revocation-spending-demo failed:', message.replace(/[0-9a-f]{128}/gi, '[redacted]'));
  process.exit(1);
});
