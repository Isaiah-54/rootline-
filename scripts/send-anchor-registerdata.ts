/**
 * Send ONE RegisterData anchor for the procurement passport (token 1703)
 * from the facilitator account, via NATIVE gRPC.
 *
 * Authorised: Isaiah, 2026-12-03 ~21:45 WAT (widget tap: "Yes, send the
 * anchor from the facilitator account"). Exactly ONE transaction.
 *
 * Why native gRPC: the Concordium mobile wallet cannot send the
 * registerData transaction type over WalletConnect, and the gRPC-web
 * client in src/registry/client.ts hangs on POSTs from this VM.
 * The facilitator account was deployed via native gRPC, so it can send
 * from here. All SDK imports come from '@concordium/web-sdk' so the
 * types match the native ConcordiumGRPCNodeClient.
 *
 * Payload (154 bytes, under the 256-byte limit), same shape as
 * anchorPayload() in src/registry/client.ts:
 *   {"type":"rootline/passport/1",
 *    "passportId":"rl_14d9c8dee5a14670",
 *    "passportFingerprint":"14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64"}
 * The fingerprint is verified from the on-chain metadata tx c1fe24af…
 * (block 51628721). passportId is "rl_" + the first 16 hex of the
 * fingerprint, per src/passport/canonical.ts.
 *
 * The facilitator private key is read from demo-accounts/facilitator-key.json
 * and used only as the signer. It is NEVER printed, never put in a
 * command string, never written anywhere. The key file stores the 128-hex
 * Ed25519 secret key (seed + public key); the signer takes the first
 * 64 hex chars (the seed) — same as the x402 runner.
 *
 * Safety: fee is estimated first; abort if it exceeds 10 CCD. On any
 * failure after submission, report the state and do NOT resend.
 *
 * Usage:
 *   npx tsx scripts/send-anchor-registerdata.ts [fingerprint] [passportId]
 * Defaults (no args) are the procurement passport (token 1703).
 * Research (token 1704): ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622 rl_ed39512499a283a6
 * Price comparison (token 1705): 0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b rl_0f157c3faa5f21c0
 * The fingerprint must match the one already on chain as token metadata
 * (verified from the metadata tx before sending).
 */
import { readFileSync } from 'node:fs';
import {
  AccountAddress,
  AccountTransactionType,
  buildBasicAccountSigner,
  convertEnergyToMicroCcd,
  DataBlob,
  getEnergyCost,
  signTransaction,
  TransactionExpiry,
} from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import { parseAnchorPayload, REGISTER_DATA_MAX_BYTES } from '../src/registry/client.js';

const GRPC_HOST = 'grpc.testnet.concordium.com';
const GRPC_PORT = 20000;
const FACILITATOR_ADDRESS = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const KEY_FILE = 'demo-accounts/facilitator-key.json';
const FINGERPRINT =
  process.argv[2] ?? '14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64';
const PASSPORT_ID = process.argv[3] ?? 'rl_14d9c8dee5a14670';
if (!/^[0-9a-f]{64}$/i.test(FINGERPRINT)) {
  throw new Error('fingerprint argument must be 64 hex characters.');
}
if (!/^rl_[0-9a-f]{16}$/i.test(PASSPORT_ID)) {
  throw new Error('passportId argument must be rl_ + 16 hex characters.');
}
if (PASSPORT_ID !== 'rl_' + FINGERPRINT.slice(0, 16)) {
  throw new Error('passportId must be rl_ + the first 16 hex of the fingerprint.');
}
const MAX_FEE_MICRO_CCD = 10_000_000n; // 10 CCD hard cap

/** Node Buffer -> ArrayBuffer slice (DataBlob takes an ArrayBuffer). */
function toArrayBuffer(bytes: Buffer): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function accountAmountMicroCcd(info: unknown): bigint | undefined {
  const amount = (info as { accountAmount?: unknown }).accountAmount;
  if (typeof amount === 'bigint') return amount;
  if (amount !== null && typeof amount === 'object') {
    const micro = (amount as { microCcdAmount?: unknown }).microCcdAmount;
    if (typeof micro === 'bigint') return micro;
  }
  return undefined;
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

function asHex(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value !== null && typeof value === 'object') {
    const obj = value as { hash?: unknown; toString?: unknown };
    if (typeof obj.hash === 'string') return obj.hash;
    if (typeof obj.toString === 'function') {
      const text = obj.toString();
      if (typeof text === 'string' && /^[0-9a-f]+$/i.test(text)) return text;
    }
  }
  return String(value ?? '');
}

async function main(): Promise<void> {
  // Payload: exact anchorPayload() shape, verified fingerprint.
  const payloadJson = JSON.stringify({
    type: 'rootline/passport/1',
    passportId: PASSPORT_ID,
    passportFingerprint: FINGERPRINT,
  });
  const data = Buffer.from(payloadJson, 'utf8');
  if (data.length > REGISTER_DATA_MAX_BYTES) {
    throw new Error(`anchor payload ${data.length} bytes exceeds ${REGISTER_DATA_MAX_BYTES}`);
  }
  const parsed = parseAnchorPayload(data);
  if (
    parsed === null ||
    parsed.type !== 'rootline/passport/1' ||
    parsed.passportId !== PASSPORT_ID ||
    parsed.passportFingerprint !== FINGERPRINT
  ) {
    throw new Error('anchor payload does not parse back to the expected values; refusing to send.');
  }
  console.log(`anchor payload OK: ${data.length} bytes, passportId ${PASSPORT_ID}`);

  // Key file: read only, never print.
  const keyFile = JSON.parse(readFileSync(KEY_FILE, 'utf8')) as {
    publicKey: string;
    privateKey: string;
  };
  if (!keyFile.publicKey || !keyFile.privateKey || keyFile.privateKey.length !== 128) {
    throw new Error(`${KEY_FILE} is not a 128-hex-char Ed25519 secret key file.`);
  }
  const signerKeyHex = keyFile.privateKey.slice(0, 64);

  const client = new ConcordiumGRPCNodeClient(GRPC_HOST, GRPC_PORT, credentials.createSsl());

  // Safety 1: the key file must belong to the facilitator account.
  const info = await client.getAccountInfo(AccountAddress.fromJSON(FACILITATOR_ADDRESS));
  const verifyKeys = accountVerifyKeys(info);
  if (!verifyKeys.includes(keyFile.publicKey)) {
    throw new Error(
      'facilitator key file public key is NOT on the facilitator account; refusing to sign.',
    );
  }
  const balanceBefore = accountAmountMicroCcd(info);
  console.log(
    `facilitator account EXISTS on chain. Balance before: ${
      balanceBefore !== undefined ? (Number(balanceBefore) / 1e6).toFixed(6) + ' CCD' : 'unknown'
    }`,
  );

  // Safety 2: estimate the fee first; abort if it exceeds 10 CCD.
  const blob = new DataBlob(toArrayBuffer(data));
  const energy = getEnergyCost(AccountTransactionType.RegisterData, { data: blob });
  const params = await client.getBlockChainParameters();
  const estimatedFee = convertEnergyToMicroCcd(energy, params).microCcdAmount;
  console.log(`estimated fee: ${(Number(estimatedFee) / 1e6).toFixed(6)} CCD`);
  if (estimatedFee > MAX_FEE_MICRO_CCD) {
    throw new Error(
      `estimated fee ${(Number(estimatedFee) / 1e6).toFixed(6)} CCD exceeds the 10 CCD cap; not sending.`,
    );
  }

  // Build, sign, send — exactly ONE transaction.
  const next = await client.getNextAccountNonce(AccountAddress.fromJSON(FACILITATOR_ADDRESS));
  const transaction = {
    type: AccountTransactionType.RegisterData,
    header: {
      sender: AccountAddress.fromJSON(FACILITATOR_ADDRESS),
      nonce: next.nonce,
      expiry: TransactionExpiry.fromDate(new Date(Date.now() + 10 * 60 * 1000)),
    },
    payload: { data: blob },
  };
  const signature = await signTransaction(
    transaction,
    buildBasicAccountSigner(signerKeyHex),
  );
  const txHash = await client.sendAccountTransaction(transaction, signature);
  console.log(`RegisterData submitted. Transaction hash: ${txHash}`);
  console.log(`CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=${txHash}`);

  const inBlock = await client.waitForTransactionFinalization(txHash, 120_000);
  const summary = inBlock.summary as unknown as {
    status?: string;
    cost?: { microCcdAmount?: bigint };
    dataRegistered?: { data?: string };
  };
  const blockHash = asHex((inBlock as unknown as { blockHash?: unknown }).blockHash);
  console.log(`finalised in block: ${blockHash}`);
  console.log(`summary status: ${summary.status ?? 'unknown'}`);
  const costMicroCcd = summary.cost?.microCcdAmount ?? 0n;
  console.log(`fee paid: ${(Number(costMicroCcd) / 1e6).toFixed(6)} CCD`);

  // Read-back: the finalised transaction must be a RegisterData carrying
  // this exact anchor payload.
  let registeredData: string | undefined = summary.dataRegistered?.data;
  if (registeredData === undefined) {
    const status = await client.getBlockItemStatus(txHash);
    const outcomes = (status as unknown as { outcomes?: { summary?: { dataRegistered?: { data?: string } } }[] }).outcomes;
    registeredData = outcomes?.[0]?.summary?.dataRegistered?.data;
  }
  let payloadMatches = false;
  if (registeredData !== undefined) {
    const readBack = parseAnchorPayload(
      Buffer.from(registeredData.replace(/^0x/, ''), 'hex'),
    );
    payloadMatches =
      readBack !== null &&
      readBack.type === 'rootline/passport/1' &&
      readBack.passportId === PASSPORT_ID &&
      readBack.passportFingerprint === FINGERPRINT;
  }
  console.log(`payload read-back matches: ${payloadMatches ? 'YES' : 'NO'}`);

  const after = await client.getAccountInfo(AccountAddress.fromJSON(FACILITATOR_ADDRESS));
  const balanceAfter = accountAmountMicroCcd(after);
  console.log(
    `facilitator balance after: ${
      balanceAfter !== undefined ? (Number(balanceAfter) / 1e6).toFixed(6) + ' CCD' : 'unknown'
    }`,
  );

  if (!payloadMatches) {
    throw new Error(
      'transaction finalised but the RegisterData payload read-back did not match; see above.',
    );
  }
  console.log('ANCHOR DONE: one RegisterData transaction finalised, payload verified on chain.');
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  // Never leak key material: redact any 64/128-hex run just in case.
  console.error(
    'send-anchor failed:',
    message.replace(/[0-9a-f]{64,128}/gi, '[redacted]'),
  );
  process.exit(1);
});
