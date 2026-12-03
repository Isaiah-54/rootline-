/**
 * Deploy the x402 facilitator credential (Path B) via NATIVE gRPC.
 *
 * Context: Path A (second account in the Concordium Wallet app) is blocked —
 * the wallet app screen goes blank when creating a second account. So the
 * facilitator account is created from the script-side mock identity instead.
 *
 * Identity: the FIRST identity request (identityIndex 0, idCredPub a79ed8e9…)
 * was already submitted to the id-service during its 2026-12-03 ~11:45–12:00
 * flap, so the id-service now rejects it as "Duplicate idCredPub". A fresh
 * identity request was built from the same seed with identityIndex 1
 * (idCredPub 8963c828…), the mock-IDP form was submitted with curl, and the
 * identity object was saved to state/identity-object.json.
 *
 * Credential: built with createCredentialPayloadNoSeed so the credential's
 * public key is the facilitator keypair (demo-accounts/facilitator-key.json),
 * NOT a seed-derived key — the facilitator server signs sponsored
 * transactions with that key. Credential number 0: this is the FIRST
 * credential under the fresh identity (the task's "index 1" assumed the
 * old identity, where 0 was reserved for the human account; that identity
 * is burned, so 0 is correct here).
 *
 * Submission: native gRPC (ConcordiumGRPCNodeClient, grpc.testnet.concordium.com:20000,
 * TLS) — do NOT use the gRPC-web client in src/registry/client.ts, whose
 * POSTs hang from this VM.
 *
 * Output: demo-accounts/facilitator-account.json (address, credId, tx hash;
 * no secrets). The facilitator private key stays in
 * demo-accounts/facilitator-key.json only.
 *
 * Usage:
 *   npx tsx scripts/deploy-facilitator-credential.ts
 */
import { readFileSync, writeFileSync } from 'node:fs';
import nacl from 'tweetnacl';
import {
  AccountAddress,
  AttributesKeys,
  ConcordiumHdWallet,
  createCredentialPayloadNoSeed,
  getAccountAddress,
  getCredentialDeploymentSignDigest,
  serializeCredentialDeploymentPayload,
  TransactionExpiry,
} from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import type {
  ArInfo,
  CryptographicParameters,
  IdentityObjectV1,
  IpInfo,
} from '@concordium/web-sdk';

const WALLET_PROXY = 'https://wallet-proxy.testnet.concordium.com';
const GRPC_HOST = 'grpc.testnet.concordium.com';
const GRPC_PORT = 20000;
const IP_IDENTITY = 0;
const IDENTITY_INDEX = 1; // fresh identity; index 0's request is burned (Duplicate idCredPub)
const SEED_FILE = 'demo-accounts/identity-seed.json';
const REQUEST_FILE = 'state/identity-request.json';
const IDENTITY_OBJECT_FILE = 'state/identity-object.json';

// Role: facilitator (default) or payer. A payer is a second credential
// under the same identity (credNumber 1) with its own throwaway keypair,
// used as the x402 sender in the end-to-end test.
function arg(name: string): string | undefined {
  const i = process.argv.indexOf(name);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}
const ROLE = arg('--role') ?? 'facilitator';
const CRED_NUMBER = Number(arg('--cred-number') ?? (ROLE === 'payer' ? '1' : '0'));
const KEY_FILE =
  arg('--key-file') ?? `demo-accounts/${ROLE}-key.json`;
const ACCOUNT_FILE =
  arg('--account-file') ?? `demo-accounts/${ROLE}-account.json`;

const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');

async function getJson(url: string): Promise<unknown> {
  const res = await fetch(url, { signal: AbortSignal.timeout(20000) });
  if (!res.ok) throw new Error(`GET ${url} failed: ${res.status}`);
  return res.json() as Promise<unknown>;
}

async function main(): Promise<void> {
  const seed = (JSON.parse(readFileSync(SEED_FILE, 'utf8')) as { seed: string }).seed;
  if (!seed || seed.length !== 128) throw new Error(`${SEED_FILE} is not a 128-hex-char seed.`);
  const idObject = JSON.parse(readFileSync(IDENTITY_OBJECT_FILE, 'utf8')) as IdentityObjectV1;
  if (!('preIdentityObject' in idObject)) {
    throw new Error(`${IDENTITY_OBJECT_FILE} is not an identity object (no preIdentityObject).`);
  }
  const facKey = JSON.parse(readFileSync(KEY_FILE, 'utf8')) as {
    publicKey: string;
    privateKey: string;
  };
  if (!facKey.publicKey || !facKey.privateKey) throw new Error(`${KEY_FILE} is incomplete.`);

  const wallet = ConcordiumHdWallet.fromHex(seed, 'Testnet');

  // Sanity: the identity object's idCredPub must match the identity
  // request that was issued for identityIndex 1. (idCredPub is NOT a
  // plain Ed25519 public key of idCredSec, so it cannot be re-derived
  // with nacl; the request file is the SDK's own derivation.)
  const request = JSON.parse(readFileSync(REQUEST_FILE, 'utf8')) as {
    value: { idCredPub: string };
  };
  const requestPub = request.value.idCredPub;
  const objectPub = (
    idObject.preIdentityObject as unknown as { idCredPub: string }
  ).idCredPub;
  if (requestPub !== objectPub) {
    throw new Error(
      `idCredPub mismatch: identity request ${requestPub.slice(0, 16)}… != ` +
        `identity object ${objectPub.slice(0, 16)}…. Wrong seed or identity index.`,
    );
  }
  console.log('idCredPub matches the identity request for identityIndex 1.');

  // Live IP info + cryptographic parameters (GETs work from this VM).
  const ipInfoData = (await getJson(`${WALLET_PROXY}/v1/ip_info`)) as Array<{
    ipInfo: IpInfo;
    arsInfos: Record<string, ArInfo>;
  }>;
  const entry = ipInfoData.find((e) => e.ipInfo.ipIdentity === IP_IDENTITY);
  if (!entry) throw new Error(`testnet IP ${IP_IDENTITY} not found in ip_info`);
  const { ipInfo, arsInfos } = entry;
  const globalData = (await getJson(`${WALLET_PROXY}/v0/global`)) as {
    value: CryptographicParameters;
  };
  const globalContext = globalData.value;
  if (!globalContext?.onChainCommitmentKey) {
    throw new Error('cryptographic parameters missing onChainCommitmentKey');
  }

  // NoSeed inputs, all derived from the seed (never printed).
  const idCredSec = wallet.getIdCredSec(IP_IDENTITY, IDENTITY_INDEX);
  const prfKey = wallet.getPrfKey(IP_IDENTITY, IDENTITY_INDEX);
  const sigRetrievelRandomness = wallet.getSignatureBlindingRandomness(
    IP_IDENTITY,
    IDENTITY_INDEX,
  );
  const attributeNames = Object.keys(AttributesKeys).filter((k) => Number.isNaN(Number(k)));
  const attributeRandomness = {} as Record<AttributesKeys, string>;
  for (const name of attributeNames) {
    const attrValue = (AttributesKeys as unknown as Record<string, number>)[name] as never;
    attributeRandomness[name as unknown as AttributesKeys] = hex(
      wallet.getAttributeCommitmentRandomness(
        IP_IDENTITY,
        IDENTITY_INDEX,
        CRED_NUMBER,
        attrValue,
      ),
    );
  }

  // The credential's public key is the role keypair, so the role's
  // server/test can sign with its key.
  const credentialPublicKeys = {
    keys: { 0: { schemeId: 'Ed25519', verifyKey: facKey.publicKey } },
    threshold: 1,
  };

  const expiry = TransactionExpiry.fromDate(new Date(Date.now() + 60 * 60 * 1000));
  const payload = createCredentialPayloadNoSeed(
    {
      ipInfo,
      globalContext,
      arsInfos,
      idObject,
      revealedAttributes: [],
      credNumber: CRED_NUMBER,
      idCredSec: hex(idCredSec),
      prfKey: hex(prfKey),
      sigRetrievelRandomness: hex(sigRetrievelRandomness),
      credentialPublicKeys,
      attributeRandomness,
    },
    expiry,
  );

  const unsignedCdi = (
    payload as unknown as { unsignedCdi: { credId: string } }
  ).unsignedCdi;
  const credId = unsignedCdi.credId;
  const address = getAccountAddress(credId).address;
  // Cross-check: credId depends only on identity + credential number.
  const derivedCredId = hex(
    wallet.getCredentialId(IP_IDENTITY, IDENTITY_INDEX, CRED_NUMBER, {
      onChainCommitmentKey: globalContext.onChainCommitmentKey,
    }),
  );
  console.log('payload credId:      ', credId);
  console.log('seed-derived credId: ', derivedCredId);
  if (credId !== derivedCredId) {
    throw new Error('credId mismatch between payload and seed derivation; refusing to submit.');
  }
  console.log(`${ROLE} account address (to be created):`, address);

  // Sign the deployment digest with the role private key.
  const digest = getCredentialDeploymentSignDigest(payload);
  const signature = hex(
    nacl.sign.detached(digest, Buffer.from(facKey.privateKey, 'hex')),
  );

  // Serialize the signed deployment and submit via native gRPC (V2 API:
  // raw serialized payload + expiry; the node returns the tx hash).
  const rawPayload = serializeCredentialDeploymentPayload([signature], payload);
  const client = new ConcordiumGRPCNodeClient(
    GRPC_HOST,
    GRPC_PORT,
    credentials.createSsl(),
  );
  const txHash = await client.sendCredentialDeploymentTransaction(rawPayload, expiry);
  console.log('credential deployment submitted, transaction:', txHash);
  console.log(
    'CCDExplorer: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=' + txHash,
  );

  await client.waitForTransactionFinalization(txHash, 120_000);
  console.log('credential deployment finalised.');

  const info = await client.getAccountInfo(AccountAddress.fromJSON(address));
  const balance = (info as unknown as { accountAmount?: { microCcdAmount?: bigint } }).accountAmount?.microCcdAmount;
  console.log(
    'account EXISTS on chain. Balance (microCCD):',
    balance !== undefined ? balance.toString() : 'unknown',
  );

  writeFileSync(
    ACCOUNT_FILE,
    JSON.stringify(
      {
        address,
        credId,
        identityIndex: IDENTITY_INDEX,
        credNumber: CRED_NUMBER,
        transactionHash: txHash,
        createdAt: new Date().toISOString(),
      },
      null,
      2,
    ) + '\n',
  );
  console.log(`account record written to ${ACCOUNT_FILE} (no secrets)`);
  console.log(`NEXT: fund the ${ROLE} account from the human wallet, then restart the dataset service.`);
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error(
    'deploy-credential failed:',
    message.replace(/[0-9a-f]{128}/gi, '[seed redacted]'),
  );
  process.exit(1);
});
