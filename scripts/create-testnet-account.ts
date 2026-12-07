/**
 * Create a Concordium TESTNET account with NO KYC, for the ROOTLINE
 * outside-buyer test.
 *
 * Testnet only. No KYC, no documents, no real personal data: the
 * Concordium testnet identity provider issues test identities without
 * verifying anything, and this script submits plain test attributes
 * (Test Buyer, TEST-DOC numbers) to its mock form. Nothing here works
 * on mainnet and no real value is involved.
 *
 * What it does, all from your own machine:
 *   1. Generates fresh seeds locally and saves them to
 *      buyer-account-seed.json (chmod 600) in the current directory.
 *      The seeds are NEVER printed. Never paste that file into chat,
 *      an issue, or a commit; anyone holding it can spend the account.
 *   2. Builds a testnet identity request and submits it to the mock
 *      testnet identity provider (no document check).
 *   3. Deploys credential 0, creating your account on testnet.
 *   4. Claims the one-time 20,000 test CCD faucet drop and verifies
 *      the balance.
 *   5. Prints your address, balance, and the exact buyer command.
 *      The buyer command reads the seed from the file; it does not
 *      print it.
 *
 * Run (from a clone of this repo, after npm install):
 *   npx tsx scripts/create-testnet-account.ts
 *
 * If buyer-account-seed.json already exists the script refuses to
 * overwrite it, so an existing account is never stranded. Move the
 * old file aside first if you really want a second account.
 */
import { randomBytes } from 'node:crypto';
import { chmodSync, existsSync, writeFileSync } from 'node:fs';
import nacl from 'tweetnacl';
import {
  AccountAddress,
  AttributesKeys,
  ConcordiumHdWallet,
  createCredentialPayloadNoSeed,
  createIdentityRequest,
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
const ID_SERVICE = 'https://id-service.testnet.concordium.com/api/v1/identity';
const IP_IDENTITY = 0; // Concordium testnet identity provider
const IDENTITY_INDEX = 0;
const CRED_NUMBER = 0;
const AR_THRESHOLD = 2;
const SEED_FILE = 'buyer-account-seed.json';
const ACCOUNT_FILE = 'buyer-account.json';

const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

async function getJson(url: string): Promise<unknown> {
  const res = await fetch(url, { signal: AbortSignal.timeout(30000) });
  if (!res.ok) throw new Error(`GET ${url} failed: ${res.status}`);
  return res.json() as Promise<unknown>;
}

/** Follow one redirect manually; returns the Location header. */
async function redirectLocation(url: string, init?: RequestInit): Promise<string> {
  const res = await fetch(url, { ...init, redirect: 'manual', signal: AbortSignal.timeout(60000) });
  const location = res.headers.get('location');
  if (!location) {
    throw new Error(`Expected a redirect from ${url}, got HTTP ${res.status}.`);
  }
  if (location.includes('#error=')) {
    throw new Error(`Identity provider refused: ${decodeURIComponent(location.split('#error=')[1])}`);
  }
  return location;
}

async function main(): Promise<void> {
  if (existsSync(SEED_FILE)) {
    console.error(
      `${SEED_FILE} already exists. Refusing to overwrite it: that file controls ` +
        'an existing account. Move it aside first if you want a new account.',
    );
    process.exit(1);
  }

  // Fresh local seeds. identitySeed (64 bytes) drives the identity and
  // credential derivation; signingSeed (32 bytes) is the account
  // signing key the buyer script uses as BUYER_SEED. Saved once,
  // chmod 600, never printed.
  const identitySeed = randomBytes(64).toString('hex');
  const signingSeed = randomBytes(32).toString('hex');
  writeFileSync(
    SEED_FILE,
    JSON.stringify({ identitySeed, signingSeed, network: 'concordium-testnet' }, null, 2) + '\n',
    { mode: 0o600 },
  );
  chmodSync(SEED_FILE, 0o600);
  console.log(`Seeds generated locally and saved to ${SEED_FILE} (chmod 600, not printed).`);

  // Identity provider info + cryptographic parameters.
  const ipInfoData = (await getJson(`${WALLET_PROXY}/v1/ip_info`)) as Array<{
    ipInfo: IpInfo;
    arsInfos: Record<string, ArInfo>;
  }>;
  const entry = ipInfoData.find((e) => e.ipInfo.ipIdentity === IP_IDENTITY);
  if (!entry) throw new Error(`Testnet identity provider ${IP_IDENTITY} not found.`);
  const { ipInfo, arsInfos } = entry;
  const globalData = (await getJson(`${WALLET_PROXY}/v0/global`)) as {
    value: CryptographicParameters;
  };
  const globalContext = globalData.value;
  if (!globalContext?.onChainCommitmentKey) {
    throw new Error('Cryptographic parameters missing onChainCommitmentKey.');
  }
  console.log('Identity provider:', ipInfo.ipDescription.name, '(testnet, no KYC).');

  // Identity request, then the mock issuance flow:
  //   GET id-service issuance URL  -> redirect to the mock form
  //   GET form, read its hidden fields
  //   POST form with test attributes -> redirect to id-service create
  //   GET create                   -> redirect with code_uri
  //   GET code_uri                 -> issued identity object
  const request = createIdentityRequest({
    ipInfo,
    globalContext,
    arsInfos,
    arThreshold: AR_THRESHOLD,
    seed: identitySeed,
    net: 'Testnet',
    identityIndex: IDENTITY_INDEX,
  });
  const params = new URLSearchParams({
    scope: 'identity',
    response_type: 'code',
    redirect_uri: 'ConcordiumRedirectToken',
    state: JSON.stringify({ idObjectRequest: request }),
  });
  const formUrl = await redirectLocation(`${ID_SERVICE}?${params.toString()}`);
  const formRes = await fetch(formUrl, { signal: AbortSignal.timeout(60000) });
  if (!formRes.ok) throw new Error(`Mock identity form failed: HTTP ${formRes.status}`);
  const formHtml = await formRes.text();
  const fields: Record<string, string> = {};
  for (const tag of formHtml.match(/<input[^>]*type="hidden"[^>]*>/gs) ?? []) {
    const name = tag.match(/name="([^"]+)"/)?.[1];
    const value = tag.match(/value="([^"]*)"/)?.[1] ?? '';
    if (name) fields[name] = value;
  }
  if (!fields.id_cred_pub || !fields.id_cred_pub_signature) {
    throw new Error('Mock identity form did not carry the expected hidden fields.');
  }
  const expiryDate = new Date();
  expiryDate.setFullYear(expiryDate.getFullYear() + 10);
  const expiry = `${expiryDate.getFullYear()}-${String(expiryDate.getMonth() + 1).padStart(2, '0')}`;
  Object.assign(fields, {
    firstName: 'Test',
    lastName: 'Buyer',
    sex: '9',
    dob: '19900101',
    countryOfResidence: 'DK',
    nationality: 'DK',
    idDocType: '0',
    idDocNo: 'TEST-DOC-000001',
    idDocIssuer: 'DK',
    idDocIssuedAt: '20240101',
    idDocExpiresAt: '20310101',
    nationalIdNo: 'TEST-N-000001',
    taxIdNo: 'TEST-T-000001',
    expiry,
  });
  const submitUrl = new URL('/api/submit', formUrl).toString();
  const createUrl = await redirectLocation(submitUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(fields).toString(),
  });
  const tokenRedirect = await redirectLocation(createUrl);
  const codeUri = tokenRedirect.split('#code_uri=')[1];
  if (!codeUri) throw new Error(`No code_uri in identity redirect: ${tokenRedirect.slice(0, 120)}`);
  const issued = (await getJson(decodeURIComponent(codeUri))) as {
    status?: string;
    token?: { identityObject?: { value?: IdentityObjectV1 } };
  };
  const idObject = issued.token?.identityObject?.value;
  if (issued.status !== 'done' || !idObject || !('preIdentityObject' in idObject)) {
    throw new Error(`Identity issuance did not complete (status: ${issued.status ?? 'unknown'}).`);
  }
  console.log('Test identity issued (no documents were checked).');

  // Credential 0 with the signing-seed keypair as the account key, so
  // the buyer script can sign with BUYER_SEED = signingSeed.
  const wallet = ConcordiumHdWallet.fromHex(identitySeed, 'Testnet');
  const keyPair = nacl.sign.keyPair.fromSeed(Buffer.from(signingSeed, 'hex'));
  const attributeNames = Object.keys(AttributesKeys).filter((k) => Number.isNaN(Number(k)));
  const attributeRandomness = {} as Record<AttributesKeys, string>;
  for (const name of attributeNames) {
    const attrValue = (AttributesKeys as unknown as Record<string, number>)[name] as never;
    attributeRandomness[name as unknown as AttributesKeys] = hex(
      wallet.getAttributeCommitmentRandomness(IP_IDENTITY, IDENTITY_INDEX, CRED_NUMBER, attrValue),
    );
  }
  const expiryTx = TransactionExpiry.fromDate(new Date(Date.now() + 60 * 60 * 1000));
  const payload = createCredentialPayloadNoSeed(
    {
      ipInfo,
      globalContext,
      arsInfos,
      idObject,
      revealedAttributes: [],
      credNumber: CRED_NUMBER,
      idCredSec: hex(wallet.getIdCredSec(IP_IDENTITY, IDENTITY_INDEX)),
      prfKey: hex(wallet.getPrfKey(IP_IDENTITY, IDENTITY_INDEX)),
      sigRetrievelRandomness: hex(
        wallet.getSignatureBlindingRandomness(IP_IDENTITY, IDENTITY_INDEX),
      ),
      credentialPublicKeys: {
        keys: { 0: { schemeId: 'Ed25519', verifyKey: hex(keyPair.publicKey) } },
        threshold: 1,
      },
      attributeRandomness,
    },
    expiryTx,
  );
  const credId = (payload as unknown as { unsignedCdi: { credId: string } }).unsignedCdi.credId;
  const address = getAccountAddress(credId).address;
  const signature = hex(
    nacl.sign.detached(getCredentialDeploymentSignDigest(payload), keyPair.secretKey),
  );
  const client = new ConcordiumGRPCNodeClient(
    'grpc.testnet.concordium.com',
    20000,
    credentials.createSsl(),
  );
  const txHash = await client.sendCredentialDeploymentTransaction(
    serializeCredentialDeploymentPayload([signature], payload),
    expiryTx,
  );
  console.log('Account creation submitted:', txHash.toString());
  await client.waitForTransactionFinalization(txHash, 180_000);
  const info = await client.getAccountInfo(AccountAddress.fromJSON(address));
  if (!info) throw new Error('Account not found on chain after finalisation.');
  console.log('Account created:', address);

  writeFileSync(
    ACCOUNT_FILE,
    JSON.stringify(
      { address, credId, transactionHash: txHash.toString(), createdAt: new Date().toISOString() },
      null,
      2,
    ) + '\n',
  );

  // One-time faucet drop: 20,000 test CCD.
  const faucetRes = await fetch(`${WALLET_PROXY}/v0/testnetGTUDrop/${address}`, {
    method: 'PUT',
    signal: AbortSignal.timeout(60000),
  });
  if (!faucetRes.ok) throw new Error(`Faucet claim failed: HTTP ${faucetRes.status}`);
  console.log('Faucet drop claimed, waiting for it to land...');
  let balanceMicro = 0n;
  for (let attempt = 0; attempt < 30; attempt++) {
    await sleep(5000);
    const balance = (await getJson(`${WALLET_PROXY}/v0/accBalance/${address}`)) as {
      finalizedBalance?: { accountAmount?: string };
    };
    balanceMicro = BigInt(balance.finalizedBalance?.accountAmount ?? '0');
    if (balanceMicro > 0n) break;
  }
  if (balanceMicro === 0n) {
    throw new Error('Faucet drop did not land within 150 seconds; check the account later.');
  }
  console.log(`Balance: ${Number(balanceMicro) / 1_000_000} test CCD`);
  console.log('');
  console.log('Now run the outside-buyer purchase (reads the seed file, never prints it):');
  console.log('');
  console.log(
    `BUYER_ADDRESS=${address} BUYER_SEED=$(node -e "console.log(JSON.parse(require('fs').readFileSync('${SEED_FILE}','utf8')).signingSeed)") npx tsx scripts/outside-buyer-buy.ts`,
  );
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error(
    'create-testnet-account failed:',
    message.replace(/[0-9a-f]{64,128}/gi, '[seed redacted]'),
  );
  process.exit(1);
});
