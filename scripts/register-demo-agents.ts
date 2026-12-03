/**
 * Register the three demo agents on the testnet registry and set up the
 * throwaway human account that plays the root principal. Day 2/3.
 * See ARCHITECTURE.md sections 10 and 12.2, BUILD_PLAN.md, and
 * docs/testnet-notes.md.
 *
 * Three stages, run in order (or one at a time with --stage N):
 *
 *   Stage 1, account: build a credential deployment from the mock
 *     identity object in state/identity-object.json (saved by the human
 *     step: submit the form at the id-service URL in
 *     state/identity-issuance-url.txt and save the returned identity
 *     object here), sign it with the account key derived from the seed
 *     in demo-accounts/identity-seed.json, and deploy it. Writes
 *     demo-accounts/human.json (the account signing key, chmod 600)
 *     and demo-accounts/human-account.json (address, credential id,
 *     deployment transaction hash).
 *   Stage 2, faucet: claim testnet CCD for the new account
 *     (PUT /v0/testnetGTUDrop/{address}) and verify the balance.
 *   Stage 3, agents: register the procurement, research and price
 *     comparison agents on the testnet registry, issue their passports,
 *     link each passport fingerprint into the agent metadata, anchor
 *     each fingerprint with RegisterData, and save the passports to
 *     the store (state/passports/) for the verifier and dashboard.
 *
 * The token id is only known AFTER registration, and the passport
 * fingerprint covers the token id, so the fingerprint cannot be the
 * register metadata_hash. Registration therefore happens first with
 * no metadata hash; the fingerprint is linked afterwards with a
 * metadata entry (key rootline-passport-fingerprint) and with the
 * RegisterData anchor, which is the authoritative link per
 * ARCHITECTURE.md section 3.2.
 *
 * Usage:
 *   npx tsx scripts/register-demo-agents.ts [--stage 1|2|3] [--all]
 *
 * Network: stage 1 and 3 write to the chain (gRPC-web POSTs), stage 2
 * is a PUT. From this VM all three hang (POST/PUT to Concordium
 * services do not complete); the script fails fast with a clear
 * message when a write times out, and prints exactly what to run
 * from a normal network instead. Reads (GET) work from this VM.
 */
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';import nacl from 'tweetnacl';
import {
  ConcordiumHdWallet,
  createCredentialPayload,
  getAccountAddress,
  getCredentialDeploymentSignDigest,
  TransactionExpiry,
} from '@concordium/web-sdk';
import type {
  ArInfo,
  CryptographicParameters,
  IdentityObjectV1,
  IpInfo,
} from '@concordium/web-sdk';
import {
  RegistryClient,
  encodeTokenAddress,
  tokenAddressString,
  tokenIdToHex,
} from '../src/registry/client.js';
import { issuePassport } from '../src/passport/issue.js';
import { fingerprint, passportBody } from '../src/passport/canonical.js';
import { PassportStore } from '../src/passport/store.js';
import type { Passport } from '../src/passport/types.js';

const WALLET_PROXY = 'https://wallet-proxy.testnet.concordium.com';
const IP_IDENTITY = 0;
const IDENTITY_INDEX = 0;
const CREDENTIAL_COUNTER = 0;
const SEED_FILE = 'demo-accounts/identity-seed.json';
const REQUEST_FILE = 'state/identity-request.json';
const IDENTITY_OBJECT_FILE = 'state/identity-object.json';
const HUMAN_KEY_FILE = 'demo-accounts/human.json';
const HUMAN_ACCOUNT_FILE = 'demo-accounts/human-account.json';
const AGENTS_KEY_FILE = 'demo-accounts/agents.json';
const DEMO_AGENTS_FILE = 'state/demo-agents.json';

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(name);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}

async function getJson(url: string): Promise<unknown> {
  const res = await fetch(url, { signal: AbortSignal.timeout(20000) });
  if (!res.ok) throw new Error(`GET ${url} failed: ${res.status}`);
  return res.json() as Promise<unknown>;
}

function readJson<T>(path: string): T {
  return JSON.parse(readFileSync(path, 'utf8')) as T;
}

function requireFile(path: string, why: string): void {
  if (!existsSync(path)) {
    throw new Error(
      `missing ${path}: ${why}. Run the earlier step first, or copy the file in place.`,
    );
  }
}

/** The throwaway human account: address + signing key hex. */
function loadHuman(): { address: string; keyHex: string } {
  requireFile(
    HUMAN_ACCOUNT_FILE,
    'stage 1 (account creation) has not run yet',
  );
  requireFile(HUMAN_KEY_FILE, 'stage 1 (account creation) has not run yet');
  const account = readJson<{ address: string }>(HUMAN_ACCOUNT_FILE);
  const key = readJson<{ privateKey: string }>(HUMAN_KEY_FILE);
  if (!account.address || !key.privateKey) {
    throw new Error(`${HUMAN_ACCOUNT_FILE} or ${HUMAN_KEY_FILE} is incomplete.`);
  }
  return { address: account.address, keyHex: key.privateKey };
}

// -- stage 1: create the human account from the mock identity ----------

async function stageAccount(): Promise<void> {
  requireFile(
    IDENTITY_OBJECT_FILE,
    'the identity object is missing. Submit the form at the URL in ' +
      'state/identity-issuance-url.txt (a browser step: the id-service ' +
      'form POST hangs from this VM) and save the returned identity ' +
      'object JSON to state/identity-object.json',
  );
  requireFile(SEED_FILE, 'the identity seed is missing; run scripts/create-identity-request.ts first');
  requireFile(REQUEST_FILE, 'the identity request is missing; run scripts/create-identity-request.ts first');

  const seed = (readJson<{ seed: string }>(SEED_FILE)).seed;
  if (!seed || seed.length !== 128) {
    throw new Error(`${SEED_FILE} does not hold a 128-hex-char seed.`);
  }
  const request = readJson<{ identityIndex?: number }>(REQUEST_FILE);
  const identityIndex = request.identityIndex ?? IDENTITY_INDEX;

  const rawObject = readJson<unknown>(IDENTITY_OBJECT_FILE);
  const idObject = (rawObject as { idObject?: IdentityObjectV1 }).idObject ??
    (rawObject as IdentityObjectV1);
  if (!idObject || typeof idObject !== 'object' || !('preIdentityObject' in idObject)) {
    throw new Error(
      `${IDENTITY_OBJECT_FILE} does not look like an identity object ` +
        `(expected an IdentityObjectV1 with preIdentityObject). Save the ` +
        `object the id-service returns, not the issuance URL or the request.`,
    );
  }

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

  const expiry = TransactionExpiry.fromDate(new Date(Date.now() + 60 * 60 * 1000));
  const payload = createCredentialPayload(
    {
      ipInfo,
      globalContext,
      arsInfos,
      idObject,
      revealedAttributes: [],
      credNumber: CREDENTIAL_COUNTER,
      seedAsHex: seed,
      net: 'Testnet',
      identityIndex,
    },
    expiry,
  );

  const wallet = ConcordiumHdWallet.fromHex(seed, 'Testnet');
  const signingKey = wallet.getAccountSigningKey(IP_IDENTITY, identityIndex, CREDENTIAL_COUNTER);
  const signingKeyHex = hex(signingKey);
  const credId = wallet.getCredentialId(IP_IDENTITY, identityIndex, CREDENTIAL_COUNTER, {
    onChainCommitmentKey: globalContext.onChainCommitmentKey,
  });
  const address = getAccountAddress(hex(credId)).address;
  console.log('derived account address:', address);

  const digest = getCredentialDeploymentSignDigest(payload);
  const signature = hex(nacl.sign.detached(digest, signingKey));

  const client = new RegistryClient();
  // The web-sdk and the node-sdk ship two copies of the credential
  // types; the runtime shape is the same plain object
  // ({ expiry, unsignedCdi, ...randomness }), so the cast is only a
  // type-boundary bridge between the two packages.
  const { transactionHash } = await client.deployCredential(
    payload as unknown as Parameters<RegistryClient['deployCredential']>[0],
    [signature],
  );
  console.log('credential deployed, transaction:', transactionHash);
  console.log('CCDExplorer:', client.txLink(transactionHash));

  const facts = await client.getAccountFacts(address);
  console.log('account balance (microCCD):', facts.balanceMicroCcd.toString());
  console.log('account nonce:', facts.nonce.toString());

  mkdirSync('demo-accounts', { recursive: true });
  writeFileSync(HUMAN_KEY_FILE, `${JSON.stringify({ privateKey: signingKeyHex }, null, 2)}\n`);
  chmodSync(HUMAN_KEY_FILE, 0o600);
  writeFileSync(
    HUMAN_ACCOUNT_FILE,
    JSON.stringify(
      {
        address,
        credId: hex(credId),
        identityIndex,
        transactionHash,
        createdAt: new Date().toISOString(),
      },
      null,
      2,
    ),
  );
  console.log(`account key written to ${HUMAN_KEY_FILE} (chmod 600, gitignored)`);
  console.log(`account record written to ${HUMAN_ACCOUNT_FILE}`);
  console.log(`add to .env: DEMO_HUMAN_ACCOUNT_ADDRESS=${address}`);
}

// -- stage 2: fund the human account from the faucet --------------------

async function stageFaucet(): Promise<void> {
  const { address } = loadHuman();
  const client = new RegistryClient();
  const before = await client.getAccountFacts(address);
  console.log('balance before (microCCD):', before.balanceMicroCcd.toString());
  console.log(`claiming faucet drop for ${address} ...`);
  const res = await fetch(`${WALLET_PROXY}/v0/testnetGTUDrop/${address}`, {
    method: 'PUT',
    signal: AbortSignal.timeout(30000),
  });
  const body = await res.text();
  console.log('faucet response:', res.status, body.slice(0, 200));
  if (!res.ok) {
    throw new Error(
      `faucet claim failed (${res.status}). The wallet "Request CCD" flow ` +
        `gives 20,000 CCD once per account, only for accounts with no ` +
        `incoming transactions; try it from the browser wallet if this keeps failing.`,
    );
  }
  const after = await client.getAccountFacts(address);
  console.log('balance after (microCCD):', after.balanceMicroCcd.toString());
  if (after.balanceMicroCcd <= before.balanceMicroCcd) {
    console.log(
      'warning: balance did not rise. The drop may already have been ' +
        'claimed for this account (one drop per account), or the claim ' +
        'is still settling.',
    );
  }
}

// -- stage 3: register the three demo agents ----------------------------

interface DemoAgentDef {
  role: string;
  agentUri?: string;
}

const DEMO_AGENTS: DemoAgentDef[] = [
  { role: 'procurement' },
  { role: 'research' },
  { role: 'price comparison' },
];

async function stageAgents(): Promise<void> {
  const { address, keyHex } = loadHuman();
  const client = new RegistryClient();
  const store = new PassportStore();

  const facts = await client.getAccountFacts(address);
  console.log('human account balance (microCCD):', facts.balanceMicroCcd.toString());
  if (facts.balanceMicroCcd < 100_000_000n) {
    console.log(
      'warning: balance under 100 CCD. Registration and anchoring need ' +
        'only a few CCD, but run stage 2 (faucet) if a call fails for funds.',
    );
  }

  // Agent keypairs: fresh throwaway Ed25519 keys, one per agent.
  const agentKeys = DEMO_AGENTS.map(() => nacl.sign.keyPair());
  mkdirSync('demo-accounts', { recursive: true });
  writeFileSync(
    AGENTS_KEY_FILE,
    JSON.stringify(
      Object.fromEntries(
        DEMO_AGENTS.map((def, i) => [
          def.role,
          {
            publicKey: hex(agentKeys[i]!.publicKey),
            privateKey: hex(agentKeys[i]!.secretKey),
          },
        ]),
      ),
      null,
      2,
    ),
  );
  chmodSync(AGENTS_KEY_FILE, 0o600);
  console.log(`agent keys written to ${AGENTS_KEY_FILE} (chmod 600, gitignored)`);

  // Pass 1: register the three agents, no metadata hash yet. The token
  // ids come back from the finalised registration.
  const registrations: {
    role: string;
    tokenId: string;
    tokenNumber: bigint;
    badge: string;
    tokenAddress: string;
    transactionHash: string;
    costMicroCcd: bigint;
  }[] = [];
  for (const def of DEMO_AGENTS) {
    const result = await client.registerAgent({ sender: address, signerKeyHex: keyHex });
    const tokenId = tokenIdToHex(result.tokenNumber);
    const badge = encodeTokenAddress(12802, 0, result.tokenNumber);
    registrations.push({
      role: def.role,
      tokenId,
      tokenNumber: result.tokenNumber,
      badge,
      tokenAddress: tokenAddressString(12802, 0, result.tokenNumber),
      transactionHash: result.transactionHash,
      costMicroCcd: result.costMicroCcd,
    });
    console.log(
      `${def.role}: token ${result.tokenNumber} (${tokenId}), badge ${badge}, ` +
        `tx ${result.transactionHash}, cost ${result.costMicroCcd} microCCD`,
    );
    console.log('  CCDExplorer:', client.txLink(result.transactionHash));
  }

  // Pass 2: issue the passport chain (human -> procurement -> research
  // -> price comparison), link each fingerprint into the agent metadata,
  // and anchor each fingerprint with RegisterData.
  const humanKeys = nacl.sign.keyPair.fromSeed(
    Buffer.from(keyHex, 'hex').subarray(0, 32),
  );
  const passports: Passport[] = [];
  let parent: Passport | null = null;
  for (let i = 0; i < DEMO_AGENTS.length; i += 1) {
    const def = DEMO_AGENTS[i]!;
    const keys = agentKeys[i]!;
    const signer = parent === null ? humanKeys : agentKeys[i - 1]!;
    // The root passport is signed by the human account key; each
    // delegation is signed by the parent agent key. The signing key
    // for the human root is the account key derived from the seed,
    // which is also the demo human key file.
    const passport = issuePassport(
      {
        agent: {
          registryContract: { index: 12802, subindex: 0 },
          tokenId: registrations[i]!.tokenId,
        },
        agentPublicKey: hex(keys.publicKey),
        parent,
        rootPrincipal: address,
        grantedBy:
          parent === null
            ? { kind: 'human', account: address }
            : { kind: 'agent', tokenId: registrations[i - 1]!.tokenId },
        permitted:
          def.role === 'price comparison'
            ? ['READ_DATA', 'QUERY_PRICE_API']
            : def.role === 'research'
              ? ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'CREATE_SUBAGENTS']
              : ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'MAKE_PURCHASE', 'CREATE_SUBAGENTS'],
        prohibited:
          def.role === 'price comparison' ? ['MAKE_PURCHASE', 'TRANSFER_FUNDS'] : [],
        expiry: '2027-12-09T23:59:00Z',
        issuedAt: new Date().toISOString(),
        ...(def.role === 'price comparison'
          ? { constraints: { maxSpendCcd: 0 } }
          : {}),
      },
      signer.secretKey,
    );
    passports.push(passport);
    parent = passport;

    const fp = fingerprint(passportBody(passport));
    const roleTx = await client.setAgentMetadata({
      sender: address,
      signerKeyHex: keyHex,
      tokenId: registrations[i]!.tokenId,
      key: 'rootline-role',
      value: Buffer.from(def.role, 'utf8'),
    });
    const fingerprintTx = await client.setAgentMetadata({
      sender: address,
      signerKeyHex: keyHex,
      tokenId: registrations[i]!.tokenId,
      key: 'rootline-passport-fingerprint',
      value: Buffer.from(fp, 'utf8'),
    });
    console.log(`${def.role}: metadata txs ${roleTx} (role), ${fingerprintTx} (fingerprint ${fp})`);

    const anchor = await client.anchorPassport(passport, address, keyHex);
    console.log(`${def.role}: anchor tx ${anchor.transactionHash}`);
    console.log('  CCDExplorer:', client.txLink(anchor.transactionHash));

    store.save(passport);
  }

  mkdirSync('state', { recursive: true });
  writeFileSync(
    DEMO_AGENTS_FILE,
    JSON.stringify(
      {
        human: address,
        agents: registrations.map((r, i) => ({
          ...r,
          tokenNumber: r.tokenNumber.toString(),
          costMicroCcd: r.costMicroCcd.toString(),
          passportFingerprint: passports[i]!.fingerprint,
          passportId: passports[i]!.passportId,
        })),
        createdAt: new Date().toISOString(),
      },
      null,
      2,
    ),
  );
  console.log(`demo agents record written to ${DEMO_AGENTS_FILE}`);
  console.log(`passports saved to state/passports/ for the verifier and dashboard`);
}

// -- main -----------------------------------------------------------------

async function main(): Promise<void> {
  const stage = arg('--stage');
  const all = process.argv.includes('--all') || !stage;
  const stages = all ? [1, 2, 3] : [Number(stage)];
  for (const n of stages) {
    if (n === 1) {
      console.log('--- stage 1: human account ---');
      await stageAccount();
    } else if (n === 2) {
      console.log('--- stage 2: faucet ---');
      await stageFaucet();
    } else if (n === 3) {
      console.log('--- stage 3: demo agents ---');
      await stageAgents();
    } else {
      throw new Error(`unknown stage ${stage}; use 1, 2 or 3`);
    }
  }
  console.log('done.');
}

const isMain =
  process.argv[1] !== undefined &&
  import.meta.url.endsWith(
    process.argv[1].replace(/\\/g, '/').split('/').pop() ?? '',
  );
if (isMain) {
  main().catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`register-demo-agents failed: ${message}`);
    console.error(
      'Note: chain writes (credential deployment, faucet PUT, register, ' +
        'setMetadata, RegisterData) need POST/PUT to Concordium services, ' +
        'which hang from this VM. If the failure above is a timeout, run ' +
        'the same command from a normal network.',
    );
    process.exit(1);
  });
}

export { stageAccount, stageFaucet, stageAgents };
