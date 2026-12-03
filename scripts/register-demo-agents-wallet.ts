/**
 * WalletConnect live run: register the three demo agents on the Concordium
 * testnet registry with the wallet-held human account. See
 * docs/wallet-signing-diagnosis.md.
 *
 * Stages 1 (account) and 2 (faucet) of scripts/register-demo-agents.ts
 * are DONE: the human root account lives in the Concordium Wallet app
 * (state/wallet-human-account.json, 20,000 CCD, funded). This script
 * runs only stage 3: 3x registerAgent, 6x setAgentMetadata, 3x
 * anchorPassport (12 transactions) plus 1 sign_message for the root
 * passport = 13 approvals on Isaiah's phone. The signing key never
 * leaves the wallet app.
 *
 * Runs in GitHub Actions (see .github/workflows/live-run.yml): the
 * runner has a normal network, pairs over WalletConnect, and the wallet
 * signs + submits every transaction. From this VM the script cannot run
 * (wss to the WalletConnect relay and chain writes hang), so `--dry-run`
 * only builds the payloads and prints them, without pairing or sending.
 *
 * Re-runs are safe: tokens the sender already owns that carry no
 * `rootline-passport-fingerprint` metadata yet are reused instead of
 * minting duplicates; tokens that already carry a fingerprint are left
 * alone. If state/demo-agents.json already exists in the checkout the
 * run is complete and the script refuses to run again.
 *
 * Usage:
 *   npx tsx scripts/register-demo-agents-wallet.ts [--dry-run]
 *
 * The script never prints a key or seed. Agent private keys are written
 * only to demo-accounts/agents.json (chmod 600, gitignored, never
 * committed); the committed outputs are state/demo-agents.json and
 * state/passports/ (public keys and fingerprints only).
 */
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import nacl from 'tweetnacl';
import {
  ENERGY_REGISTER,
  ENERGY_REGISTER_DATA,
  ENERGY_SET_METADATA,
  REGISTRY_CONTRACT,
  RegistryClient,
  anchorPayload,
  encodeRegisterParam,
  encodeSetMetadataParam,
  encodeTokenAddress,
  parseRegisteredTokenId,
  tokenAddressString,
  tokenIdFromHex,
  tokenIdToHex,
} from '../src/registry/client.js';
import type { BlockItemSummary } from '@concordium/node-sdk';
import { issuePassport, issuePassportAsync } from '../src/passport/issue.js';
import { canonicalBytes, fingerprint, passportBody } from '../src/passport/canonical.js';
import { PassportStore } from '../src/passport/store.js';
import type { Passport, PassportBody, PassportSignature } from '../src/passport/types.js';
import {
  WalletConnectSession,
  buildRegisterDataParams,
  buildUpdateParams,
  normalizeSignMessageResult,
} from '../src/wallet/wallet-connect.js';

const WALLET_ACCOUNT_FILE = 'state/wallet-human-account.json';
const AGENTS_KEY_FILE = 'demo-accounts/agents.json';
const DEMO_AGENTS_FILE = 'state/demo-agents.json';
/** Minimum balance to start: 12 transactions, each a few CCD at most. */
const MIN_BALANCE_MICRO_CCD = 100_000_000n;

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

function readJson<T>(path: string): T {
  return JSON.parse(readFileSync(path, 'utf8')) as T;
}

function requireFile(path: string, why: string): void {
  if (!existsSync(path)) {
    throw new Error(`missing ${path}: ${why}`);
  }
}

interface DemoAgentDef {
  role: string;
}

const DEMO_AGENTS: DemoAgentDef[] = [
  { role: 'procurement' },
  { role: 'research' },
  { role: 'price comparison' },
];

/** Passport input for one demo agent, mirroring register-demo-agents.ts. */
function passportInput(
  def: DemoAgentDef,
  tokenId: string,
  agentPublicKey: string,
  parent: Passport | null,
  address: string,
  registrations: { tokenId: string }[],
  index: number,
): Parameters<typeof issuePassport>[0] {
  return {
    agent: {
      registryContract: { index: 12802, subindex: 0 },
      tokenId,
    },
    agentPublicKey,
    parent,
    rootPrincipal: address,
    grantedBy:
      parent === null
        ? { kind: 'human', account: address }
        : { kind: 'agent', tokenId: registrations[index - 1]!.tokenId },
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
    ...(def.role === 'price comparison' ? { constraints: { maxSpendCcd: 0 } } : {}),
  };
}

/**
 * The token id minted by a register transaction: from the finalised
 * summary's Registered event when the node answered, else by diffing the
 * sender's token list before and after.
 */
async function tokenIdForRegister(
  client: RegistryClient,
  sender: string,
  transactionHash: string,
  knownBefore: Set<string>,
): Promise<{ tokenNumber: bigint; costMicroCcd: bigint }> {
  const inBlock = await client.waitForFinalization(transactionHash);
  const summary = inBlock.summary as BlockItemSummary & { cost?: bigint };
  const parsed = parseRegisteredTokenId(summary);
  if (parsed !== null) {
    return { tokenNumber: parsed, costMicroCcd: summary.cost ?? 0n };
  }
  const after = await client.getAgentTokenIds(sender);
  const fresh = after.filter((id) => !knownBefore.has(id));
  if (fresh.length !== 1) {
    throw new Error(
      `register ${transactionHash} finalised but the new token id could not be determined ` +
        `(tokens before: ${knownBefore.size}, after: ${after.length}). Find it with ` +
        `getAgentTokenIds(${sender}) or on the indexer, then re-run.`,
    );
  }
  return { tokenNumber: tokenIdFromHex(fresh[0]!), costMicroCcd: 0n };
}

/**
 * Tokens the sender already owns, split into ones that already carry a
 * passport fingerprint (linked: left alone) and ones that do not
 * (reusable: a previous run registered them but never linked them).
 * A token whose metadata cannot be read is treated as linked, never reused.
 */
async function splitOwnedTokens(
  client: RegistryClient,
  sender: string,
): Promise<{ linked: string[]; reusable: string[] }> {
  const ids = await client.getAgentTokenIds(sender);
  const linked: string[] = [];
  const reusable: string[] = [];
  for (const id of ids) {
    try {
      const fp = await client.getMetadata(id, 'rootline-passport-fingerprint');
      if (fp !== undefined) linked.push(id);
      else reusable.push(id);
    } catch (error) {
      console.log(
        `warning: could not read metadata for token ${id} ` +
          `(${error instanceof Error ? error.message : String(error)}); leaving it alone`,
      );
      linked.push(id);
    }
  }
  return { linked, reusable };
}

async function main(): Promise<void> {
  const dryRun = process.argv.includes('--dry-run');
  const client = new RegistryClient();
  const store = new PassportStore();

  requireFile(
    WALLET_ACCOUNT_FILE,
    'the wallet human account is missing. Create the wallet + identity + account in the Concordium Wallet app first (see docs/wallet-signing-diagnosis.md)',
  );
  const walletAccount = readJson<{ address: string }>(WALLET_ACCOUNT_FILE);
  const address = walletAccount.address;
  if (!address) throw new Error(`${WALLET_ACCOUNT_FILE} has no address`);
  console.log(`human account (wallet-held): ${address}`);

  if (existsSync(DEMO_AGENTS_FILE)) {
    const done = readJson<{ agents?: unknown[] }>(DEMO_AGENTS_FILE);
    console.log(
      `live run already complete: ${DEMO_AGENTS_FILE} exists ` +
        `(${(done.agents ?? []).length} agents). Refusing to register duplicates.`,
    );
    return;
  }

  // -- dry run: build every payload offline and print it ------------------
  if (dryRun) {
    console.log('--- dry run: building payloads, sending nothing ---');
    const fakeTokens = [1700n, 1701n, 1702n];
    for (let i = 0; i < DEMO_AGENTS.length; i += 1) {
      const params = buildUpdateParams({
        sender: address,
        contractIndex: REGISTRY_CONTRACT.index,
        contractSubindex: REGISTRY_CONTRACT.subindex,
        receiveName: 'CIS-8004.register',
        messageHex: encodeRegisterParam({}).toString('hex'),
        maxContractExecutionEnergy: ENERGY_REGISTER,
      });
      console.log(`register ${DEMO_AGENTS[i]!.role}: type=${params.type} payload=${params.payload}`);
      const fakePassport = {
        passportId: 'rl_dryrun',
        fingerprint: '00'.repeat(32),
      } as unknown as Passport;
      const anchor = buildRegisterDataParams({ sender: address, data: anchorPayload(fakePassport) });
      console.log(`anchor ${DEMO_AGENTS[i]!.role}: type=${anchor.type} payload=${anchor.payload}`);
      void fakeTokens[i];
    }
    const body: PassportBody = {
      version: 'rootline/1',
      agent: { registryContract: { index: 12802, subindex: 0 }, tokenId: tokenIdToHex(1700n) },
      agentPublicKey: '00'.repeat(32),
      parentPassportHash: null,
      rootPrincipal: address,
      grantedBy: { kind: 'human', account: address },
      permitted: ['READ_DATA'],
      prohibited: [],
      expiry: '2027-12-09T23:59:00Z',
      issuedAt: new Date().toISOString(),
      depth: 0,
      maxDepth: 3,
    };
    const text = canonicalBytes(body).toString('utf8');
    console.log(`root passport sign_message text (${text.length} chars): ${text}`);
    console.log('dry run done: payloads build, nothing sent, nothing paired.');
    return;
  }

  // -- live pre-flight ------------------------------------------------------
  const facts = await client.getAccountFacts(address);
  console.log(
    `balance: ${facts.balanceMicroCcd.toString()} microCCD ` +
      `(${(Number(facts.balanceMicroCcd) / 1_000_000).toFixed(0)} CCD), nonce ${facts.nonce.toString()}`,
  );
  if (facts.balanceMicroCcd < MIN_BALANCE_MICRO_CCD) {
    throw new Error(
      `balance ${facts.balanceMicroCcd.toString()} microCCD is below the 100 CCD minimum for the live run. ` +
        `Request test CCD in the wallet app first.`,
    );
  }
  const accountKeys = await client.getAccountKeys(address);
  if (accountKeys.length === 0) {
    throw new Error(`no on-chain keys found for ${address}; cannot verify the wallet signature`);
  }
  console.log(`on-chain account keys: ${accountKeys.length}`);

  const { linked, reusable } = await splitOwnedTokens(client, address);
  if (linked.length > 0) {
    console.log(
      `note: ${linked.length} token(s) already carry a passport fingerprint and are left alone: ${linked.join(', ')}`,
    );
  }
  if (reusable.length > 0) {
    console.log(
      `note: reusing ${reusable.length} unlinked token(s) from a previous partial run: ${reusable.join(', ')}`,
    );
  }

  // -- pair -----------------------------------------------------------------
  const session = new WalletConnectSession();
  let prompt = 0;
  const nextPrompt = (what: string): void => {
    prompt += 1;
    console.log(`[prompt ${prompt}/13] ${what} — approve it in the wallet app`);
  };
  try {
    const { account } = await session.connect();
    if (account !== address) {
      throw new Error(
        `wallet connected account ${account} does not match the wallet human account ${address}. ` +
          `Connect the right account in the wallet app and re-run.`,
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
    console.log(`agent keys written to ${AGENTS_KEY_FILE} (chmod 600, gitignored, never committed)`);

    // -- pass 1: register the three agents --------------------------------
    const registrations: {
      role: string;
      tokenId: string;
      tokenNumber: bigint;
      badge: string;
      tokenAddress: string;
      transactionHash: string;
      costMicroCcd: bigint;
    }[] = [];
    const knownBefore = new Set(await client.getAgentTokenIds(address));
    for (let i = 0; i < DEMO_AGENTS.length; i += 1) {
      const def = DEMO_AGENTS[i]!;
      if (reusable.length > 0) {
        const tokenId = reusable.shift()!;
        const tokenNumber = tokenIdFromHex(tokenId);
        registrations.push({
          role: def.role,
          tokenId,
          tokenNumber,
          badge: encodeTokenAddress(REGISTRY_CONTRACT.index, REGISTRY_CONTRACT.subindex, tokenNumber),
          tokenAddress: tokenAddressString(
            REGISTRY_CONTRACT.index,
            REGISTRY_CONTRACT.subindex,
            tokenNumber,
          ),
          transactionHash: '(reused from a previous partial run)',
          costMicroCcd: 0n,
        });
        console.log(`${def.role}: reusing token ${tokenNumber} (${tokenId})`);
        continue;
      }
      nextPrompt(`registering the ${def.role} agent`);
      const params = buildUpdateParams({
        sender: address,
        contractIndex: REGISTRY_CONTRACT.index,
        contractSubindex: REGISTRY_CONTRACT.subindex,
        receiveName: 'CIS-8004.register',
        messageHex: encodeRegisterParam({}).toString('hex'),
        maxContractExecutionEnergy: ENERGY_REGISTER,
      });
      const transactionHash = await session.signAndSendTransaction(params);
      console.log(`${def.role}: register tx ${transactionHash}`);
      console.log('  CCDExplorer:', client.txLink(transactionHash));
      const { tokenNumber, costMicroCcd } = await tokenIdForRegister(
        client,
        address,
        transactionHash,
        knownBefore,
      );
      knownBefore.add(tokenIdToHex(tokenNumber));
      const tokenId = tokenIdToHex(tokenNumber);
      registrations.push({
        role: def.role,
        tokenId,
        tokenNumber,
        badge: encodeTokenAddress(REGISTRY_CONTRACT.index, REGISTRY_CONTRACT.subindex, tokenNumber),
        tokenAddress: tokenAddressString(
          REGISTRY_CONTRACT.index,
          REGISTRY_CONTRACT.subindex,
          tokenNumber,
        ),
        transactionHash,
        costMicroCcd,
      });
      console.log(
        `${def.role}: token ${tokenNumber} (${tokenId}), badge ${encodeTokenAddress(REGISTRY_CONTRACT.index, REGISTRY_CONTRACT.subindex, tokenNumber)}, cost ${costMicroCcd} microCCD`,
      );
    }

    // -- pass 2: passports, metadata links, anchors ------------------------
    // The wallet signer for the root passport: ask the wallet to sign the
    // canonical body (a JSON string), then verify the returned signature
    // against the account's on-chain keys before issuing.
    const walletSigner = async (body: PassportBody): Promise<PassportSignature> => {
      const text = canonicalBytes(body).toString('utf8');
      nextPrompt(`signing the root passport body (${text.length} chars)`);
      const result = await session.signMessage(text);
      const signatureHex = normalizeSignMessageResult(result);
      const signatureBytes = Buffer.from(signatureHex, 'hex');
      const messageBytes = canonicalBytes(body);
      const verifiedKey = accountKeys.find((keyHex) => {
        try {
          return nacl.sign.detached.verify(messageBytes, signatureBytes, Buffer.from(keyHex, 'hex'));
        } catch {
          return false;
        }
      });
      if (verifiedKey === undefined) {
        throw new Error(
          'wallet signature does not verify against any on-chain key of the human account. ' +
            'The wallet may have signed different bytes than the canonical passport body. ' +
            'The root passport was NOT issued; fall back to the id-service link path (Option A).',
        );
      }
      console.log(`root passport signature verified against on-chain key ${verifiedKey.slice(0, 16)}...`);
      return { algorithm: 'ed25519', publicKey: verifiedKey.toLowerCase(), signature: signatureHex };
    };

    const passports: Passport[] = [];
    let parent: Passport | null = null;
    let totalCost = registrations.reduce((sum, r) => sum + r.costMicroCcd, 0n);
    for (let i = 0; i < DEMO_AGENTS.length; i += 1) {
      const def = DEMO_AGENTS[i]!;
      const keys = agentKeys[i]!;
      const input = passportInput(
        def,
        registrations[i]!.tokenId,
        hex(keys.publicKey),
        parent,
        address,
        registrations,
        i,
      );
      const passport: Passport =
        parent === null
          ? await issuePassportAsync(input, walletSigner)
          : issuePassport(input, agentKeys[i - 1]!.secretKey);
      passports.push(passport);
      parent = passport;

      const fp = fingerprint(passportBody(passport));
      nextPrompt(`linking the ${def.role} passport fingerprint on chain (role metadata)`);
      const roleHash = await session.signAndSendTransaction(
        buildUpdateParams({
          sender: address,
          contractIndex: REGISTRY_CONTRACT.index,
          contractSubindex: REGISTRY_CONTRACT.subindex,
          receiveName: 'CIS-8004.setMetadata',
          messageHex: encodeSetMetadataParam(
            tokenIdFromHex(registrations[i]!.tokenId),
            'rootline-role',
            Buffer.from(def.role, 'utf8'),
          ).toString('hex'),
          maxContractExecutionEnergy: ENERGY_SET_METADATA,
        }),
      );
      await client.waitForFinalization(roleHash);
      nextPrompt(`linking the ${def.role} passport fingerprint on chain (fingerprint metadata)`);
      const fpHash = await session.signAndSendTransaction(
        buildUpdateParams({
          sender: address,
          contractIndex: REGISTRY_CONTRACT.index,
          contractSubindex: REGISTRY_CONTRACT.subindex,
          receiveName: 'CIS-8004.setMetadata',
          messageHex: encodeSetMetadataParam(
            tokenIdFromHex(registrations[i]!.tokenId),
            'rootline-passport-fingerprint',
            Buffer.from(fp, 'utf8'),
          ).toString('hex'),
          maxContractExecutionEnergy: ENERGY_SET_METADATA,
        }),
      );
      await client.waitForFinalization(fpHash);
      console.log(`${def.role}: metadata txs ${roleHash} (role), ${fpHash} (fingerprint ${fp})`);

      nextPrompt(`anchoring the ${def.role} passport fingerprint (RegisterData)`);
      const anchorHash = await session.signAndSendTransaction(
        buildRegisterDataParams({ sender: address, data: anchorPayload(passport) }),
      );
      const anchorFinal = await client.waitForFinalization(anchorHash);
      const anchorSummary = anchorFinal.summary as BlockItemSummary & { cost?: bigint };
      totalCost += anchorSummary.cost ?? 0n;
      console.log(`${def.role}: anchor tx ${anchorHash}`);
      console.log('  CCDExplorer:', client.txLink(anchorHash));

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
    console.log(`total fees paid: ${totalCost.toString()} microCCD`);
    console.log('LIVE RUN DONE: 3 agents registered, 3 passports issued, linked and anchored.');
  } finally {
    await session.disconnect();
  }
}

const isMain =
  process.argv[1] !== undefined &&
  import.meta.url.endsWith(
    process.argv[1].replace(/\\/g, '/').split('/').pop() ?? '',
  );
if (isMain) {
  main().catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`LIVE RUN FAILED: ${message}`);
    console.error(
      'Note: transactions already approved on the phone stay on chain. ' +
        'Re-run the workflow to resume: unlinked tokens are reused, linked ones are left alone.',
    );
    process.exit(1);
  });
}

export { main };
