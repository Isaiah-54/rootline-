/**
 * Run the ROOTLINE paid dataset service (x402 merchant) on testnet.
 *
 * This is the x402 merchant + facilitator host. It serves the demo datasets
 * behind the x402 exact scheme (1 test CCD per dataset) and settles payments
 * through the builder-run facilitator when one is configured.
 *
 * Facilitator wiring:
 * - The facilitator keypair lives in demo-accounts/facilitator-key.json
 *   (chmod 600, gitignored). The runner loads the private key from that
 *   file and exports it as CCD_FACILITATOR_PRIVATE_KEY; the key is never
 *   written anywhere else.
 * - The facilitator account address is derived from the credential
 *   deployment. Until a credential is deployed for the facilitator key,
 *   there is no on-chain facilitator account, so this runner checks
 *   whether the account exists (native gRPC getAccountInfo) and only
 *   configures the facilitator when it does. Until then it starts the
 *   merchant with facilitatorConfigured: false (402s are issued but no
 *   payment can settle) and logs exactly what is missing.
 * - DATASET_PAY_TO is the Concordium account that receives the 1 test CCD.
 *   Defaults to the funded human wallet account (state/wallet-human-account.json).
 *
 * Verify function: the REAL chain verifier. The runner injects
 * createRegistryVerify(new RegistryClient()) — verifyChainAgainstRegistry
 * over the live testnet registry, driven by the passport chain the
 * caller supplies in POST /dataset/request. It fails closed: no
 * passports in the request body is a DENY, and a registry that cannot
 * be reached is a DENY (REGISTRY_UNAVAILABLE), never a guessed ALLOW.
 * The old TEST verify (READ_DATA allowed for any well-formed agent
 * token) is gone: it exercised the facilitator, not the authority
 * verifier, and a merchant that allows every read is not a merchant.
 *
 * Usage:
 *   npx tsx scripts/run-dataset-service.ts [--port N]
 *
 * Env (or pass via the shell):
 *   DATASET_PAY_TO — payee account address (default: human wallet account)
 *   CCD_FACILITATOR_ADDRESS — facilitator account (overrides the derived one)
 *   PORT — listen port (default 3109)
 *
 * The service is an HTTP server. It does not survive a VM restart or a VM
 * replacement; see scripts/rootline-x402.service for a systemd unit (same
 * limitation: the unit lives on this VM only). The durable host for a live
 * facilitator is a hosted deployment (Vercel/Railway/Fly.io/VPS) with the
 * key in that platform's secret store.
 */
import { existsSync, readFileSync } from 'node:fs';
import { AccountAddress, getAccountAddress } from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import { RegistryClient } from '../src/registry/client.js';
import { createRegistryVerify } from '../api/verify-authority.js';
import { createDatasetService } from '../src/x402/service.js';

const FACILITATOR_KEY_FILE = 'demo-accounts/facilitator-key.json';
const FACILITATOR_ACCOUNT_FILE = 'demo-accounts/facilitator-account.json';
const HUMAN_ACCOUNT_FILE = 'state/wallet-human-account.json';

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(name);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}

async function facilitatorAccountExists(address: string): Promise<{ exists: boolean; balanceMicroCcd?: bigint }> {
  const client = new ConcordiumGRPCNodeClient(
    'grpc.testnet.concordium.com',
    20000,
    credentials.createSsl(),
  );
  try {
    // The V2 client needs a typed AccountAddress, not a bare string
    // (a bare string throws "Unsupported account identifier", which
    // would wrongly report an existing account as missing).
    const info = await client.getAccountInfo(AccountAddress.fromJSON(address));
    if (!info) return { exists: false };
    // V2 AccountInfo carries the balance as accountAmount (a CcdAmount
    // whose microCcdAmount is the balance in microCCD).
    const amount = (info as unknown as { accountAmount?: { microCcdAmount?: bigint } }).accountAmount;
    const balance = amount?.microCcdAmount;
    return { exists: true, balanceMicroCcd: typeof balance === 'bigint' ? balance : undefined };
  } catch {
    return { exists: false };
  }
}

async function main(): Promise<void> {
  const port = Number(arg('--port') ?? process.env.PORT ?? '3109');

  // Payee: the funded human wallet account (exists on chain, can receive CCD).
  let payTo = process.env.DATASET_PAY_TO;
  if (!payTo && existsSync(HUMAN_ACCOUNT_FILE)) {
    payTo = (JSON.parse(readFileSync(HUMAN_ACCOUNT_FILE, 'utf8')) as { address: string }).address;
  }
  if (!payTo) throw new Error('DATASET_PAY_TO is not set and no human wallet account file was found.');
  console.log('[rootline-x402] payee (DATASET_PAY_TO):', payTo);

  // Facilitator keypair (secret file, never printed).
  let facilitatorAddress: string | undefined;
  let facilitatorKeyHex: string | undefined;
  if (existsSync(FACILITATOR_KEY_FILE)) {
    const keyFile = JSON.parse(readFileSync(FACILITATOR_KEY_FILE, 'utf8')) as {
      publicKey: string;
      privateKey: string;
    };
    // The key file stores the tweetnacl 64-byte secret key (seed || public
    // key, 128 hex chars). The Concordium SDK's buildBasicAccountSigner
    // (via @noble/ed25519) accepts only the 32-byte seed (64 hex chars):
    // passing the full 128-char key fails at signing time with
    // "Uint8Array expected". So the facilitator private key here is the
    // seed — the first 32 bytes of the stored secret key.
    facilitatorKeyHex = keyFile.privateKey.slice(0, 64);
    // Real address: the deployed credential's account (written by
    // scripts/deploy-facilitator-credential.ts). This is the ONLY
    // address that exists on chain for the facilitator key.
    if (existsSync(FACILITATOR_ACCOUNT_FILE)) {
      facilitatorAddress = (
        JSON.parse(readFileSync(FACILITATOR_ACCOUNT_FILE, 'utf8')) as {
          address: string;
        }
      ).address;
      console.log('[rootline-x402] facilitator address (deployed credential):', facilitatorAddress);
    } else {
      // No credential deployed yet: the provisional address is NOT a
      // real account (the credId is derived from the identity + public
      // key, not from the public key alone), so it is only used to
      // probe whether an account exists; it must NOT be funded
      // (see docs/x402-facilitator.md).
      facilitatorAddress =
        process.env.CCD_FACILITATOR_ADDRESS ?? getAccountAddress(keyFile.publicKey).address;
      console.log('[rootline-x402] facilitator public key:', keyFile.publicKey);
      console.log('[rootline-x402] facilitator address (PROVISIONAL, see docs/x402-facilitator.md):', facilitatorAddress);
    }
  } else {
    console.log('[rootline-x402] no facilitator key file; run scripts/generate-facilitator-key.ts first.');
  }

  // Only configure the facilitator when its account exists on chain.
  let facilitatorConfigured = false;
  if (facilitatorAddress && facilitatorKeyHex) {
    const { exists, balanceMicroCcd } = await facilitatorAccountExists(facilitatorAddress);
    if (exists) {
      process.env.CCD_FACILITATOR_ADDRESS = facilitatorAddress;
      process.env.CCD_FACILITATOR_PRIVATE_KEY = facilitatorKeyHex;
      facilitatorConfigured = true;
      console.log(
        `[rootline-x402] facilitator account EXISTS on chain (balance ${balanceMicroCcd !== undefined ? `${Number(balanceMicroCcd) / 1e6} CCD` : 'unknown'}). Facilitator configured.`,
      );
      if (balanceMicroCcd === 0n) {
        console.log(
          '[rootline-x402] WARNING: facilitator balance is 0 CCD. It cannot pay gas to sponsor ' +
            'settlements until it is funded (10 test CCD from the human wallet). ' +
            'Payments will verify but settlement will fail until then.',
        );
      }
    } else {
      console.log(
        '[rootline-x402] facilitator account does NOT exist on chain yet. ' +
          'No credential has been deployed for the facilitator key, so the facilitator is NOT configured. ' +
          'The merchant will issue 402s with facilitatorConfigured: false and no payment can settle. ' +
          'See docs/x402-facilitator.md for the exact steps (identity issuance, credential deployment, funding).',
      );
    }
  }

  // Real verifier: verifyChainAgainstRegistry over the live testnet
  // registry, driven by the passports the caller supplies in POST
  // /dataset/request. Fails closed (DENY) when passports are absent
  // or the registry cannot be reached.
  const app = createDatasetService(
    { verify: createRegistryVerify(new RegistryClient()) },
    { payTo },
  );

  app.listen(port, () => {
    console.log(`[rootline-x402] dataset service listening on http://localhost:${port}`);
    console.log(`[rootline-x402] facilitatorConfigured: ${facilitatorConfigured}`);
    console.log('[rootline-x402] verify: real chain verifier (verifyChainAgainstRegistry over RegistryClient); passports required in POST body, fail-closed DENY without them');
    console.log('[rootline-x402] POST /dataset/request  {agent, action, datasetId?, passports?}  -> 402 (1 test CCD) or 403');
    console.log('[rootline-x402] GET  /dataset/:id  (pay-per-access: a fresh x-payment settles 1 test CCD per access; no free repeat)');
  });
}

main().catch((error: unknown) => {
  console.error('[rootline-x402] failed to start:', error instanceof Error ? error.message : String(error));
  process.exit(1);
});
