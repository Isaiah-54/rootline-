/**
 * Create a Concordium testnet identity request (mock identity, no KYC).
 * Day 2. See ARCHITECTURE.md section 12.2 and BUILD_PLAN.md.
 *
 * Flow: fetch the testnet identity provider info + anonymity revoker
 * infos from the wallet-proxy (GET /v1/ip_info) and the cryptographic
 * parameters (GET /v0/global), build an identity request with
 * @concordium/web-sdk createIdentityRequest, and save it plus the
 * seed-derived secret material for the next step (identity issuance).
 *
 * The seed is SECRET. It is written only to demo-accounts/identity-seed.json
 * (gitignored, chmod 600) and never printed. The identity request itself
 * carries only public data (idCredPub, commitments) and is safe to send
 * to the identity provider.
 *
 * Usage:
 *   tsx scripts/create-identity-request.ts [--ip-info-file F] [--global-file F]
 *   [--seed-file F] [--identity-index N]
 *
 * Output:
 *   state/identity-request.json — the versioned IdObjectRequestV1
 *   state/identity-issuance-url.txt — the id-service URL with the request
 *     as the state parameter (the wallet opens this URL in a browser;
 *     headless, fetch it with curl and follow the form/redirect)
 *   demo-accounts/identity-seed.json — the seed (SECRET, gitignored)
 */
import { randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, existsSync, chmodSync } from 'node:fs';
import { createIdentityRequest } from '@concordium/web-sdk';
import type { ArInfo, CryptographicParameters, IpInfo } from '@concordium/web-sdk';

const WALLET_PROXY = 'https://wallet-proxy.testnet.concordium.com';
const IP_IDENTITY = 0; // Concordium testnet IP
const AR_THRESHOLD = 2; // 2 of the 3 testnet anonymity revokers

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(name);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
}

async function getJson(url: string): Promise<unknown> {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`GET ${url} failed: ${res.status}`);
  return res.json();
}

function loadJsonFile(path: string): unknown {
  return JSON.parse(readFileSync(path, 'utf8'));
}

async function main(): Promise<void> {
  const ipInfoFile = arg('--ip-info-file');
  const globalFile = arg('--global-file');
  const seedFile = arg('--seed-file') ?? 'demo-accounts/identity-seed.json';
  const identityIndex = Number(arg('--identity-index') ?? '0');

  mkdirSync('state', { recursive: true });
  mkdirSync('demo-accounts', { recursive: true });

  // Identity provider + anonymity revoker infos (testnet IP id 0).
  const ipInfoData = ipInfoFile
    ? (loadJsonFile(ipInfoFile) as Array<{ ipInfo: IpInfo; arsInfos: Record<string, ArInfo> }>)
    : ((await getJson(`${WALLET_PROXY}/v1/ip_info`)) as Array<{
        ipInfo: IpInfo;
        arsInfos: Record<string, ArInfo>;
      }>);
  const entry = ipInfoData.find((e) => e.ipInfo.ipIdentity === IP_IDENTITY);
  if (!entry) throw new Error(`testnet IP ${IP_IDENTITY} not found in ip_info`);
  const { ipInfo, arsInfos } = entry;
  console.log('identity provider:', ipInfo.ipDescription.name, `(id ${ipInfo.ipIdentity})`);
  console.log('anonymity revokers:', Object.keys(arsInfos).join(', '));

  // Cryptographic parameters (global context).
  const globalData = globalFile
    ? loadJsonFile(globalFile)
    : await getJson(`${WALLET_PROXY}/v0/global`);
  const globalContext = (globalData as { value: CryptographicParameters }).value;
  if (!globalContext?.onChainCommitmentKey) {
    throw new Error('cryptographic parameters missing onChainCommitmentKey');
  }

  // Seed: fresh randomness unless a seed file already exists (reuse it).
  // The SDK requires a 128-hex-char seed (64 bytes). Never print the seed:
  // the SDK error message echoes it, so all errors are redacted below.
  let seed: string;
  if (existsSync(seedFile)) {
    seed = (JSON.parse(readFileSync(seedFile, 'utf8')) as { seed: string }).seed;
    if (seed.length !== 128) {
      seed = randomBytes(64).toString('hex');
      writeFileSync(seedFile, JSON.stringify({ seed }, null, 2));
      chmodSync(seedFile, 0o600);
      console.log('existing seed had the wrong length; regenerated (not printed)');
    } else {
      console.log('reusing existing seed file (not printed)');
    }
  } else {
    seed = randomBytes(64).toString('hex');
    writeFileSync(seedFile, JSON.stringify({ seed }, null, 2));
    chmodSync(seedFile, 0o600);
    console.log('new seed written to', seedFile, '(secret, gitignored, chmod 600)');
  }

  const request = createIdentityRequest({
    ipInfo,
    globalContext,
    arsInfos,
    arThreshold: AR_THRESHOLD,
    seed,
    net: 'Testnet',
    identityIndex,
  });
  writeFileSync('state/identity-request.json', JSON.stringify(request, null, 2));
  console.log('identity request version:', (request as { v: number }).v);
  console.log('identity request written to state/identity-request.json');

  // Issuance URL, exactly as the browser wallet builds it:
  // {issuanceStart}?scope=identity&response_type=code
  //   &redirect_uri=ConcordiumRedirectToken
  //   &state={JSON of {idObjectRequest}}
  const issuanceStart = 'https://id-service.testnet.concordium.com/api/v1/identity';
  const params = new URLSearchParams({
    scope: 'identity',
    response_type: 'code',
    redirect_uri: 'ConcordiumRedirectToken',
    state: JSON.stringify({ idObjectRequest: request }),
  });
  const url = `${issuanceStart}?${params.toString()}`;
  writeFileSync('state/identity-issuance-url.txt', url);
  console.log('issuance URL written to state/identity-issuance-url.txt');
  console.log('issuance URL starts:', url.slice(0, 120) + '...');
  console.log('NEXT: fetch the issuance URL (curl, follow redirects) to reach the mock identity form.');
}

main().catch((e) => {
  // Redact any 128-hex-char seed the SDK may echo in its error message.
  const msg = (e as Error).message.replace(/[0-9a-f]{128}/gi, '[seed redacted]');
  console.error('FAILED:', msg);
  process.exit(1);
});
