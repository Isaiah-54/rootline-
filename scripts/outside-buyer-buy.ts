/**
 * Outside-buyer purchase script: buy a ROOTLINE dataset as an external
 * buyer, paying from YOUR OWN Concordium testnet account.
 *
 * What it does:
 *   1. Fetches the public passport chain for the demo procurement agent
 *      (token 1703, permitted MAKE_PURCHASE) from the live site.
 *   2. POSTs /api/dataset with no payment. Expect HTTP 402 with x402
 *      payment requirements (authority ALLOW), or 200 DENY with reason.
 *   3. Signs the 1 test CCD payment with your account seed.
 *   4. Repeats the POST with the signed payload in the x-payment
 *      header. The ROOTLINE facilitator sponsors settlement gas and
 *      settles; the dataset is delivered only after settlement.
 *
 * You need:
 *   - A Concordium testnet account holding at least 1 test CCD
 *     (faucet: https://faucet.testnet.concordium.com/ — the payment
 *     itself is 1 CCD; gas is sponsored, so no extra CCD is needed).
 *   - BUYER_ADDRESS: your account address.
 *   - BUYER_SEED: your account's 32-byte seed as 64 hex characters.
 *     It is read from the environment, used only to sign locally, and
 *     never sent anywhere. Do not paste it into chat or commit it.
 *
 * Run (from a clone of this repo, after npm install):
 *   BUYER_ADDRESS=<address> BUYER_SEED=<64 hex> npx tsx scripts/outside-buyer-buy.ts
 *
 * Optional: DATASET_ID=market-overview, ROOTLINE_BASE=https://rootline-fawn.vercel.app
 */
import { AccountAddress, buildBasicAccountSigner } from '@concordium/web-sdk';
import { ExactConcordiumScheme as ClientScheme } from '@x402/concordium/exact/client';
import type { PaymentRequirements } from '@x402/core/types';

const BASE = process.env.ROOTLINE_BASE ?? 'https://rootline-fawn.vercel.app';
const DATASET_ID = process.env.DATASET_ID ?? 'price-history';
const buyerAddress = process.env.BUYER_ADDRESS;
const buyerSeed = process.env.BUYER_SEED;
if (!buyerAddress || !buyerSeed || !/^[0-9a-fA-F]{64}$/.test(buyerSeed)) {
  console.error('Set BUYER_ADDRESS and BUYER_SEED (64 hex characters) in the environment.');
  process.exit(1);
}

// Public passport chain for token 1703 (procurement, depth 0, root last = itself).
const passportsRes = await fetch(`${BASE}/app/live-passports.json`);
if (!passportsRes.ok) throw new Error(`live-passports fetch failed: ${passportsRes.status}`);
const live = (await passportsRes.json()) as {
  agents: Array<{
    body: Record<string, unknown>;
    passportId: string;
    signature: unknown;
    fingerprint: string;
  }>;
};
const entry = live.agents[0];
const chain = [
  { ...entry.body, passportId: entry.passportId, signature: entry.signature, fingerprint: entry.fingerprint },
];
const agent = { registryContract: { index: 12802, subindex: 0 }, tokenId: 'a706000000000000' };
const body = { agent, action: 'MAKE_PURCHASE', datasetId: DATASET_ID, passports: chain };
const idempotencyKey = `outside-buyer-${Date.now()}`;

const first = await fetch(`${BASE}/api/dataset`, {
  method: 'POST',
  headers: { 'content-type': 'application/json', 'idempotency-key': idempotencyKey },
  body: JSON.stringify(body),
});
const firstJson = (await first.json()) as {
  decision?: string;
  reason?: string;
  accepts?: PaymentRequirements[];
};
console.log('First POST status:', first.status, 'decision:', firstJson.decision, firstJson.reason ?? '');
if (first.status !== 402 || !firstJson.accepts?.[0]) {
  console.log(JSON.stringify(firstJson, null, 2));
  process.exit(firstJson.decision === 'DENY' ? 2 : 1);
}

const requirements = firstJson.accepts[0];
const client = new ClientScheme({
  accountAddress: AccountAddress.fromBase58(buyerAddress),
  signer: buildBasicAccountSigner(buyerSeed),
});
const { x402Version, payload } = await client.createPaymentPayload(2, requirements);
const paymentPayload = { x402Version, accepted: requirements, payload };

const second = await fetch(`${BASE}/api/dataset`, {
  method: 'POST',
  headers: {
    'content-type': 'application/json',
    'idempotency-key': idempotencyKey,
    'x-payment': Buffer.from(JSON.stringify(paymentPayload), 'utf8').toString('base64url'),
  },
  body: JSON.stringify(body),
});
const secondJson = await second.json();
console.log('Paid POST status:', second.status);
console.log(JSON.stringify(secondJson, null, 2));
if (second.status !== 200) process.exit(1);
