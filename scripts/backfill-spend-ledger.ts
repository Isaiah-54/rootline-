/**
 * Backfill the per-agent spent ledger with the settled merchant payments
 * that predate the ledger (the three settled 1 test CCD payments).
 *
 * The ledger records ONLY settled on-chain payments, keyed by transaction
 * hash. This script reads each transaction's finalisation status from the
 * wallet proxy and records it once (SET NX: a second run records nothing
 * new). It never invents an entry: a transaction that is not finalised
 * is skipped and reported, not recorded.
 *
 * The store is configured by environment: UPSTASH_REDIS_REST_URL and
 * UPSTASH_REDIS_REST_TOKEN (or the Vercel KV names KV_REST_API_URL and
 * KV_REST_API_TOKEN). Without them the script refuses to run — it does
 * not write to a local file, because the ledger must live in the same
 * store the merchant endpoint reads.
 *
 * Usage:
 *   npx tsx scripts/backfill-spend-ledger.ts
 *
 * The three payments (all agent token 1703, procurement, 1 test CCD):
 *   cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910
 *   66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558
 *   09b5d93658573f9667a9b8b6a31fe2698a17e126a36b7b907ba6fd082dd352e6
 */
import {
  createSpendLedger,
  spendLedgerStoreFromEnv,
  type SettledPayment,
} from '../src/spend-ledger/store.js';

const WALLET_PROXY_URL = 'https://wallet-proxy.testnet.concordium.com';
/** The account that sent the three settled payments. */
const PAYER_ADDRESS = '31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j';

const BACKFILL: Array<{ agentTokenId: string; txHash: string; amountCcd: number }> = [
  {
    agentTokenId: '1703',
    txHash: 'cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910',
    amountCcd: 1,
  },
  {
    agentTokenId: '1703',
    txHash: '66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558',
    amountCcd: 1,
  },
  {
    agentTokenId: '1703',
    txHash: '09b5d93658573f9667a9b8b6a31fe2698a17e126a36b7b907ba6fd082dd352e6',
    amountCcd: 1,
  },
];

async function main(): Promise<void> {
  const store = spendLedgerStoreFromEnv(process.env);
  if (store === null) {
    throw new Error(
      'no ledger store is configured. Set UPSTASH_REDIS_REST_URL + UPSTASH_REDIS_REST_TOKEN ' +
        '(or KV_REST_API_URL + KV_REST_API_TOKEN) and re-run. Nothing was written.',
    );
  }
  const ledger = createSpendLedger(store);
  let recorded = 0;
  let already = 0;
  let skipped = 0;
  // The payer's transaction listing carries each payment's real block
  // time, so the ledger entry is dated by the chain, not by this run.
  const listingRes = await fetch(
    `${WALLET_PROXY_URL}/v0/accTransactions/${PAYER_ADDRESS}?limit=100&order=descending`,
  );
  const blockTimes = new Map<string, number>();
  if (listingRes.ok) {
    const listing = (await listingRes.json()) as {
      transactions?: Array<{ transactionHash?: string; blockTime?: number }>;
    };
    for (const tx of listing.transactions ?? []) {
      if (typeof tx.transactionHash === 'string' && typeof tx.blockTime === 'number') {
        blockTimes.set(tx.transactionHash.toLowerCase(), tx.blockTime);
      }
    }
  } else {
    console.log(`payer listing unreadable (${listingRes.status}); entries will use the backfill time and say so.`);
  }
  for (const payment of BACKFILL) {
    // Verify the transaction is finalised on chain before recording it.
    const statusRes = await fetch(
      `${WALLET_PROXY_URL}/v0/submissionStatus/${payment.txHash}`,
    );
    if (!statusRes.ok) {
      console.log(`skip ${payment.txHash.slice(0, 8)}…: submission status unreadable (${statusRes.status})`);
      skipped += 1;
      continue;
    }
    const status = (await statusRes.json()) as { status?: string };
    if (status.status !== 'finalized') {
      console.log(`skip ${payment.txHash.slice(0, 8)}…: status is ${status.status ?? 'unknown'}, not finalised`);
      skipped += 1;
      continue;
    }
    const blockTime = blockTimes.get(payment.txHash.toLowerCase());
    const entry: SettledPayment = {
      agent: `12802,0,${payment.agentTokenId}`,
      amountMicroCcd: BigInt(payment.amountCcd * 1_000_000),
      txHash: payment.txHash,
      // The chain's block time when the payer's listing carries it;
      // otherwise the backfill time, and the txHash links the entry to
      // its on-chain transaction for verification either way.
      timestamp:
        blockTime !== undefined
          ? new Date(blockTime * 1000).toISOString()
          : new Date().toISOString(),
      source: 'merchant-pay',
    };
    const recordedNow = await ledger.recordSettled(entry);
    if (recordedNow) {
      console.log(`recorded ${payment.txHash.slice(0, 8)}… agent ${payment.agentTokenId} ${payment.amountCcd} CCD`);
      recorded += 1;
    } else {
      console.log(`already recorded ${payment.txHash.slice(0, 8)}… (idempotent, no duplicate)`);
      already += 1;
    }
  }
  const settled = await ledger.settledMicroCcd('12802,0,1703');
  console.log(
    `backfill done: ${recorded} recorded, ${already} already present, ${skipped} skipped. ` +
      `Agent 1703 settled total is now ${(Number(settled) / 1_000_000).toFixed(6)} CCD.`,
  );
}

main().catch((error: unknown) => {
  console.error('backfill failed:', error instanceof Error ? error.message : String(error));
  process.exit(1);
});
