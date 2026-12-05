/**
 * Generate the live testnet snapshot for the ROOTLINE frontend.
 *
 * Reads the public Concordium agent registry indexer and wallet proxy,
 * decodes the CIS-8004 metadata on tokens 1703, 1704, 1705 and 1754, and writes
 * app/live-state.json. The frontend fetches live first and falls back to
 * this snapshot when the network does not answer.
 *
 * Run: npm run build:frontend  (or npx tsx scripts/generate-live-state.ts)
 */
import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));

const ROOT_PRINCIPAL = '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';
const FACILITATOR_ADDRESS = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const PAYER_ADDRESS = '31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j';
const PAYMENT_TX = 'cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910';
const INDEXER_URL = 'https://agent-registry-indexer.concordium.com';
const WALLET_PROXY_URL = 'https://wallet-proxy.testnet.concordium.com';

/**
 * RegisterData anchor state, verified live on 2026-12-03 (procurement),
 * 2026-12-04 (research and price comparison) and 2026-12-04 (the
 * Research child, token 1754); see docs/anchor-results-20261203.json
 * and docs/anchor-results-20261204.json. The indexer agent history
 * does not carry RegisterData transactions, so anchors cannot be
 * derived from the live reads below and are recorded here as verified
 * facts.
 *
 * The fingerprint metadata entry and the RegisterData anchor are different
 * proofs and are kept distinct: metadata links the fingerprint to the
 * token, the anchor proves the fingerprint is on chain in a finalised
 * transaction. All four agents have both.
 *
 * Provenance: all four anchors were sent by the facilitator account,
 * not by the human root wallet, because the wallet cannot send the
 * registerData transaction type over WalletConnect. The anchor proves the
 * fingerprint is on chain. It does not prove the human root sent it. The
 * passport signature, verified against the human account keys, is what
 * ties the passport to the human root.
 */
const ANCHORS = [
  {
    tokenId: 1703,
    role: 'procurement',
    status: 'anchored',
    passportId: 'rl_14d9c8dee5a14670',
    fingerprint:
      '14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64',
    txHash: 'e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67',
    blockHash:
      'e0229410e6825ab171bd3d44b90fe3f9e276688fe947eda307c91356a40812b4',
    feeCcd: '5.222906',
    sender: FACILITATOR_ADDRESS,
    payloadType: 'rootline/passport/1',
  },
  {
    tokenId: 1704,
    role: 'research',
    status: 'anchored',
    passportId: 'rl_ed39512499a283a6',
    fingerprint:
      'ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622',
    txHash: 'f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6',
    blockHash:
      '7eeef25f7f142364bf920946ed9e1756ae08d18b310e22711205db96be164b5f',
    feeCcd: '5.163900',
    sender: FACILITATOR_ADDRESS,
    payloadType: 'rootline/passport/1',
  },
  {
    tokenId: 1705,
    role: 'price comparison',
    status: 'anchored',
    passportId: 'rl_0f157c3faa5f21c0',
    fingerprint:
      '0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b',
    txHash: 'd8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de',
    blockHash:
      'f493456bcb13e32bfa2752b3cdc3d573db0643e881bd6aa9662bd1a78215126a',
    feeCcd: '5.163900',
    sender: FACILITATOR_ADDRESS,
    payloadType: 'rootline/passport/1',
  },
  {
    tokenId: 1754,
    role: 'research',
    status: 'anchored',
    passportId: 'rl_913459a0e719fcfb',
    fingerprint:
      '913459a0e719fcfb3daaeaea48540b80f77fd7c613f4655ebeaa9c400eaffffc',
    txHash: '54d42acac0466159f373bfdd5c7c0b9290054dc9265ee0049b6eb0ea92679b17',
    blockHash:
      'c6492eb9cab97e023ad3721cb5180f5d37dcdcb4ef82c8e276df2c657a4b8f8d',
    feeCcd: '5.218732',
    sender: FACILITATOR_ADDRESS,
    payloadType: 'rootline/passport/1',
  },
];

const ANCHOR_PROVENANCE =
  'All four anchors were sent by the facilitator account, not by the human root wallet, because the wallet cannot send the RegisterData transaction type over WalletConnect. Each anchor proves its fingerprint is on chain in a finalised transaction. It does not prove the human root sent it.';

const AGENTS = [
  { tokenId: 1703, role: 'procurement', name: 'Procurement agent' },
  { tokenId: 1704, role: 'research', name: 'Research agent' },
  { tokenId: 1705, role: 'price comparison', name: 'Price comparison agent' },
  { tokenId: 1754, role: 'research', name: 'Research child agent' },
];

async function fetchJson(url: string, timeoutMs = 20000): Promise<unknown> {
  // Node fetch sockets are dropped intermittently by the egress proxy;
  // retry a few times before giving up.
  let lastError: unknown = null;
  for (let attempt = 1; attempt <= 4; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        signal: controller.signal,
        headers: { Connection: 'close' },
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
      return (await res.json()) as unknown;
    } catch (error) {
      lastError = error;
      console.warn(`fetch ${url} attempt ${attempt} failed: ${error instanceof Error ? error.message : String(error)}`);
      await new Promise((resolve) => setTimeout(resolve, 800 * attempt));
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError;
}

/** Decode a CIS-8004 setMetadata payload: key then value, each u32 LE length prefixed. */
function decodeMetadata(rawHex: string): { key: string; value: string } | null {
  try {
    const bytes = new Uint8Array(Buffer.from(rawHex, 'hex'));
    const text = new TextDecoder().decode(bytes);
    for (const key of ['rootline-passport-fingerprint', 'rootline-role']) {
      const at = text.indexOf(key);
      if (at < 0) continue;
      const lengthAt = at + key.length;
      const valueLength =
        bytes[lengthAt] |
        (bytes[lengthAt + 1] << 8) |
        (bytes[lengthAt + 2] << 16) |
        (bytes[lengthAt + 3] << 24);
      if (!Number.isFinite(valueLength) || valueLength <= 0 || valueLength > 128) continue;
      const valueStart = lengthAt + 4;
      const value = new TextDecoder().decode(
        bytes.subarray(valueStart, valueStart + valueLength),
      );
      return { key, value };
    }
    return null;
  } catch {
    return null;
  }
}

interface HistoryEvent {
  event_name?: string;
  tx_hash?: string;
  payload?: { raw_hex?: string };
}

async function main(): Promise<void> {
  const tokens = [];
  for (const agent of AGENTS) {
    const agentData = (await fetchJson(
      `${INDEXER_URL}/agents/${agent.tokenId}?network=testnet`,
    )) as {
      agent?: { status?: string; owner_account?: string; registered_at?: string };
    };
    const history = (await fetchJson(
      `${INDEXER_URL}/agents/${agent.tokenId}/history?network=testnet`,
    )) as { events?: HistoryEvent[] };
    let roleLinked = false;
    let fingerprintLinked = false;
    let fingerprint: string | null = null;
    let fingerprintTx: string | null = null;
    let registerTx = '';
    for (const event of history.events ?? []) {
      const raw = event.payload?.raw_hex ?? '';
      if (event.event_name === 'Registered' && event.tx_hash) {
        registerTx = event.tx_hash;
      }
      if (event.event_name !== 'MetadataSet') continue;
      const decoded = decodeMetadata(raw);
      if (!decoded) continue;
      if (decoded.key === 'rootline-role') roleLinked = true;
      if (decoded.key === 'rootline-passport-fingerprint') {
        fingerprintLinked = true;
        fingerprint = decoded.value;
        fingerprintTx = event.tx_hash ?? null;
      }
    }
    tokens.push({
      tokenId: agent.tokenId,
      role: agent.role,
      name: agent.name,
      status: agentData.agent?.status ?? 'unknown',
      owner: agentData.agent?.owner_account ?? ROOT_PRINCIPAL,
      registeredAt: agentData.agent?.registered_at ?? '',
      registerTx,
      roleLinked,
      fingerprintLinked,
      fingerprint,
      fingerprintTx,
    });
    console.log(
      `token ${agent.tokenId}: ${agentData.agent?.status ?? 'unknown'}, roleLinked=${roleLinked}, fingerprintLinked=${fingerprintLinked}`,
    );
  }

  const balanceOf = async (address: string): Promise<string> => {
    const data = (await fetchJson(`${WALLET_PROXY_URL}/v0/accBalance/${address}`)) as {
      currentBalance?: { accountAmount?: string };
    };
    return data.currentBalance?.accountAmount ?? '0';
  };
  const [facilitator, payer, human] = await Promise.all([
    balanceOf(FACILITATOR_ADDRESS),
    balanceOf(PAYER_ADDRESS),
    balanceOf(ROOT_PRINCIPAL),
  ]);
  console.log(`balances: facilitator ${facilitator}, payer ${payer}, human ${human}`);

  const payment = (await fetchJson(
    `${WALLET_PROXY_URL}/v0/submissionStatus/${PAYMENT_TX}`,
  )) as {
    status?: string;
    outcome?: string;
    sender?: string;
    sponsor?: { sponsor?: string; cost?: string };
    to?: string;
    amount?: string;
    blockHashes?: string[];
  };
  console.log(`payment ${PAYMENT_TX.slice(0, 12)}...: ${payment.status}/${payment.outcome}`);

  const state = {
    generatedAt: new Date().toISOString(),
    tokens,
    anchors: ANCHORS,
    anchorProvenance: ANCHOR_PROVENANCE,
    balances: { facilitator, payer, human },
    payment: {
      txHash: PAYMENT_TX,
      block: payment.blockHashes?.[0] ?? '',
      status: payment.status ?? 'unknown',
      outcome: payment.outcome ?? 'unknown',
      sender: payment.sender ?? PAYER_ADDRESS,
      sponsor: payment.sponsor?.sponsor ?? FACILITATOR_ADDRESS,
      sponsorCost: payment.sponsor?.cost ?? '0',
      to: payment.to ?? ROOT_PRINCIPAL,
      amount: payment.amount ?? '1000000',
    },
  };
  const outPath = join(ROOT, 'app', 'live-state.json');
  writeFileSync(outPath, `${JSON.stringify(state, null, 2)}\n`);
  console.log(`wrote ${outPath}`);
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
});
