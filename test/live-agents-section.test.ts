/**
 * Live testnet agents section tests.
 *
 * The "Live testnet agents" section on the Dashboard and the Authority
 * graph page shows the real on chain record beside the mock demo chain.
 * These tests pin the verified facts (no invented metadata, no invented
 * anchors, no claim the root passport is signed, no claim the anchor
 * came from the human wallet), the rendering of that record, and the
 * copy rule (no hyphens or dashes in visible copy).
 *
 * No chain, no network: the snapshot in app/live-state.json is read
 * from disk and rendered by the pure functions in
 * src/frontend/live-agents.ts.
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, test } from 'vitest';
import {
  CCDSCAN_TX,
  liveAgentsSectionHtml,
  liveAnchorSummaryHtml,
  livePaymentHtml,
  type LiveState,
} from '../src/frontend/live-agents.js';

/**
 * The repo root: the source test lives in test/, the compiled copy in
 * dist/test/, one level deeper. Walk up until app/live-state.json is
 * found so both copies read the same snapshot and partials.
 */
function findRoot(): string {
  let dir = dirname(dirname(fileURLToPath(import.meta.url)));
  while (!existsSync(join(dir, 'app', 'live-state.json')) && dirname(dir) !== dir) {
    dir = dirname(dir);
  }
  return dir;
}

const ROOT = findRoot();
const HUMAN_WALLET = '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';
const FACILITATOR = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const FINGERPRINT_1703 =
  '14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64';
const FINGERPRINT_TX_1703 =
  'c1fe24af3c847d0e95769d6b921306f227cd54872ac61e8dfcc5f3e1fe818ab1';
const ANCHOR_TX_1703 =
  'e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67';
const FINGERPRINT_1704 =
  'ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622';
const FINGERPRINT_TX_1704 =
  '177e6ee53da97c4b2e142767e570a267f31462da67c521e19ecc950a9e3fd06a';
const ANCHOR_TX_1704 =
  'f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6';
const FINGERPRINT_1705 =
  '0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b';
const FINGERPRINT_TX_1705 =
  '9c8b6ae256ddad722f73c8977dc2d0f2b7399e9cfba4ec775519a090b8792cc0';
const ANCHOR_TX_1705 =
  'd8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de';
const FINGERPRINT_1754 =
  '913459a0e719fcfb3daaeaea48540b80f77fd7c613f4655ebeaa9c400eaffffc';
const FINGERPRINT_TX_1754 =
  '8fc913ddf8f9de7f4c88364589fe374f29039c237c10cd5e5614c4330d959e47';
const ANCHOR_TX_1754 =
  '54d42acac0466159f373bfdd5c7c0b9290054dc9265ee0049b6eb0ea92679b17';
const REGISTER_TX_1754 =
  'bddd4d3e0f55c8fe7d21a9fe08b24114ff1834ea6b820a3acb2984ea7702330e';
const PAYMENT_TX =
  'cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910';

function loadSnapshot(): LiveState {
  const raw = readFileSync(join(ROOT, 'app/live-state.json'), 'utf8');
  return { ...(JSON.parse(raw) as LiveState), live: false };
}

/** Visible text only: strip tags, then check the copy itself. */
function visibleText(html: string): string {
  return html
    .replace(/<[^>]*>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

describe('live-state.json consistency', () => {
  test('four tokens, all Active, all owned by the human wallet', () => {
    const state = loadSnapshot();
    expect(state.tokens.map((t) => t.tokenId)).toEqual([1703, 1704, 1705, 1754]);
    expect(state.tokens.map((t) => t.role)).toEqual([
      'procurement',
      'research',
      'price comparison',
      'research',
    ]);
    for (const token of state.tokens) {
      expect(token.status).toBe('Active');
      expect(token.owner).toBe(HUMAN_WALLET);
    }
  });

  test('all four have role and fingerprint metadata on chain', () => {
    const state = loadSnapshot();
    const byId = new Map(state.tokens.map((t) => [t.tokenId, t]));
    const proc = byId.get(1703)!;
    expect(proc.roleLinked).toBe(true);
    expect(proc.fingerprintLinked).toBe(true);
    expect(proc.fingerprint).toBe(FINGERPRINT_1703);
    expect(proc.fingerprintTx).toBe(FINGERPRINT_TX_1703);
    expect(proc.registerTx).toBe(
      'b5fdc6b706a33948dc3c82eca14e681adfe661d29797fc099f82362a4c039695',
    );
    const research = byId.get(1704)!;
    expect(research.roleLinked).toBe(true);
    expect(research.fingerprintLinked).toBe(true);
    expect(research.fingerprint).toBe(FINGERPRINT_1704);
    expect(research.fingerprintTx).toBe(FINGERPRINT_TX_1704);
    expect(research.registerTx).toBe(
      '5a8bed731fd82d00581b3ede93f94622b043a4f14fa01244d552337422a3e9e8',
    );
    const price = byId.get(1705)!;
    expect(price.roleLinked).toBe(true);
    expect(price.fingerprintLinked).toBe(true);
    expect(price.fingerprint).toBe(FINGERPRINT_1705);
    expect(price.fingerprintTx).toBe(FINGERPRINT_TX_1705);
    expect(price.registerTx).toBe(
      '3873b2c44ffa56202c85f38f3b0133ecef44b2a8b62349509423d07b2542f300',
    );
    const child = byId.get(1754)!;
    expect(child.roleLinked).toBe(true);
    expect(child.fingerprintLinked).toBe(true);
    expect(child.fingerprint).toBe(FINGERPRINT_1754);
    expect(child.fingerprintTx).toBe(FINGERPRINT_TX_1754);
    expect(child.registerTx).toBe(REGISTER_TX_1754);
  });

  test('all four anchors exist, sent by the facilitator', () => {
    const state = loadSnapshot();
    const byId = new Map(state.anchors.map((a) => [a.tokenId, a]));
    const proc = byId.get(1703)!;
    expect(proc.status).toBe('anchored');
    expect(proc.txHash).toBe(ANCHOR_TX_1703);
    expect(proc.sender).toBe(FACILITATOR);
    expect(proc.fingerprint).toBe(FINGERPRINT_1703);
    const research = byId.get(1704)!;
    expect(research.status).toBe('anchored');
    expect(research.txHash).toBe(ANCHOR_TX_1704);
    expect(research.sender).toBe(FACILITATOR);
    expect(research.fingerprint).toBe(FINGERPRINT_1704);
    const price = byId.get(1705)!;
    expect(price.status).toBe('anchored');
    expect(price.txHash).toBe(ANCHOR_TX_1705);
    expect(price.sender).toBe(FACILITATOR);
    expect(price.fingerprint).toBe(FINGERPRINT_1705);
    const child = byId.get(1754)!;
    expect(child.status).toBe('anchored');
    expect(child.txHash).toBe(ANCHOR_TX_1754);
    expect(child.sender).toBe(FACILITATOR);
    expect(child.fingerprint).toBe(FINGERPRINT_1754);
    expect(state.anchorProvenance).toContain('facilitator account');
    expect(state.anchorProvenance).toContain('not by the human root wallet');
  });

  test('x402 payment settled 1 test CCD', () => {
    const state = loadSnapshot();
    expect(state.payment.txHash).toBe(PAYMENT_TX);
    expect(state.payment.status).toBe('finalized');
    expect(state.payment.outcome).toBe('success');
    expect(state.payment.amount).toBe('1000000');
    expect(state.payment.to).toBe(HUMAN_WALLET);
  });
});

describe('live agents section rendering', () => {
  test('CCDScan links use the query format, never path URLs', () => {
    expect(CCDSCAN_TX).toBe(
      'https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=',
    );
    expect(CCDSCAN_TX).not.toContain('/transactions/');
    expect(CCDSCAN_TX).not.toContain('/transaction/');
  });

  test('section shows all four agents with honest metadata states', () => {
    const html = liveAgentsSectionHtml(loadSnapshot());
    expect(html).toContain('Procurement agent');
    expect(html).toContain('Research agent');
    expect(html).toContain('Price comparison agent');
    expect(html).toContain('Research child agent');
    expect(html).toContain('Token id');
    expect(html).toContain(HUMAN_WALLET.slice(0, 12));
    // All four tokens have their fingerprints linked; nothing is pending.
    expect(html.match(/Role and fingerprint linked/g)?.length).toBe(4);
    expect(html).not.toContain('Metadata pending');
    expect(html).not.toContain('RegisterData anchor pending');
    expect(html.match(/RegisterData anchor on chain/g)?.length).toBe(4);
    expect(html).not.toContain('No fingerprint metadata on chain yet.');
  });

  test('section links every live hash in the CCDScan query format', () => {
    const html = liveAgentsSectionHtml(loadSnapshot());
    for (const tx of [
      'b5fdc6b706a33948dc3c82eca14e681adfe661d29797fc099f82362a4c039695',
      '5a8bed731fd82d00581b3ede93f94622b043a4f14fa01244d552337422a3e9e8',
      '3873b2c44ffa56202c85f38f3b0133ecef44b2a8b62349509423d07b2542f300',
      REGISTER_TX_1754,
      FINGERPRINT_TX_1703,
      FINGERPRINT_TX_1704,
      FINGERPRINT_TX_1705,
      FINGERPRINT_TX_1754,
      ANCHOR_TX_1703,
      ANCHOR_TX_1704,
      ANCHOR_TX_1705,
      ANCHOR_TX_1754,
      PAYMENT_TX,
    ]) {
      expect(html).toContain(`${CCDSCAN_TX}${tx}`);
    }
    expect(html).not.toContain('/transactions/');
    expect(html).not.toContain('/transaction/');
  });

  test('anchor summary keeps the facilitator provenance, never the human wallet', () => {
    const html = liveAnchorSummaryHtml(loadSnapshot());
    expect(html).toContain('procurement (token 1703) is anchored on chain');
    expect(html).toContain('research (token 1704) is anchored on chain');
    expect(html).toContain('price comparison (token 1705) is anchored on chain');
    expect(html).toContain('research (token 1754) is anchored on chain');
    expect(html).toContain('sent by the facilitator account');
    expect(html).not.toContain('Pending:');
    expect(html).toContain('not by the human root wallet');
    expect(html).not.toContain('sent by the human wallet');
  });

  test('payment line names the 1 test CCD settlement with its tx link', () => {
    const html = livePaymentHtml(loadSnapshot());
    expect(html).toContain('x402 payment: 1 test CCD settled on chain');
    expect(html).toContain(`${CCDSCAN_TX}${PAYMENT_TX}`);
    expect(html).toContain('The payer account paid, the facilitator account sponsored the gas');
  });

  test('rendered section copy has no hyphens or dashes', () => {
    const text = visibleText(liveAgentsSectionHtml(loadSnapshot()));
    expect(text).not.toContain('-');
    expect(text).not.toContain('–');
    expect(text).not.toContain('—');
    expect(text).not.toContain('on-chain');
    expect(text).not.toContain('in-browser');
  });
});

describe('live agents section in the page partials', () => {
  test('graph page has the live section with no mock copy', () => {
    const partial = readFileSync(join(ROOT, 'src/frontend/pages/graph.html'), 'utf8');
    expect(partial).toContain('<h2>Live testnet agents');
    expect(partial).toContain('id="liveAgents"');
    expect(partial).toContain('id="graphModeBadge"');
    expect(partial).toContain('>LIVE<');
    expect(partial).toContain('the three agents from the live run plus the live child Research agent, token 1754');
    expect(partial).toContain('This section is the live record');
    expect(partial).not.toContain('>MOCK<');
    expect(partial).not.toContain('The tree above is a mock copy built in this browser');
    expect(partial).not.toContain('Demo chain, built in this browser');
  });

  test('dashboard has the live section with the payment line', () => {
    const partial = readFileSync(join(ROOT, 'src/frontend/pages/dashboard.html'), 'utf8');
    expect(partial).toContain('<h2>Live testnet agents');
    expect(partial).toContain('id="agentCards"');
    expect(partial).toContain('id="livePaymentLine"');
    expect(partial).toContain('>LIVE<');
    expect(partial).toContain('The delegation page reads the same live chain');
    expect(partial).toContain('This section is the live record');
    expect(partial).not.toContain('That demo chain is a mock copy');
    expect(partial).not.toContain('Mock in this browser');
  });

  test('partial copy has no hyphens or dashes', () => {
    for (const file of ['graph.html', 'dashboard.html']) {
      const partial = readFileSync(join(ROOT, 'src/frontend/pages', file), 'utf8');
      const text = visibleText(partial);
      expect(text, file).not.toContain('-');
      expect(text, file).not.toContain('–');
      expect(text, file).not.toContain('—');
    }
  });
});
