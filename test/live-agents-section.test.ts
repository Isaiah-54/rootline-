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
import { readFileSync } from 'node:fs';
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

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const HUMAN_WALLET = '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';
const FACILITATOR = '3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2';
const FINGERPRINT_1703 =
  '14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64';
const FINGERPRINT_TX_1703 =
  'c1fe24af3c847d0e95769d6b921306f227cd54872ac61e8dfcc5f3e1fe818ab1';
const ANCHOR_TX_1703 =
  'e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67';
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
  test('three tokens, all Active, all owned by the human wallet', () => {
    const state = loadSnapshot();
    expect(state.tokens.map((t) => t.tokenId)).toEqual([1703, 1704, 1705]);
    expect(state.tokens.map((t) => t.role)).toEqual([
      'procurement',
      'research',
      'price comparison',
    ]);
    for (const token of state.tokens) {
      expect(token.status).toBe('Active');
      expect(token.owner).toBe(HUMAN_WALLET);
    }
  });

  test('only 1703 has role and fingerprint metadata on chain', () => {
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
    for (const id of [1704, 1705]) {
      const token = byId.get(id)!;
      expect(token.roleLinked).toBe(false);
      expect(token.fingerprintLinked).toBe(false);
      expect(token.fingerprint).toBeNull();
      expect(token.fingerprintTx).toBeNull();
    }
    expect(byId.get(1704)!.registerTx).toBe(
      '5a8bed731fd82d00581b3ede93f94622b043a4f14fa01244d552337422a3e9e8',
    );
    expect(byId.get(1705)!.registerTx).toBe(
      '3873b2c44ffa56202c85f38f3b0133ecef44b2a8b62349509423d07b2542f300',
    );
  });

  test('only the procurement anchor exists, sent by the facilitator', () => {
    const state = loadSnapshot();
    const byId = new Map(state.anchors.map((a) => [a.tokenId, a]));
    const proc = byId.get(1703)!;
    expect(proc.status).toBe('anchored');
    expect(proc.txHash).toBe(ANCHOR_TX_1703);
    expect(proc.sender).toBe(FACILITATOR);
    expect(proc.fingerprint).toBe(FINGERPRINT_1703);
    for (const id of [1704, 1705]) {
      const anchor = byId.get(id)!;
      expect(anchor.status).toBe('pending');
      expect(anchor.txHash).toBeNull();
      expect(anchor.fingerprint).toBeNull();
    }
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

  test('section shows all three agents with honest metadata states', () => {
    const html = liveAgentsSectionHtml(loadSnapshot());
    expect(html).toContain('Procurement agent');
    expect(html).toContain('Research agent');
    expect(html).toContain('Price comparison agent');
    expect(html).toContain('Token id');
    expect(html).toContain(HUMAN_WALLET.slice(0, 12));
    // Exactly one token has its fingerprint linked; the other two are pending.
    expect(html.match(/Role and fingerprint linked/g)?.length).toBe(1);
    expect(html.match(/Metadata pending/g)?.length).toBe(2);
    expect(html.match(/RegisterData anchor pending/g)?.length).toBe(2);
    expect(html).toContain('RegisterData anchor on chain');
    expect(html).toContain('No fingerprint metadata on chain yet.');
  });

  test('section links every live hash in the CCDScan query format', () => {
    const html = liveAgentsSectionHtml(loadSnapshot());
    for (const tx of [
      'b5fdc6b706a33948dc3c82eca14e681adfe661d29797fc099f82362a4c039695',
      '5a8bed731fd82d00581b3ede93f94622b043a4f14fa01244d552337422a3e9e8',
      '3873b2c44ffa56202c85f38f3b0133ecef44b2a8b62349509423d07b2542f300',
      FINGERPRINT_TX_1703,
      ANCHOR_TX_1703,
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
    expect(html).toContain('sent by the facilitator account');
    expect(html).toContain('Pending: research (token 1704), price comparison (token 1705)');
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
  test('graph page has the live section beside the mock tree', () => {
    const partial = readFileSync(join(ROOT, 'src/frontend/pages/graph.html'), 'utf8');
    expect(partial).toContain('<h2>Live testnet agents');
    expect(partial).toContain('id="liveAgents"');
    expect(partial).toContain('>MOCK<');
    expect(partial).toContain('>LIVE<');
    expect(partial).toContain('The tree above is a mock copy built in this browser');
    expect(partial).toContain('This section is the live record');
  });

  test('dashboard has the live section with the payment line', () => {
    const partial = readFileSync(join(ROOT, 'src/frontend/pages/dashboard.html'), 'utf8');
    expect(partial).toContain('<h2>Live testnet agents');
    expect(partial).toContain('id="agentCards"');
    expect(partial).toContain('id="livePaymentLine"');
    expect(partial).toContain('>LIVE<');
    expect(partial).toContain('That demo chain is a mock copy');
    expect(partial).toContain('This section is the live record');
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
