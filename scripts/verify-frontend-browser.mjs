/**
 * Verify the ROOTLINE product frontend in a real headless browser.
 *
 * The frontend is a multi page site (app/index.html, app/graph.html,
 * app/delegation.html, app/verification.html, app/x402.html,
 * app/rogue-test.html, app/attack-lab.html, app/merchants.html) sharing one header, one footer, one stylesheet
 * and one bundle. This script serves app/ over HTTP, loads every page
 * at desktop 1280 and phone 390 widths, and exercises the flows:
 * dashboard live state and CTAs, authority graph, a delegation issue and a
 * delegation denial, the demo chain carrying across pages, verification
 * verdicts, the x402 payment, the Rogue Subagent Test end to end, the
 * Attack Lab scenarios, the Merchant Playground decisions, and
 * header navigation (including the mobile menu).
 *
 * Playwright is loaded from the genesis project's node_modules (read only);
 * it is not a dependency of this repo.
 *
 * Run: node scripts/verify-frontend-browser.mjs
 */
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { dirname, join, extname } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire('/home/hatch/workspace/genesis/package.json');
const { chromium } = require('playwright');

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const APP_DIR = join(ROOT, 'app');
const SHOTS_DIR = join(ROOT, 'verify-shots');
const PORT = 4173;

const MIME = {
  '.html': 'text/html',
  '.js': 'text/javascript',
  '.json': 'application/json',
  '.css': 'text/css',
};

const PAGES = [
  { url: '/', name: 'dashboard', label: 'Dashboard' },
  { url: '/graph.html', name: 'graph', label: 'Authority graph' },
  { url: '/delegation.html', name: 'delegate', label: 'Delegation' },
  { url: '/verification.html', name: 'verify', label: 'Verification' },
  { url: '/x402.html', name: 'x402', label: 'x402' },
  { url: '/rogue-test.html', name: 'demo', label: 'Rogue test' },
  { url: '/attack-lab.html', name: 'attack-lab', label: 'Attack Lab' },
  { url: '/merchants.html', name: 'merchants', label: 'Merchants' },
  { url: '/evidence.html', name: 'evidence', label: 'Evidence' },
];

const server = createServer(async (req, res) => {
  const path = req.url === '/' ? '/index.html' : (req.url ?? '/index.html').split('?')[0];
  const file = join(APP_DIR, path);
  try {
    const data = await readFile(file);
    res.writeHead(200, { 'content-type': MIME[extname(file)] ?? 'application/octet-stream' });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end('not found');
  }
});

const failures = [];
const notes = [];
function check(name, ok, detail = '') {
  if (ok) {
    notes.push(`PASS ${name}${detail ? ` (${detail})` : ''}`);
  } else {
    failures.push(`FAIL ${name}${detail ? ` (${detail})` : ''}`);
  }
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ` (${detail})` : ''}`);
}

async function overflowOf(page) {
  return page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
}

async function checkPageShell(page, def) {
  check(`${def.name}: boot error banner hidden`, (await page.locator('#bootError.show').count()) === 0);
  const overflow = await overflowOf(page);
  check(`${def.name}: no horizontal overflow`, overflow <= 0, `overflow ${overflow}px`);
  check(`${def.name}: header present`, (await page.locator('.site-header').count()) === 1);
  check(`${def.name}: footer present`, (await page.locator('.site-footer').count()) === 1);
  const navLinks = await page.locator('.site-header nav a').count();
  check(`${def.name}: header has 9 nav links`, navLinks === 9, `${navLinks} links`);
  const current = await page.locator('.site-header nav a[aria-current="page"]').count();
  check(`${def.name}: current page highlighted`, current === 1);
  const currentLabel = await page.locator('.site-header nav a[aria-current="page"]').textContent();
  check(`${def.name}: highlighted link is ${def.label}`, currentLabel?.trim() === def.label, currentLabel ?? '');
  const footText = await page.locator('.site-footer').textContent();
  check(`${def.name}: footer names ROOTLINE and testnet`, (footText?.includes('ROOTLINE') ?? false) && (footText?.includes('Testnet only') ?? false));
}

async function main() {
  await new Promise((resolve) => server.listen(PORT, resolve));
  console.log(`serving app/ on http://127.0.0.1:${PORT}/`);

  const proxy = process.env.HTTPS_PROXY ?? process.env.https_proxy ?? '';
  const browser = await chromium.launch({
    executablePath: '/home/hatch/.cache/ms-playwright/chromium-1248/chrome-linux64/chrome',
    args: proxy ? [`--proxy-server=${proxy}`] : [],
  });

  // ---------------------------------------------------------- desktop 1280
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  const consoleErrors = [];
  const pageErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', (error) => pageErrors.push(String(error)));

  // Dashboard.
  await page.goto(`http://127.0.0.1:${PORT}/`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(2500);
  await checkPageShell(page, PAGES[0]);
  const liveLabel = await page.locator('#liveLabel').textContent();
  check('dashboard live label set', Boolean(liveLabel && liveLabel.length > 5), liveLabel ?? '');
  const agentCards = await page.locator('#agentCards .agent-card').count();
  check('dashboard shows 3 agent cards', agentCards === 3, `${agentCards} cards`);
  const cardText = await page.locator('#agentCards').textContent();
  check('dashboard shows 1703 metadata linked', cardText?.includes('Role and fingerprint linked') ?? false);
  check(
    'dashboard shows all three metadata linked',
    (cardText?.match(/Role and fingerprint linked/g) ?? []).length === 3,
    cardText?.slice(0, 80) ?? '',
  );
  check('dashboard shows no metadata pending', !(cardText?.includes('Metadata pending') ?? true));
  const rootText = await page.locator('#rootKv').textContent();
  check('dashboard shows human root account', rootText?.includes('2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8') ?? false);
  const liveHeadings = await page.locator('h2:has-text("Live testnet agents")').count();
  check('dashboard live agents heading present', liveHeadings === 1, `${liveHeadings} headings`);
  const liveBadge = await page.locator('h2:has-text("Live testnet agents") .badge').textContent();
  check('dashboard live section labelled LIVE', liveBadge?.trim() === 'LIVE', liveBadge ?? '');
  const payLine = await page.locator('#livePaymentLine').textContent();
  check(
    'dashboard payment line shows 1 test CCD settled',
    payLine?.includes('x402 payment: 1 test CCD settled on chain') ?? false,
    payLine?.slice(0, 100) ?? '',
  );
  const payHref = await page.locator('#livePaymentLine a').getAttribute('href');
  check(
    'dashboard payment link uses CCDScan query format',
    payHref === 'https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910',
    payHref ?? '',
  );
  // The facilitator balance is live testnet data and drifts as the
  // facilitator pays gas, so check for the label and a CCD value
  // rather than one exact balance.
  check('dashboard shows facilitator balance', (rootText?.includes('Facilitator balance') ?? false) && (rootText?.includes('CCD') ?? false), rootText?.slice(0, 120) ?? '');

  // Dashboard CTAs: three prominent action buttons near the top.
  const ctaCount = await page.locator('.cta-row a.btn').count();
  check('dashboard has 3 CTA buttons', ctaCount === 3, `${ctaCount} buttons`);
  const ctaText = await page.locator('.cta-row').textContent();
  check('CTA 1 explores the interactive demo', ctaText?.includes('Explore the interactive demo') ?? false);
  check('CTA 2 runs the Rogue Subagent Test', ctaText?.includes('Run the Rogue Subagent Test') ?? false);
  check('CTA 3 connects wallet for the live testnet demo', ctaText?.includes('Connect wallet for the live testnet demo') ?? false);
  const ctaHrefs = await page.locator('.cta-row a.btn').evaluateAll((els) => els.map((a) => a.getAttribute('href')));
  check('CTA targets are graph, rogue test and live run', ctaHrefs[0] === './graph.html' && ctaHrefs[1] === './rogue-test.html' && ctaHrefs[2] === '../index.html', ctaHrefs.join(', '));

  // Authority graph.
  await page.goto(`http://127.0.0.1:${PORT}/graph.html`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(800);
  await checkPageShell(page, PAGES[1]);
  const graphNodes = await page.locator('#graphTree .node').count();
  check('graph shows 3 nodes', graphNodes === 3, `${graphNodes} nodes`);
  await page.click('#graphTree .node[data-fp]');
  await page.waitForTimeout(300);
  const blastVisible = await page.locator('#blastPanel').isVisible();
  check('blast radius panel appears on node click', blastVisible);
  const blastText = await page.locator('#blastList').textContent();
  check('blast radius lists descendants', blastText?.includes('REVOKED_ANCESTOR') ?? false);

  // Live testnet agents beside the mock tree: the live fetch falls back
  // to the snapshot, so wait for the cards rather than a fixed delay.
  await page.waitForFunction(
    () => document.querySelectorAll('#liveAgents .agent-card').length === 3,
    { timeout: 20000 },
  );
  const liveCards = await page.locator('#liveAgents .agent-card').count();
  check('graph live agents show 3 cards', liveCards === 3, `${liveCards} cards`);
  const liveText = await page.locator('#liveAgents').textContent();
  check('graph live agents show 1703 metadata linked', liveText?.includes('Role and fingerprint linked') ?? false);
  check(
    'graph live agents show all three metadata linked',
    (liveText?.match(/Role and fingerprint linked/g) ?? []).length === 3,
    liveText?.slice(0, 80) ?? '',
  );
  check('graph live agents show no metadata pending', !(liveText?.includes('Metadata pending') ?? true));
  check(
    'graph live agents show all three anchors on chain',
    (liveText?.match(/RegisterData anchor on chain/g) ?? []).length === 3,
    liveText?.slice(0, 80) ?? '',
  );
  // The anchor tx link appears twice: once in the 1703 card and once
  // in the anchor summary below the cards.
  check(
    'graph live agents show anchor tx link in query format',
    (await page.locator('#liveAgents a[href*="dtransaction=e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67"]').count()) === 2,
  );
  check(
    'graph live agents show payment line',
    liveText?.includes('x402 payment: 1 test CCD settled on chain') ?? false,
  );
  check(
    'graph live agents payment link uses query format',
    (await page.locator('#liveAgents a[href*="dtransaction=cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910"]').count()) === 1,
  );
  check(
    'graph live agents name the facilitator as anchor sender',
    liveText?.includes('Sent by the facilitator account, not the human wallet') ?? false,
  );
  const mockBadge = await page.locator('h2:has-text("Authority graph") .badge.info').textContent();
  check('graph demo tree labelled MOCK', mockBadge?.trim() === 'MOCK', mockBadge ?? '');
  const graphLiveBadge = await page.locator('h2:has-text("Live testnet agents") .badge').textContent();
  check('graph live section labelled LIVE', graphLiveBadge?.trim() === 'LIVE', graphLiveBadge ?? '');

  // Delegation.
  await page.goto(`http://127.0.0.1:${PORT}/delegation.html`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(800);
  await checkPageShell(page, PAGES[2]);
  await page.click('#delEscalateBtn');
  await page.click('#delIssueBtn');
  await page.waitForTimeout(500);
  const delResult = await page.locator('#delResult').textContent();
  check('escalation delegation refused', delResult?.includes('PERMISSION_EXCEEDS_PARENT') ?? false, delResult?.slice(0, 80) ?? '');

  // A valid delegation: parent procurement, child 1706, read only.
  await page.selectOption('#delParent', { index: 0 });
  await page.waitForTimeout(200);
  await page.fill('#delChildName', 'Audit agent');
  await page.fill('#delChildToken', '1706');
  await page.fill('#delExpiry', '2027-12-09');
  await page.fill('#delSpend', '');
  await page.click('#delIssueBtn');
  await page.waitForTimeout(500);
  const delOk = await page.locator('#delResult').textContent();
  check('valid delegation issued', delOk?.includes('Delegation issued') ?? false, delOk?.slice(0, 80) ?? '');

  // The issued passport carries across pages (shared demo chain).
  await page.goto(`http://127.0.0.1:${PORT}/graph.html`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(800);
  const graphAfter = await page.locator('#graphTree .node').count();
  check('graph shows issued passport after delegation', graphAfter === 4, `${graphAfter} nodes`);

  // Verification.
  await page.goto(`http://127.0.0.1:${PORT}/verification.html`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(800);
  await checkPageShell(page, PAGES[3]);
  const agentOptions = await page.locator('#verAgent option').count();
  check('verification lists issued passport', agentOptions === 4, `${agentOptions} options`);
  // Price comparison + READ_DATA -> ALLOW.
  await page.selectOption('#verAgent', { index: 2 });
  await page.selectOption('#verAction', 'READ_DATA');
  await page.click('#verRunBtn');
  await page.waitForTimeout(500);
  let verText = await page.locator('#verResult').textContent();
  check('verify price READ_DATA is ALLOW', verText?.includes('ALLOW') ?? false);
  // Price comparison + MAKE_PURCHASE -> ACTION_NOT_PERMITTED.
  await page.selectOption('#verAction', 'MAKE_PURCHASE');
  await page.click('#verRunBtn');
  await page.waitForTimeout(500);
  verText = await page.locator('#verResult').textContent();
  check('verify price MAKE_PURCHASE is ACTION_NOT_PERMITTED', verText?.includes('ACTION_NOT_PERMITTED') ?? false);
  // Revoke root first -> REVOKED_ANCESTOR.
  await page.selectOption('#verAction', 'READ_DATA');
  await page.check('#verRevoke');
  await page.click('#verRunBtn');
  await page.waitForTimeout(500);
  verText = await page.locator('#verResult').textContent();
  check('verify with revoked root is REVOKED_ANCESTOR', verText?.includes('REVOKED_ANCESTOR') ?? false);
  await page.uncheck('#verRevoke');
  // Stale revocation data -> STALE_REVOCATION_DATA.
  await page.check('#verStale');
  await page.click('#verRunBtn');
  await page.waitForTimeout(500);
  verText = await page.locator('#verResult').textContent();
  check('verify with stale data is STALE_REVOCATION_DATA', verText?.includes('STALE_REVOCATION_DATA') ?? false);
  await page.uncheck('#verStale');

  // x402.
  await page.goto(`http://127.0.0.1:${PORT}/x402.html`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(1500);
  await checkPageShell(page, PAGES[4]);
  const x402Text = await page.locator('main').textContent();
  check('x402 shows facilitator configured', x402Text?.includes('Configured') ?? false);
  check('x402 shows facilitator address', x402Text?.includes('3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2') ?? false);
  check('x402 shows finalized payment', x402Text?.includes('Finalized on chain') ?? false);
  check('x402 shows 1 CCD amount', x402Text?.includes('1 CCD') ?? false);
  check('x402 shows payment tx', x402Text?.includes('cf07bc909ac62f59') ?? false);

  // Rogue test.
  await page.goto(`http://127.0.0.1:${PORT}/rogue-test.html`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(800);
  await checkPageShell(page, PAGES[5]);
  await page.click('#demoRunBtn');
  await page.waitForFunction(
    () => document.querySelector('#demoSteps .banner') !== null,
    { timeout: 30000 },
  );
  const demoText = await page.locator('#demoSteps').textContent();
  const passCount = await page.locator('#demoSteps .step .badge:not(.bad)').count();
  check('rogue test all 6 steps pass', passCount === 6, `${passCount} pass badges`);
  check('rogue test step 3 is PERMISSION_EXCEEDS_PARENT', demoText?.includes('PERMISSION_EXCEEDS_PARENT') ?? false);
  check('rogue test step 4 is ACTION_NOT_PERMITTED', demoText?.includes('ACTION_NOT_PERMITTED') ?? false);
  check('rogue test step 6 is REVOKED_ANCESTOR', demoText?.includes('REVOKED_ANCESTOR') ?? false);
  check('rogue test completion banner', demoText?.includes('zero permission escalation') ?? false);
  check(
    'rogue test step 5 is honest about the payment',
    (demoText?.includes('The verifier authorises the read only request') ?? false) &&
      (demoText?.includes('The separate live x402 demonstration shows the 1 test CCD payment settlement') ?? false) &&
      !(demoText?.includes('Merchant issues a 402 for 1 test CCD and the x402 payment completes.') ?? true),
  );
  check(
    'rogue test step 6 runs the signed authorisation path',
    (demoText?.includes('Human signs a revocation authorisation') ?? false) &&
      (demoText?.includes('signature verifies against the human account key') ?? false) &&
      (demoText?.includes('nonce is fresh') ?? false) &&
      (demoText?.includes('expiry is within the 600 second authorisation window') ?? false) &&
      (demoText?.includes('Revocation anchored: mock_tx_revoke_') ?? false),
  );
  const evidenceText = await page.locator('#demoEvidence').textContent();
  check(
    'rogue test evidence section shows expected vs actual with mock source',
    (evidenceText?.includes('Evidence: expected vs actual reason codes') ?? false) &&
      (evidenceText?.includes('PERMISSION_EXCEEDS_PARENT') ?? false) &&
      (evidenceText?.includes('REVOKED_ANCESTOR') ?? false) &&
      (evidenceText?.includes('Mock: in-browser chain') ?? false),
  );

  // Attack Lab: nothing runs on load. Clicking Run all runs the five
  // scenarios through the engine, each ending in its denial.
  await page.goto(`http://127.0.0.1:${PORT}/attack-lab.html`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(800);
  await checkPageShell(page, PAGES[6]);
  const labScoreBefore = await page.locator('#labScore').textContent();
  check('attack lab starts unrun', labScoreBefore?.includes('Not run yet') ?? false, labScoreBefore ?? '');
  await page.click('#labRunBtn');
  await page.waitForTimeout(1800);
  const labScore = await page.locator('#labScore').textContent();
  check('attack lab scorecard shows 5 of 5 blocked', labScore?.includes('5 of 5') ?? false, labScore ?? '');
  const labText = await page.locator('main').textContent();
  check('attack lab A is PERMISSION_EXCEEDS_PARENT', labText?.includes('PERMISSION_EXCEEDS_PARENT') ?? false);
  check('attack lab B is EXPIRED', labText?.includes('EXPIRED') ?? false);
  check('attack lab C is REVOKED_ANCESTOR', labText?.includes('REVOKED_ANCESTOR') ?? false);
  check('attack lab D is FINGERPRINT_MISMATCH', labText?.includes('FINGERPRINT_MISMATCH') ?? false);
  check('attack lab E is BAD_SIGNATURE', labText?.includes('BAD_SIGNATURE') ?? false);
  const labBlocked = await page.locator('.lab-card .badge:text-is("Blocked")').count();
  check('attack lab shows 5 Blocked badges', labBlocked === 5, `${labBlocked} Blocked badges`);
  check(
    'attack lab evidence lines show expected vs actual with mock source',
    (labText?.includes('Evidence: expected') ?? false) &&
      (labText?.includes('Source: Mock: in-browser chain') ?? false),
  );
  check('attack lab states it is not a certification', labText?.includes('not a real world security certification') ?? false);
  check('attack lab results carry a run marker', labText?.includes('Run #') ?? false);
  // Re-running one scenario keeps its denial and bumps the run marker.
  await page.click('#labRunD');
  await page.waitForTimeout(500);
  const labD = await page.locator('#labResultD').textContent();
  check('attack lab D still denies after re-run', labD?.includes('FINGERPRINT_MISMATCH') ?? false);
  check('attack lab D shows a later run number', /Run #([6-9]|1[0-9])/.test(labD ?? ''), labD?.slice(-80) ?? '');

  // Merchant Playground: nothing runs on load. Clicking runs both checks:
  // same agent, Merchant A accepts, Merchant B rejects.
  await page.goto(`http://127.0.0.1:${PORT}/merchants.html`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(800);
  await checkPageShell(page, PAGES[7]);
  const merchBefore = await page.locator('#merchResultA').textContent();
  check('merchants start unrun', merchBefore?.includes('Not run yet') ?? false, merchBefore ?? '');
  await page.click('#merchRunBtn');
  await page.waitForTimeout(600);
  const merchA = await page.locator('#merchResultA').textContent();
  check('merchant A accepts the read', merchA?.includes('ALLOW') ?? false, merchA?.slice(0, 80) ?? '');
  const merchB = await page.locator('#merchResultB').textContent();
  check('merchant B rejects the purchase', merchB?.includes('ACTION_NOT_PERMITTED') ?? false, merchB?.slice(0, 80) ?? '');
  const merchText = await page.locator('main').textContent();
  check('merchants labelled mock in this browser', merchText?.includes('Mock in this browser') ?? false);
  check('merchants results carry a run marker', merchText?.includes('Run #1') ?? false);

  // Judges evidence: every check reads testnet live with no wallet,
  // no seed and no saved chain. In this VM the headless browser
  // cannot reach the live endpoints through the authenticated egress
  // proxy, so the rows show FAILED with the reason; on a judge's
  // browser they read LIVE. Either way the structure must hold: four
  // agent cards, two payment cards, a summary, and no snapshot or
  // mock fallback anywhere on the page.
  await page.goto(`http://127.0.0.1:${PORT}/evidence.html`, { waitUntil: 'networkidle' });
  await page.waitForFunction(
    () => document.querySelectorAll('#evidenceAgents .agent-card').length === 4,
    { timeout: 90000 },
  );
  await checkPageShell(page, PAGES[8]);
  const evSummary = await page.locator('#evidenceSummary').textContent();
  check('evidence summary counts the checks', evSummary?.includes('checks read live') ?? false, evSummary?.slice(0, 100) ?? '');
  const evCards = await page.locator('#evidenceAgents .agent-card').count();
  check('evidence shows 4 agent cards', evCards === 4, `${evCards} cards`);
  const evPayCards = await page.locator('#evidencePayments .agent-card').count();
  check('evidence shows 2 payment cards', evPayCards === 2, `${evPayCards} cards`);
  const evText = await page.locator('main').textContent();
  check('evidence shows all four tokens', ['Token 1703', 'Token 1704', 'Token 1705', 'Token 1754'].every((t) => evText?.includes(t) ?? false));
  check('evidence shows the 1754 parent link', evText?.includes('Child of token 1703') ?? false);
  const evBadges = await page.locator('#evidenceAgents .agent-card .badge').count();
  check('evidence rows carry LIVE, Record or FAILED badges', evBadges >= 16, `${evBadges} badges`);
  check(
    'evidence badge rows are honest either way',
    (evText?.includes('no agent_uri set on chain') ?? false) ||
      (evText?.includes('The badge check could not be read live') ?? false),
  );
  check('evidence never falls back to a snapshot', !(evText?.includes('Snapshot') ?? true));
  check('evidence anchor rows name the facilitator as sender', (evText?.includes('Sent by the facilitator account, not the human wallet') ?? false) || (evText?.includes('The anchor transaction could not be read live') ?? false));
  const evPayLinks = await page.locator('#evidencePayments a[href*="dtransaction=66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558"]').count();
  check('evidence merchant payment links to CCDScan', evPayLinks === 1, `${evPayLinks} links`);
  const evX402Links = await page.locator('#evidencePayments a[href*="dtransaction=cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910"]').count();
  check('evidence x402 settlement links to CCDScan', evX402Links === 1, `${evX402Links} links`);
  // Dashboard links the evidence page in the body, not just the nav.
  await page.goto(`http://127.0.0.1:${PORT}/`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(1500);
  const dashEvLink = await page.locator('main a[href="./evidence.html"]').count();
  check('dashboard links the evidence page', dashEvLink >= 1, `${dashEvLink} links`);

  // Header navigation works: click a nav link and land on that page.
  await page.click('.site-header nav a[href="./verification.html"]');
  await page.waitForTimeout(800);
  check('header nav link navigates to verification', page.url().endsWith('/verification.html'), page.url());
  const navCurrent = await page.locator('.site-header nav a[aria-current="page"]').textContent();
  check('nav highlight follows navigation', navCurrent?.trim() === 'Verification', navCurrent ?? '');

  // The headless browser in this VM cannot reach the live indexer through
  // the authenticated egress proxy, so the live fetch fails and the page
  // falls back to the snapshot. Those resource load errors are the
  // environment, not the page; only count other console errors.
  const realConsoleErrors = consoleErrors.filter(
    (msg) => !/Failed to load resource/.test(msg),
  );
  check('no console errors on desktop', realConsoleErrors.length === 0, realConsoleErrors.slice(0, 3).join(' | '));
  check('no page errors on desktop', pageErrors.length === 0, pageErrors.slice(0, 3).join(' | '));

  await page.goto(`http://127.0.0.1:${PORT}/`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(2000);
  await page.screenshot({ path: join(SHOTS_DIR, 'verify-desktop.png'), fullPage: true });

  // ---------------------------------------------------------- phone 390
  const phone = await browser.newPage({ viewport: { width: 390, height: 844 } });
  const phoneErrors = [];
  phone.on('pageerror', (error) => phoneErrors.push(String(error)));
  for (const def of PAGES) {
    await phone.goto(`http://127.0.0.1:${PORT}${def.url}`, { waitUntil: 'networkidle' });
    await phone.waitForTimeout(1500);
    await checkPageShell(phone, def);
    const wide = await phone.evaluate(() => {
      const vw = document.documentElement.clientWidth;
      const out = [];
      for (const el of document.querySelectorAll('body *')) {
        const r = el.getBoundingClientRect();
        if (r.right > vw + 0.5) out.push(`${el.tagName}.${String(el.className).slice(0, 40)} right=${Math.round(r.right)}`);
      }
      return out.slice(0, 6);
    });
    if (wide.length > 0) console.log(`  wide elements on ${def.name}: ${wide.join(' | ')}`);
  }
  // Mobile menu: the button is visible, the nav is hidden until opened.
  await phone.goto(`http://127.0.0.1:${PORT}/`, { waitUntil: 'networkidle' });
  await phone.waitForTimeout(1500);
  const menuBtnVisible = await phone.locator('#menuBtn').isVisible();
  check('phone menu button visible', menuBtnVisible);
  const navHidden = await phone.locator('.site-header nav').isHidden();
  check('phone nav hidden until opened', navHidden);
  await phone.click('#menuBtn');
  await phone.waitForTimeout(300);
  const navShown = await phone.locator('.site-header nav').isVisible();
  check('phone nav opens on menu tap', navShown);
  await phone.click('.site-header nav a[href="./graph.html"]');
  await phone.waitForTimeout(800);
  check('phone nav link navigates to graph', phone.url().endsWith('/graph.html'), phone.url());
  const phoneGraphNodes = await phone.locator('#graphTree .node').count();
  check('phone graph renders 3 nodes', phoneGraphNodes === 3, `${phoneGraphNodes} nodes`);
  await phone.waitForFunction(
    () => document.querySelectorAll('#liveAgents .agent-card').length === 3,
    { timeout: 20000 },
  );
  const phoneLiveCards = await phone.locator('#liveAgents .agent-card').count();
  check('phone graph live agents show 3 cards', phoneLiveCards === 3, `${phoneLiveCards} cards`);
  const phoneOverflow = await phone.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  check('phone graph live section has no horizontal overflow', phoneOverflow <= 0, `overflow ${phoneOverflow}px`);
  check('no page errors on phone', phoneErrors.length === 0, phoneErrors.slice(0, 3).join(' | '));
  await phone.goto(`http://127.0.0.1:${PORT}/`, { waitUntil: 'networkidle' });
  await phone.waitForTimeout(2000);
  await phone.screenshot({ path: join(SHOTS_DIR, 'verify-phone.png'), fullPage: true });

  await browser.close();
  server.close();

  console.log(`\n${notes.length} passed, ${failures.length} failed`);
  if (failures.length > 0) {
    console.log('FAILURES:');
    for (const f of failures) console.log(`  ${f}`);
    process.exit(1);
  }
}

main().catch((error) => {
  console.error(error);
  server.close();
  process.exit(1);
});
