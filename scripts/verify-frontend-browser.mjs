/**
 * Verify the ROOTLINE product frontend in a real headless browser.
 *
 * Serves app/ over HTTP, loads it at desktop 1280 and phone 390 widths,
 * and exercises every tab: dashboard live state, authority graph, a
 * delegation issue and a delegation denial, verification verdicts, the
 * x402 payment, and the Rogue Subagent Test end to end.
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
const PORT = 4173;

const MIME = {
  '.html': 'text/html',
  '.js': 'text/javascript',
  '.json': 'application/json',
  '.css': 'text/css',
};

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

async function main() {
  await new Promise((resolve) => server.listen(PORT, resolve));
  console.log(`serving app/ on http://127.0.0.1:${PORT}/`);

  const proxy = process.env.HTTPS_PROXY ?? process.env.https_proxy ?? '';
  const browser = await chromium.launch({
    // The installed playwright expects a newer browser than the cached
    // 1248 build; point it at the cached executable directly.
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

  await page.goto(`http://127.0.0.1:${PORT}/`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(2500);

  check('boot error banner hidden', await page.locator('#bootError.show').count() === 0);
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  check('desktop no horizontal overflow', overflow <= 0, `overflow ${overflow}px`);

  const liveLabel = await page.locator('#liveLabel').textContent();
  check('dashboard live label set', Boolean(liveLabel && liveLabel.length > 5), liveLabel ?? '');
  const agentCards = await page.locator('#agentCards .agent-card').count();
  check('dashboard shows 3 agent cards', agentCards === 3, `${agentCards} cards`);
  const cardText = await page.locator('#agentCards').textContent();
  check('dashboard shows 1703 metadata linked', cardText?.includes('Role and fingerprint linked') ?? false);
  check('dashboard shows 1704 metadata pending', cardText?.includes('Metadata pending') ?? false);
  const rootText = await page.locator('#rootKv').textContent();
  check('dashboard shows human root account', rootText?.includes('2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8') ?? false);
  check('dashboard shows facilitator balance', rootText?.includes('94.44 CCD') ?? false);

  // ---------------------------------------------------------- authority graph
  await page.click('#tabs button[data-tab="graph"]');
  await page.waitForTimeout(400);
  const graphNodes = await page.locator('#graphTree .node').count();
  check('graph shows 3 nodes', graphNodes === 3, `${graphNodes} nodes`);
  await page.click('#graphTree .node[data-fp]');
  await page.waitForTimeout(300);
  const blastVisible = await page.locator('#blastPanel').isVisible();
  check('blast radius panel appears on node click', blastVisible);
  const blastText = await page.locator('#blastList').textContent();
  check('blast radius lists descendants', blastText?.includes('REVOKED_ANCESTOR') ?? false);

  // ---------------------------------------------------------- delegation
  await page.click('#tabs button[data-tab="delegate"]');
  await page.waitForTimeout(300);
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
  const graphAfter = await page.locator('#graphTree .node').count();
  check('graph still renders after delegation', graphAfter >= 3, `${graphAfter} nodes`);

  // ---------------------------------------------------------- verification
  await page.click('#tabs button[data-tab="verify"]');
  await page.waitForTimeout(300);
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

  // ---------------------------------------------------------- x402
  await page.click('#tabs button[data-tab="x402"]');
  await page.waitForTimeout(400);
  const x402Text = await page.locator('#tab-x402').textContent();
  check('x402 shows facilitator configured', x402Text?.includes('Configured') ?? false);
  check('x402 shows facilitator address', x402Text?.includes('3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2') ?? false);
  check('x402 shows finalized payment', x402Text?.includes('Finalized on chain') ?? false);
  check('x402 shows 1 CCD amount', x402Text?.includes('1 CCD') ?? false);
  check('x402 shows payment tx', x402Text?.includes('cf07bc909ac62f59') ?? false);

  // ---------------------------------------------------------- rogue test
  await page.click('#tabs button[data-tab="demo"]');
  await page.waitForTimeout(300);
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

  // The headless browser in this VM cannot reach the live indexer through
  // the authenticated egress proxy, so the live fetch fails and the page
  // falls back to the snapshot. Those resource load errors are the
  // environment, not the page; only count other console errors.
  const realConsoleErrors = consoleErrors.filter(
    (msg) => !/Failed to load resource/.test(msg),
  );
  check('no console errors on desktop', realConsoleErrors.length === 0, realConsoleErrors.slice(0, 3).join(' | '));
  check('no page errors on desktop', pageErrors.length === 0, pageErrors.slice(0, 3).join(' | '));

  await page.screenshot({ path: join(ROOT, 'app', 'verify-desktop.png'), fullPage: true });

  // ---------------------------------------------------------- phone 390
  const phone = await browser.newPage({ viewport: { width: 390, height: 844 } });
  const phoneErrors = [];
  phone.on('pageerror', (error) => phoneErrors.push(String(error)));
  await phone.goto(`http://127.0.0.1:${PORT}/`, { waitUntil: 'networkidle' });
  await phone.waitForTimeout(2500);
  const phoneOverflow = await phone.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  check('phone no horizontal overflow', phoneOverflow <= 0, `overflow ${phoneOverflow}px`);
  const phoneCards = await phone.locator('#agentCards .agent-card').count();
  check('phone shows 3 agent cards', phoneCards === 3, `${phoneCards} cards`);
  // Every tab renders on phone.
  for (const tab of ['graph', 'delegate', 'verify', 'x402', 'demo']) {
    await phone.click(`#tabs button[data-tab="${tab}"]`);
    await phone.waitForTimeout(300);
    const visible = await phone.locator(`#tab-${tab}`).isVisible();
    check(`phone tab ${tab} renders`, visible);
    const overflowTab = await phone.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    check(`phone tab ${tab} no overflow`, overflowTab <= 0, `overflow ${overflowTab}px`);
    if (overflowTab > 0) {
      const wide = await phone.evaluate(() => {
        const vw = document.documentElement.clientWidth;
        const out = [];
        for (const el of document.querySelectorAll('body *')) {
          const r = el.getBoundingClientRect();
          if (r.right > vw + 0.5) out.push(`${el.tagName}.${String(el.className).slice(0, 40)} right=${Math.round(r.right)}`);
        }
        return out.slice(0, 6);
      });
      console.log(`  wide elements on ${tab}: ${wide.join(' | ')}`);
    }
  }
  check('no page errors on phone', phoneErrors.length === 0, phoneErrors.slice(0, 3).join(' | '));
  await phone.click('#tabs button[data-tab="dashboard"]');
  await phone.waitForTimeout(300);
  await phone.screenshot({ path: join(ROOT, 'app', 'verify-phone.png'), fullPage: true });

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
