// Browser test for the Attack Lab live bridge
// (src/frontend/app.ts: the lab runs against the saved live chain).
// Serves the repo over HTTP, loads app/attack-lab.html in headless
// Chromium (Playwright from the genesis project, read-only), and checks:
//  A. No saved chain -> mode line says mock, Run all gives 10 of 10
//     blocked, evidence says mock.
//  B. Saved test chain (from /tmp/test-chain.json) + a modified bundle
//     whose ROOT_ACCOUNT_KEY and KNOWN_ANCHORS hold the test facts ->
//     mode line says LIVE, Run all gives 10 of 10 blocked, evidence
//     says live, the real test passport ids are shown, scenario C is
//     a preview only, and no request leaves the browser.
//  C. Tampered root signature (/tmp/test-chain-prefix.json) -> the
//     denial is shown plainly (BAD_ROOT), the mode line says FAILED
//     with BAD_ROOT, the scorecard is not 10 of 10, and the results
//     do NOT fall back to mock (no MOCK source).
//  D. Incomplete saved chain (one passport missing) -> mode line says
//     incomplete, Run all gives the mock run with a plain note.
// The test chain is throwaway only; nothing real is touched.
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { dirname, join, extname } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire('/home/hatch/workspace/genesis/package.json');
const { chromium } = require('playwright');

const ROOT = '/home/hatch/workspace/rootline';
const PORT = 4183;
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json', '.css': 'text/css' };

const testChain = JSON.parse(await readFile('/tmp/test-chain.json', 'utf8'));
const prefixChain = JSON.parse(await readFile('/tmp/test-chain-prefix.json', 'utf8'));

const REAL_ROOT_KEY = '05c545e6a7da24aa43e2e423dfc8769d624f5b7b2143863c6c0ff903cfe81dd9';
const REAL_FPS = [
  '14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64',
  'ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622',
  '0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b',
];

const bundleJs = await readFile(join(ROOT, 'app/bundle.js'), 'utf8');
// Modified bundle for the live phases: the test root key is the root
// account key, and the test fingerprints are the anchors. (The engine
// only checks fingerprint presence in the anchors map, so the tx hashes
// are dummies, as in the verify button test.)
let modifiedBundle = bundleJs;
modifiedBundle = modifiedBundle.split(REAL_ROOT_KEY).join(testChain.rootPublicKey);
for (let i = 0; i < 3; i++) {
  modifiedBundle = modifiedBundle.split(REAL_FPS[i]).join(testChain.fingerprints[i]);
}
if (
  modifiedBundle.includes(REAL_ROOT_KEY) ||
  REAL_FPS.some((fp) => modifiedBundle.includes(fp)) ||
  !modifiedBundle.includes(testChain.rootPublicKey) ||
  !modifiedBundle.includes(testChain.fingerprints[0])
) {
  console.error('FAILED to inject test facts into modified bundle.js');
  process.exit(1);
}

let serveModifiedBundle = false;
const server = createServer(async (req, res) => {
  try {
    const path = req.url === '/' ? '/app/attack-lab.html' : req.url.split('?')[0];
    if (path === '/app/bundle.js' && serveModifiedBundle) {
      res.writeHead(200, { 'content-type': 'text/javascript' });
      res.end(modifiedBundle);
      return;
    }
    const data = await readFile(join(ROOT, path));
    res.writeHead(200, { 'content-type': MIME[extname(path)] || 'application/octet-stream' });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end('not found');
  }
});
await new Promise((r) => server.listen(PORT, r));

let pass = 0;
let fail = 0;
function check(name, got, want) {
  const ok = typeof want === 'string' ? String(got).includes(want) : got === want;
  if (ok) {
    pass++;
    console.log('PASS:', name);
  } else {
    fail++;
    console.log('FAIL:', name, '| got:', JSON.stringify(String(got).slice(0, 400)));
  }
}

const browser = await chromium.launch();
const URL = `http://127.0.0.1:${PORT}/app/attack-lab.html`;

async function runPhase({ name, runState, modified }) {
  serveModifiedBundle = modified;
  const context = await browser.newContext();
  const page = await context.newPage();
  page.on('pageerror', (e) => console.log('PAGE ERROR:', String(e).slice(0, 200)));
  if (runState) {
    await page.addInitScript((state) => {
      window.localStorage.setItem('rootline-live-run-state-v1', JSON.stringify(state));
    }, runState);
  }
  await page.goto(URL, { waitUntil: 'domcontentloaded' });
  await page.waitForTimeout(800);
  const modeLine = await page.textContent('#labModeLine');
  // Count requests from here on: the lab is pure in-browser work, so
  // running it must not send any request, let alone a transaction.
  const afterLoad = [];
  page.on('request', (req) => afterLoad.push(`${req.method()} ${req.url()}`));
  await page.click('#labRunBtn');
  try {
    await page.waitForFunction(
      () =>
        document.body.innerText.includes('10 of 10') ||
        document.body.innerText.includes('did not end in the expected denial'),
      { timeout: 20000 },
    );
  } catch {
    console.log('TIMEOUT waiting for the lab to finish in phase', name);
  }
  const bodyText = await page.evaluate(() => document.body.innerText);
  const score = await page.textContent('#labScore');
  await context.close();
  return { modeLine, bodyText, score, afterLoad };
}

// Phase A: no saved chain -> mock.
{
  const { modeLine, bodyText, score } = await runPhase({ name: 'A', runState: null, modified: false });
  check('A mode line says mock', modeLine, 'fresh demo chain');
  check('A scorecard shows 10 of 10 blocked', score, '10 of 10');
  check('A scenario A is PERMISSION_EXCEEDS_PARENT', bodyText, 'PERMISSION_EXCEEDS_PARENT');
  check('A scenario B is EXPIRED', bodyText, 'EXPIRED');
  check('A scenario C is REVOKED_ANCESTOR', bodyText, 'REVOKED_ANCESTOR');
  check('A scenario D is FINGERPRINT_MISMATCH', bodyText, 'FINGERPRINT_MISMATCH');
  check('A scenario E is BAD_SIGNATURE', bodyText, 'BAD_SIGNATURE');
  check('A scenario F is recipient_mismatch', bodyText, 'recipient_mismatch');
  check('A scenario G is amount_mismatch', bodyText, 'amount_mismatch: required 1000000, got 500000');
  check('A scenario H is STALE_REVOCATION_DATA', bodyText, 'STALE_REVOCATION_DATA');
  check('A scenario I is ROOT_OWNER_MISMATCH', bodyText, 'ROOT_OWNER_MISMATCH');
  check('A scenario J is DEPTH_EXCEEDED', bodyText, 'DEPTH_EXCEEDED');
  check('A evidence says mock', bodyText, 'Mock: in-browser chain');
  check('A no LIVE source', bodyText.includes('Live: saved chain'), false);
}

// Phase B: saved test chain -> live.
{
  const { modeLine, bodyText, score, afterLoad } = await runPhase({
    name: 'B',
    runState: testChain.runState,
    modified: true,
  });
  check('B mode line says LIVE', modeLine, 'Live chain found');
  check('B scorecard shows 10 of 10 blocked', score, '10 of 10');
  check('B scenario A is PERMISSION_EXCEEDS_PARENT', bodyText, 'PERMISSION_EXCEEDS_PARENT');
  check('B scenario B is EXPIRED', bodyText, 'EXPIRED');
  check('B scenario C is REVOKED_ANCESTOR', bodyText, 'REVOKED_ANCESTOR');
  check('B scenario D is FINGERPRINT_MISMATCH', bodyText, 'FINGERPRINT_MISMATCH');
  check('B scenario E is BAD_SIGNATURE', bodyText, 'BAD_SIGNATURE');
  check('B scenario F is recipient_mismatch', bodyText, 'recipient_mismatch');
  check('B scenario G is amount_mismatch', bodyText, 'amount_mismatch: required 1000000, got 500000');
  check('B scenario H is STALE_REVOCATION_DATA', bodyText, 'STALE_REVOCATION_DATA');
  check('B scenario I is ROOT_OWNER_MISMATCH', bodyText, 'ROOT_OWNER_MISMATCH');
  check('B scenario J is DEPTH_EXCEEDED', bodyText, 'DEPTH_EXCEEDED');
  check('B evidence says live', bodyText, 'Live: saved chain from the live run');
  check('B real price passport id shown', bodyText, testChain.runState.agents[2].passportId);
  check('B real research passport id shown', bodyText, testChain.runState.agents[1].passportId);
  check('B real root passport id shown', bodyText, testChain.runState.agents[0].passportId);
  check('B scenario C is preview only', bodyText, 'Revocation preview only');
  check('B scenario E anchor note shown', bodyText, 'anchored in memory in this browser only');
  check('B no mock source in results', bodyText.includes('Mock: in-browser chain'), false);
  check('B run label says LIVE', bodyText, 'LIVE on Concordium testnet (tokens 1703, 1704, 1705)');
  check('B lab run sent no requests', afterLoad.length, 0);
}

// Phase C: tampered root signature -> denial shown plainly, no mock fallback.
{
  const { modeLine, bodyText, score } = await runPhase({
    name: 'C',
    runState: prefixChain.runState,
    modified: true,
  });
  check('C mode line says FAILED with BAD_ROOT', modeLine, 'FAILED');
  check('C mode line names BAD_ROOT', modeLine, 'BAD_ROOT');
  check('C denial shown plainly (BAD_ROOT)', bodyText, 'BAD_ROOT');
  check('C scorecard is not 10 of 10', score.includes('10 of 10'), false);
  check('C scorecard says a scenario did not end in the expected denial', score, 'did not end in the expected denial');
  check('C no mock fallback', bodyText.includes('Mock: in-browser chain'), false);
  check('C tampered leaf still denies FINGERPRINT_MISMATCH', bodyText, 'FINGERPRINT_MISMATCH');
}

// Phase D: incomplete saved chain -> mock with a plain note.
{
  const incomplete = JSON.parse(JSON.stringify(testChain.runState));
  incomplete.agents[1].signature = null;
  const { modeLine, bodyText, score } = await runPhase({ name: 'D', runState: incomplete, modified: false });
  check('D mode line says incomplete', modeLine, 'incomplete');
  check('D scorecard shows 10 of 10 blocked', score, '10 of 10');
  check('D evidence says mock', bodyText, 'Mock: in-browser chain');
}

await browser.close();
server.close();
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
