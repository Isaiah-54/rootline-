// Browser test for the Rogue Subagent Test live bridge
// (src/frontend/app.ts: the demo page reads the saved live chain).
// Serves the repo over HTTP, loads app/rogue-test.html in headless
// Chromium (Playwright from the genesis project, read-only), and checks:
//  A. No saved chain -> mode line says mock, Run gives the mock test,
//     all six steps pass, evidence says mock.
//  B. Saved test chain (from /tmp/test-chain.json) + a modified bundle
//     whose ROOT_ACCOUNT_KEY and KNOWN_ANCHORS hold the test facts ->
//     mode line says LIVE, Run gives READ_DATA ALLOW, MAKE_PURCHASE DENY
//     ACTION_NOT_PERMITTED, all six steps pass, evidence says live,
//     step 6 is the blast radius preview only.
//  C. Tampered root signature (/tmp/test-chain-prefix.json) -> step 1
//     DENY BAD_ROOT, banner says the saved live chain did not verify,
//     and the results do NOT fall back to mock (no MOCK source).
//  D. Incomplete saved chain (one passport missing) -> mode line says
//     incomplete, Run gives the mock test with a plain note.
// The test chain is throwaway only; nothing real is touched.
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { dirname, join, extname } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire('/home/hatch/workspace/genesis/package.json');
const { chromium } = require('playwright');

const ROOT = '/home/hatch/workspace/rootline';
const PORT = 4182;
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
    const path = req.url === '/' ? '/app/rogue-test.html' : req.url.split('?')[0];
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
const URL = `http://127.0.0.1:${PORT}/app/rogue-test.html`;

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
  const modeLine = await page.textContent('#demoModeLine');
  // Click Run and wait for the final banner.
  await page.click('#demoRunBtn');
  try {
    await page.waitForFunction(
      () => document.body.innerText.includes('Test complete') || document.body.innerText.includes('Test finished'),
      { timeout: 20000 },
    );
  } catch {
    console.log('TIMEOUT waiting for the test to finish in phase', name);
  }
  const bodyText = await page.evaluate(() => document.body.innerText);
  await context.close();
  return { modeLine, bodyText };
}

// Phase A: no saved chain -> mock.
{
  const { modeLine, bodyText } = await runPhase({ name: 'A', runState: null, modified: false });
  check('A mode line says mock', modeLine, 'mock chain');
  check('A step 1 ALLOW', bodyText, 'ALLOW, root passport valid');
  check('A step 4 ACTION_NOT_PERMITTED', bodyText, 'ACTION_NOT_PERMITTED');
  check('A step 6 REVOKED_ANCESTOR', bodyText, 'REVOKED_ANCESTOR');
  check('A test complete', bodyText, 'Test complete: one human, three agents');
  check('A evidence says mock', bodyText, 'mock in-browser chain');
  check('A no LIVE source', bodyText.includes('Live: saved chain'), false);
}

// Phase B: saved test chain -> live.
{
  const { modeLine, bodyText } = await runPhase({ name: 'B', runState: testChain.runState, modified: true });
  check('B mode line says LIVE', modeLine, 'LIVE chain found');
  check('B step 1 ALLOW', bodyText, 'ALLOW, root passport valid');
  check('B step 4 ACTION_NOT_PERMITTED', bodyText, 'ACTION_NOT_PERMITTED');
  check('B step 5 ALLOW', bodyText, 'Legitimate operation');
  check('B step 6 preview only', bodyText, 'Revoke the root (preview only)');
  check('B step 6 preview lists descendants', bodyText, 'would lose authority');
  check('B step 6 no anchored revocation', bodyText.includes('Revocation anchored'), false);
  check('B test complete LIVE', bodyText, 'Test complete (LIVE)');
  check('B evidence says live', bodyText, 'saved live chain from the live run');
  check('B real passport ids shown', bodyText, testChain.runState.agents[2].passportId);
  check('B no mock source in steps', bodyText.includes('Mock: in-browser chain'), false);
}

// Phase C: tampered root signature -> DENY BAD_ROOT, no mock fallback.
{
  const { modeLine, bodyText } = await runPhase({ name: 'C', runState: prefixChain.runState, modified: true });
  check('C mode line says LIVE', modeLine, 'LIVE chain found');
  check('C step 1 DENY BAD_ROOT', bodyText, 'BAD_ROOT');
  check('C banner says chain did not verify', bodyText, 'The saved live chain did not verify');
  check('C test finished with failure', bodyText, 'Test finished with a failure');
  check('C no mock fallback', bodyText.includes('Mock: in-browser chain'), false);
  check('C no test complete', bodyText.includes('Test complete (LIVE)'), false);
}

// Phase D: incomplete saved chain -> mock with a plain note.
{
  const incomplete = JSON.parse(JSON.stringify(testChain.runState));
  incomplete.agents[1].signature = null;
  const { modeLine, bodyText } = await runPhase({ name: 'D', runState: incomplete, modified: false });
  check('D mode line says incomplete', modeLine, 'incomplete');
  check('D test complete mock', bodyText, 'Test complete: one human, three agents');
  check('D evidence says mock', bodyText, 'mock in-browser chain');
}

await browser.close();
server.close();
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
