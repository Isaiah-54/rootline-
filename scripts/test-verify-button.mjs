// Browser test for the "Verify the saved chain" button (index.html).
// Serves the repo root over HTTP, loads the dApp in headless Chromium
// (Playwright from the genesis project, read-only), and checks:
//  A. No saved chain -> "No saved chain" message.
//  B. Throwaway test chain (from /tmp/test-chain.json) + a modified page
//     whose KNOWN_ANCHORS / ROOT_ACCOUNT_KEYS hold the test facts ->
//     root signature VALID, READ_DATA ALLOW, MAKE_PURCHASE DENY
//     ACTION_NOT_PERMITTED, "All three checks came back as expected".
//  C. Tampered root signature -> INVALID (and no ALLOW).
// The test chain is throwaway only; nothing real is touched.
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { dirname, join, extname } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire('/home/hatch/workspace/genesis/package.json');
const { chromium } = require('playwright');

const ROOT = '/home/hatch/workspace/rootline';
const PORT = 4181;
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.json': 'application/json', '.css': 'text/css' };

const testChain = JSON.parse(await readFile('/tmp/test-chain.json', 'utf8'));
const realShapeChain = JSON.parse(await readFile('/tmp/test-chain-real-shape.json', 'utf8'));
const prefixChain = JSON.parse(await readFile('/tmp/test-chain-prefix.json', 'utf8'));
const indexHtml = await readFile(join(ROOT, 'index.html'), 'utf8');

// Modified page for phases B/C: the test fingerprints are anchors, and the
// test root public key is the root account key. (The engine only checks
// fingerprint presence in the anchors map, so the tx hashes are dummies.)
const modifiedHtml = indexHtml
  .replace(
    "var ROOT_ACCOUNT_KEYS = ['05c545e6a7da24aa43e2e423dfc8769d624f5b7b2143863c6c0ff903cfe81dd9'];",
    `var ROOT_ACCOUNT_KEYS = ['${testChain.rootPublicKey}'];`,
  )
  .replace(
    "'0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b': 'd8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de'",
    `'0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b': 'd8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de',\n          '${testChain.fingerprints[0]}': '${'aa'.repeat(32)}',\n          '${testChain.fingerprints[1]}': '${'aa'.repeat(32)}',\n          '${testChain.fingerprints[2]}': '${'aa'.repeat(32)}'`,
  );
if (!modifiedHtml.includes(testChain.fingerprints[0]) || !modifiedHtml.includes(testChain.rootPublicKey)) {
  console.error('FAILED to inject test facts into modified index.html');
  process.exit(1);
}

const server = createServer(async (req, res) => {
  try {
    const path = req.url === '/' ? '/index.html' : req.url.split('?')[0];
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
    console.log('FAIL:', name, '| got:', JSON.stringify(String(got).slice(0, 300)));
  }
}

const browser = await chromium.launch();
const page = await browser.newPage();
page.on('pageerror', (e) => console.log('PAGE ERROR:', String(e).slice(0, 200)));
const consoleErrors = [];
page.on('console', (m) => {
  if (m.type() === 'error') consoleErrors.push(m.text().slice(0, 200));
});

const URL = `http://127.0.0.1:${PORT}/index.html`;

// Phase A: no saved chain.
await page.goto(URL, { waitUntil: 'domcontentloaded' });
await page.waitForSelector('#verifyChainBtn', { timeout: 10000 });
await page.evaluate(() => localStorage.clear());
await page.click('#verifyChainBtn');
await page.waitForFunction(
  () => document.getElementById('verifyResults').textContent.length > 0,
  { timeout: 10000 },
);
let textA = await page.textContent('#verifyResults');
check('A: no saved chain message', textA, 'No saved chain in this browser yet');

// Phase B: test chain + modified page.
await page.route('**/index.html', (route) =>
  route.fulfill({ contentType: 'text/html', body: modifiedHtml }),
);
await page.evaluate((state) => {
  localStorage.setItem('rootline-live-run-state-v1', JSON.stringify(state));
}, testChain.runState);
await page.reload({ waitUntil: 'domcontentloaded' });
await page.waitForSelector('#verifyChainBtn', { timeout: 10000 });
// The verifier bundle must have loaded.
const bundleLoaded = await page.evaluate(() => typeof window.ROOTLINE_VERIFY?.verifyChain === 'function');
check('B: verifier bundle loaded', bundleLoaded, true);
await page.click('#verifyChainBtn');
await page.waitForFunction(
  () => document.getElementById('verifyResults').textContent.includes('All three checks') ||
    document.getElementById('verifyResults').textContent.includes('did not come back'),
  { timeout: 15000 },
);
const textB = await page.textContent('#verifyResults');
console.log('--- phase B results ---\n' + textB + '\n---');
check('B: root signature VALID', textB, 'Root signature: VALID');
check('B: root key matches', textB, 'matches the root account key on chain');
check('B: READ_DATA ALLOW', textB, 'READ_DATA by price comparison (token 1705): ALLOW');
check('B: MAKE_PURCHASE DENY ACTION_NOT_PERMITTED', textB, 'MAKE_PURCHASE by price comparison (token 1705): DENY — ACTION_NOT_PERMITTED');
check('B: all three as expected', textB, 'All three checks came back as expected');

// Phase C: tamper the root signature -> must NOT verify.
await page.evaluate(() => {
  const s = JSON.parse(localStorage.getItem('rootline-live-run-state-v1'));
  const sig = s.agents[0].signature.signature;
  s.agents[0].signature.signature = sig.slice(0, 10) + (sig[10] === 'a' ? 'b' : 'a') + sig.slice(11);
  localStorage.setItem('rootline-live-run-state-v1', JSON.stringify(s));
});
await page.reload({ waitUntil: 'domcontentloaded' });
await page.waitForSelector('#verifyChainBtn', { timeout: 10000 });
await page.click('#verifyChainBtn');
await page.waitForFunction(
  () => document.getElementById('verifyResults').textContent.includes('Root signature:'),
  { timeout: 15000 },
);
const textC = await page.textContent('#verifyResults');
console.log('--- phase C results ---\n' + textC + '\n---');
check('C: tampered root signature INVALID', textC, 'Root signature: INVALID');
check('C: no ALLOW after tamper', !textC.includes(': ALLOW'), true);
check('C: not "all three as expected"', !textC.includes('All three checks came back as expected'), true);

// Phase D: REAL SHAPE — the shape the seed signer run actually leaves in
// the browser: the root signature is genuine but records publicKey null
// (a wallet signature; the page cannot read the wallet key). The button
// must fill the key from the root account credential and show VALID.
await page.evaluate((state) => {
  localStorage.setItem('rootline-live-run-state-v1', JSON.stringify(state));
}, realShapeChain.runState);
await page.reload({ waitUntil: 'domcontentloaded' });
await page.waitForSelector('#verifyChainBtn', { timeout: 10000 });
await page.click('#verifyChainBtn');
await page.waitForFunction(
  () => document.getElementById('verifyResults').textContent.includes('All three checks') ||
    document.getElementById('verifyResults').textContent.includes('did not come back'),
  { timeout: 15000 },
);
const textD = await page.textContent('#verifyResults');
console.log('--- phase D results (real shape, root publicKey null) ---\n' + textD + '\n---');
check('D: root signature VALID', textD, 'Root signature: VALID');
check('D: key taken from account credential noted', textD, 'The key was not recorded in the saved signature');
check('D: READ_DATA ALLOW', textD, 'READ_DATA by price comparison (token 1705): ALLOW');
check('D: MAKE_PURCHASE DENY ACTION_NOT_PERMITTED', textD, 'MAKE_PURCHASE by price comparison (token 1705): DENY — ACTION_NOT_PERMITTED');
check('D: all three as expected', textD, 'All three checks came back as expected');
check('D: no verifier error', !textD.includes('The verifier threw an error'), true);

// Phase E: PREFIXED wallet signature — the root signature was made over
// prefixed bytes (as a wallet that prepends bytes before signing would),
// publicKey null. The button must show INVALID and the engine must DENY
// BAD_ROOT — and must NOT throw.
await page.evaluate((state) => {
  localStorage.setItem('rootline-live-run-state-v1', JSON.stringify(state));
}, prefixChain.runState);
await page.reload({ waitUntil: 'domcontentloaded' });
await page.waitForSelector('#verifyChainBtn', { timeout: 10000 });
await page.click('#verifyChainBtn');
await page.waitForFunction(
  () => document.getElementById('verifyResults').textContent.includes('Root signature:'),
  { timeout: 15000 },
);
const textE = await page.textContent('#verifyResults');
console.log('--- phase E results (prefixed signature, root publicKey null) ---\n' + textE + '\n---');
check('E: prefixed root signature INVALID', textE, 'Root signature: INVALID');
check('E: no ALLOW after prefix', !textE.includes(': ALLOW'), true);
check('E: no verifier error (engine denied, did not throw)', !textE.includes('The verifier threw an error'), true);
check('E: READ_DATA DENY BAD_ROOT', textE, 'READ_DATA by price comparison (token 1705): DENY — BAD_ROOT');
check('E: not "all three as expected"', !textE.includes('All three checks came back as expected'), true);

const realErrors = consoleErrors.filter(
  (e) => !e.includes('ERR_TUNNEL_CONNECTION_FAILED') && !e.includes('Failed to load resource'),
);
check('no real page console errors', realErrors.length, 0);
if (realErrors.length) console.log('console errors:', realErrors);

await browser.close();
server.close();
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
