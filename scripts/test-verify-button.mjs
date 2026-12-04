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

// --- Re-sign button phases -------------------------------------------------
// The seed signer cannot be driven with the real SDK in this browser (no
// internet, and the throwaway phrase is not a Concordium seed). A stub SDK
// is served for the unpkg web-sdk URL: it derives the TEST root account at
// 3/0/0 from the test root seed, so the real derive/connect UI flow runs
// end to end with throwaway keys only.
function seedBytes(n) {
  const s = new Uint8Array(32);
  for (let i = 0; i < 32; i++) s[i] = (n * 37 + i * 11 + 3) % 256;
  return s;
}
const requireRootline = createRequire(join(ROOT, 'package.json'));
const nacl = requireRootline('tweetnacl');
const rootSeed = seedBytes(99);
const rootKp = nacl.sign.keyPair.fromSeed(rootSeed);
const rootPubHex = Buffer.from(rootKp.publicKey).toString('hex');
const rootSeedHex = Buffer.from(rootSeed).toString('hex');
check('test root key matches test chain', rootPubHex, testChain.rootPublicKey);

const EXPECTED_ACCOUNT = '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';
const stubSdk = `
window.concordiumSDK = {
  ConcordiumHdWallet: {
    fromSeedPhrase: function (phrase, network) {
      return {
        getCredentialId: function (ip, id, cred, cryptoParams) {
          return { toString: function (enc) { return '${'11'.repeat(48)}'; } };
        },
        getAccountSigningKey: function (ip, id, cred) {
          var h = '${rootSeedHex}';
          var out = new Uint8Array(32);
          for (var i = 0; i < 32; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
          return out;
        },
        getAccountPublicKey: function (ip, id, cred) {
          var h = '${rootPubHex}';
          var out = new Uint8Array(32);
          for (var i = 0; i < 32; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
          return out;
        }
      };
    }
  },
  getAccountAddress: function (credIdHex) { return { address: '${EXPECTED_ACCOUNT}' }; },
  ConcordiumGRPCWebClient: function (host, port) {
    return { getCryptographicParameters: function () { return Promise.resolve({ onChainCommitmentKey: '${'00'.repeat(48)}' }); } };
  }
};
`;

async function newTestPage(extraInit) {
  const ctx = await browser.newContext();
  if (extraInit) await ctx.addInitScript(extraInit);
  const p = await ctx.newPage();
  p.on('pageerror', (e) => console.log('PAGE ERROR:', String(e).slice(0, 200)));
  p.on('console', (m) => {
    if (m.type() === 'error') consoleErrors.push(m.text().slice(0, 200));
  });
  await p.route('**/index.html', (route) =>
    route.fulfill({ contentType: 'text/html', body: modifiedHtml }),
  );
  await p.route('**/unpkg.com/**', (route) => {
    if (route.request().url().includes('/web-sdk@')) {
      route.fulfill({ contentType: 'text/javascript', body: stubSdk });
    } else {
      route.continue();
    }
  });
  return { ctx, p };
}

async function setSavedState(p, state) {
  await p.evaluate((s) => {
    localStorage.setItem('rootline-live-run-state-v1', JSON.stringify(s));
  }, state);
}
async function readRootSignature(p) {
  return p.evaluate(() => {
    const s = JSON.parse(localStorage.getItem('rootline-live-run-state-v1'));
    return s.agents[0].signature;
  });
}

// Phase F: re-sign the prefixed (INVALID) root signature with the seed
// signer, then verify the whole chain.
const { ctx: ctxF, p: pageF } = await newTestPage();
await pageF.goto(URL, { waitUntil: 'domcontentloaded' });
await pageF.waitForSelector('#resignBtn', { timeout: 10000 });
await setSavedState(pageF, prefixChain.runState);
await pageF.reload({ waitUntil: 'domcontentloaded' });
await pageF.waitForSelector('#resignBtn', { timeout: 10000 });
// Starting state is INVALID, as on Isaiah's phone.
await pageF.click('#verifyChainBtn');
await pageF.waitForFunction(
  () => document.getElementById('verifyResults').textContent.includes('Root signature:'),
  { timeout: 15000 },
);
const textF0 = await pageF.textContent('#verifyResults');
check('F: starting state INVALID (prefixed wallet signature)', textF0, 'Root signature: INVALID');
// Connect the seed signer through the real UI with the stub SDK.
await pageF.click('#seedBtn');
await pageF.waitForSelector('#seedPanel.show', { timeout: 10000 });
await pageF.fill('#seedInput', 'abandon '.repeat(23) + 'abandon');
await pageF.click('#seedDeriveBtn');
await pageF.waitForFunction(
  () => document.getElementById('seedStatus').textContent.includes('The derived account matches the ROOTLINE root account.'),
  { timeout: 20000 },
);
await pageF.click('#seedConnectBtn');
await pageF.waitForFunction(
  () => document.getElementById('connectedPanel').classList.contains('show'),
  { timeout: 10000 },
);
check('F: seed signer connected', await pageF.textContent('#statusText'), 'Connected (seed signer, testnet demo)');
const oldSigF = (await readRootSignature(pageF)).signature;
await pageF.click('#resignBtn');
await pageF.waitForFunction(
  () => document.getElementById('resignResults').textContent.includes('re-signed'),
  { timeout: 15000 },
);
const textF = await pageF.textContent('#resignResults');
console.log('--- phase F results (re-sign) ---\n' + textF + '\n---');
check('F: re-signed message', textF, 're-signed with the seed signer');
check('F: new signature VALID', textF, 'New signature: VALID');
check('F: no transaction sent note', textF, 'Nothing was sent to the chain');
const newSigF = await readRootSignature(pageF);
check('F: public key recorded with new signature', newSigF.publicKey, rootPubHex);
check('F: signature replaced (not the old prefixed one)', newSigF.signature !== oldSigF, true);
check('F: new signature is 128 hex chars', /^[0-9a-f]{128}$/.test(newSigF.signature), true);
// The other two passports are untouched.
const otherF = await pageF.evaluate(() => {
  const s = JSON.parse(localStorage.getItem('rootline-live-run-state-v1'));
  return [s.agents[1].signature.signature, s.agents[2].signature.signature];
});
check('F: child signatures untouched', JSON.stringify(otherF), JSON.stringify([prefixChain.runState.agents[1].signature.signature, prefixChain.runState.agents[2].signature.signature]));
// Now the whole chain verifies.
await pageF.click('#verifyChainBtn');
await pageF.waitForFunction(
  () => document.getElementById('verifyResults').textContent.includes('All three checks') ||
    document.getElementById('verifyResults').textContent.includes('did not come back'),
  { timeout: 15000 },
);
const textF2 = await pageF.textContent('#verifyResults');
console.log('--- phase F results (verify after re-sign) ---\n' + textF2 + '\n---');
check('F: root signature VALID after re-sign', textF2, 'Root signature: VALID');
check('F: READ_DATA ALLOW after re-sign', textF2, 'READ_DATA by price comparison (token 1705): ALLOW');
check('F: MAKE_PURCHASE DENY ACTION_NOT_PERMITTED after re-sign', textF2, 'MAKE_PURCHASE by price comparison (token 1705): DENY — ACTION_NOT_PERMITTED');
check('F: all three as expected after re-sign', textF2, 'All three checks came back as expected');
await ctxF.close();

// Phase G: re-sign with nothing connected -> gate message, nothing changed.
const { ctx: ctxG, p: pageG } = await newTestPage();
await pageG.goto(URL, { waitUntil: 'domcontentloaded' });
await pageG.waitForSelector('#resignBtn', { timeout: 10000 });
await setSavedState(pageG, prefixChain.runState);
await pageG.reload({ waitUntil: 'domcontentloaded' });
await pageG.waitForSelector('#resignBtn', { timeout: 10000 });
await pageG.click('#resignBtn');
await pageG.waitForFunction(
  () => document.getElementById('resignResults').textContent.length > 0,
  { timeout: 10000 },
);
const textG = await pageG.textContent('#resignResults');
check('G: not-connected gate message', textG, 'The seed signer is not connected');
const sigG = await readRootSignature(pageG);
check('G: saved signature untouched', sigG.signature, prefixChain.runState.agents[0].signature.signature);
await ctxG.close();

// Phase H: re-sign while connected through the wallet (stubbed Browser
// Wallet provider) -> wallet gate message, nothing changed, no signing.
const { ctx: ctxH, p: pageH } = await newTestPage(() => {
  window.concordium = {
    connect: async () => '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8',
  };
});
await pageH.goto(URL, { waitUntil: 'domcontentloaded' });
await pageH.waitForSelector('#connectBwBtn:visible', { timeout: 15000 });
await pageH.click('#connectBwBtn');
await pageH.waitForFunction(
  () => document.getElementById('connectedPanel').classList.contains('show'),
  { timeout: 15000 },
);
check('H: Browser Wallet connected', await pageH.textContent('#statusText'), 'Connected (Browser Wallet)');
await setSavedState(pageH, prefixChain.runState);
await pageH.click('#resignBtn');
await pageH.waitForFunction(
  () => document.getElementById('resignResults').textContent.length > 0,
  { timeout: 10000 },
);
const textH = await pageH.textContent('#resignResults');
check('H: wallet gate message', textH, 'connected through the wallet');
check('H: wallet gate message names the seed signer', textH, 'Sign with seed');
const sigH = await readRootSignature(pageH);
check('H: saved signature untouched', sigH.signature, prefixChain.runState.agents[0].signature.signature);
await ctxH.close();

const realErrors = consoleErrors.filter(
  (e) => !e.includes('ERR_TUNNEL_CONNECTION_FAILED') && !e.includes('Failed to load resource'),
);
check('no real page console errors', realErrors.length, 0);
if (realErrors.length) console.log('console errors:', realErrors);

await browser.close();
server.close();
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
