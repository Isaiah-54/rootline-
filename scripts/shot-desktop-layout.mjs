/**
 * Desktop layout check: screenshot the Dashboard and Authority graph
 * pages at 1280px (desktop) and 390px (mobile), full page, and report
 * horizontal overflow at each width. Serves app/ over HTTP like the
 * real site. Usage: node scripts/shot-desktop-layout.mjs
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
const PORT = 4174;

const MIME = {
  '.html': 'text/html',
  '.js': 'text/javascript',
  '.json': 'application/json',
  '.css': 'text/css',
};

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    let path = url.pathname === '/' ? '/index.html' : url.pathname;
    const file = join(APP_DIR, decodeURIComponent(path));
    const data = await readFile(file);
    res.writeHead(200, { 'content-type': MIME[extname(file)] ?? 'application/octet-stream' });
    res.end(data);
  } catch {
    res.writeHead(404);
    res.end('not found');
  }
});
await new Promise((resolve) => server.listen(PORT, resolve));

const browser = await chromium.launch();
const results = [];
for (const { name, width, height } of [
  { name: 'desktop', width: 1280, height: 800 },
  { name: 'phone', width: 390, height: 844 },
]) {
  const page = await browser.newPage({ viewport: { width, height } });
  for (const slug of ['index', 'graph']) {
    await page.goto(`http://127.0.0.1:${PORT}/${slug === 'index' ? '' : 'graph.html'}`, { waitUntil: 'networkidle' });
    await page.waitForTimeout(2500);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    const file = join(SHOTS_DIR, `layout-${name}-${slug}.png`);
    await page.screenshot({ path: file, fullPage: true });
    results.push(`${name} ${slug}: horizontal overflow ${overflow}px -> ${file}`);
    console.log(results[results.length - 1]);
  }
  await page.close();
}
await browser.close();
server.close();
console.log('done');
