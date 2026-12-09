/**
 * Build the ROOTLINE product frontend pages.
 *
 * The frontend is a multi page site: one HTML page per section, all
 * sharing the same header (ROOTLINE brand + navigation) and footer, and
 * the same stylesheet (app/styles.css) and bundle (app/bundle.js).
 * The page bodies live as partials in src/frontend/pages/; this script
 * wraps each one in the shared shell and writes it to app/.
 *
 * Run: npx tsx scripts/build-frontend-pages.ts
 * (also run by npm run build:frontend after the esbuild bundle step,
 * so the bundle content hash in each page matches the bundle on disk)
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const PAGES_DIR = join(ROOT, 'src/frontend/pages');
const APP_DIR = join(ROOT, 'app');

interface PageDef {
  /** File written to app/. */
  file: string;
  /** <body data-page> value: the section the bundle initialises. */
  page: string;
  title: string;
  /** Partial in src/frontend/pages/. */
  partial: string;
}

const PAGES: PageDef[] = [
  { file: 'index.html', page: 'dashboard', title: 'ROOTLINE Product', partial: 'dashboard.html' },
  { file: 'graph.html', page: 'graph', title: 'Authority graph · ROOTLINE', partial: 'graph.html' },
  { file: 'delegation.html', page: 'delegate', title: 'Delegation · ROOTLINE', partial: 'delegate.html' },
  { file: 'verification.html', page: 'verify', title: 'Verification · ROOTLINE', partial: 'verify.html' },
  { file: 'x402.html', page: 'x402', title: 'x402 · ROOTLINE', partial: 'x402.html' },
  { file: 'rogue-test.html', page: 'demo', title: 'Rogue Subagent Test · ROOTLINE', partial: 'demo.html' },
  { file: 'attack-lab.html', page: 'attack-lab', title: 'Attack Lab · ROOTLINE', partial: 'attack-lab.html' },
  { file: 'merchants.html', page: 'merchants', title: 'Merchant Playground · ROOTLINE', partial: 'merchants.html' },
  { file: 'evidence.html', page: 'evidence', title: 'Judges evidence · ROOTLINE', partial: 'evidence.html' },
  { file: 'flow.html', page: 'flow', title: 'Live flow · ROOTLINE', partial: 'flow.html' },
  { file: 'identity.html', page: 'identity', title: 'Identity proof · ROOTLINE', partial: 'identity.html' },
  { file: 'onboarding.html', page: 'docs', title: 'Documentation · ROOTLINE', partial: 'onboarding.html' },
  { file: 'docs.html', page: 'docs', title: 'Documentation · ROOTLINE', partial: 'docs.html' },
  { file: 'docs-verifier.html', page: 'docs', title: 'Verifier API · ROOTLINE Docs', partial: 'docs-verifier.html' },
  { file: 'docs-merchant.html', page: 'docs', title: 'Merchant integration · ROOTLINE Docs', partial: 'docs-merchant.html' },
  { file: 'docs-a2a.html', page: 'docs', title: 'A2A · ROOTLINE Docs', partial: 'docs-a2a.html' },
  { file: 'docs-mcp.html', page: 'docs', title: 'MCP tools · ROOTLINE Docs', partial: 'docs-mcp.html' },
  { file: 'docs-github-action.html', page: 'docs', title: 'GitHub Action · ROOTLINE Docs', partial: 'docs-github-action.html' },
  { file: 'docs-tester.html', page: 'docs', title: 'Tester script · ROOTLINE Docs', partial: 'docs-tester.html' },
  { file: 'docs-identity.html', page: 'docs', title: 'Identity proof · ROOTLINE Docs', partial: 'docs-identity.html' },
  { file: 'docs-x402.html', page: 'docs', title: 'x402 and contract evidence · ROOTLINE Docs', partial: 'docs-x402.html' },
];

const NAV: { href: string; label: string; page: string }[] = [
  { href: '../index.html', label: 'Live demo', page: 'live-demo' },
  { href: './index.html', label: 'Dashboard', page: 'dashboard' },
  { href: './graph.html', label: 'Authority graph', page: 'graph' },
  { href: './delegation.html', label: 'Delegation', page: 'delegate' },
  { href: './verification.html', label: 'Verification', page: 'verify' },
  { href: './x402.html', label: 'x402', page: 'x402' },
  { href: './rogue-test.html', label: 'Rogue test', page: 'demo' },
  { href: './attack-lab.html', label: 'Attack Lab', page: 'attack-lab' },
  { href: './merchants.html', label: 'Merchants', page: 'merchants' },
  { href: './evidence.html', label: 'Evidence', page: 'evidence' },
  { href: './flow.html', label: 'Live flow', page: 'flow' },
  { href: './identity.html', label: 'Identity', page: 'identity' },
  { href: './docs.html', label: 'Docs', page: 'docs' },
];

function header(activePage: string): string {
  const links = NAV.map(
    (item) =>
      `        <a href="${item.href}"${item.page === activePage ? ' aria-current="page"' : ''}>${item.label}</a>`,
  ).join('\n');
  return `<header class="site-header">
    <div class="header-inner">
      <a class="brand" href="./index.html">ROOTLINE</a>
      <button type="button" class="menu-btn" id="menuBtn" aria-expanded="false" aria-controls="siteNav">Menu</button>
      <nav id="siteNav" aria-label="Sections">
${links}
      </nav>
    </div>
  </header>`;
}

const FOOTER = `<footer class="site-footer">
    <div class="footer-inner">
      <p><strong>ROOTLINE</strong> is a hackathon entry for the Concordium Trusted Agents track. Testnet only.</p>
      <p>Live on testnet: the four agents are registered, all four passport fingerprints are linked as on chain metadata and anchored with RegisterData, the root passport is signed, all four Agent Cards are set on chain and the badge check returns badge valid true for all four, and the x402 payment of 1 test CCD settled on chain. The Live flow page walks the whole flow in order with every step read live. The authority graph, verification, Rogue Subagent Test, Merchant Playground and Attack Lab run against the live chain: the saved live run in this browser, or the public passports published on this site with each fingerprint verified against the chain just now. The identity page shows the recorded ZK attribute proof against the root testnet identity credential, issued without real world document verification. The delegation page reads the same live chain, but issuing a real child needs the parent agent private key, which is never published, so new children are issued in the live run page.</p>
      <p class="footer-links">
        <a href="https://github.com/Isaiah-54/rootline-">GitHub repo</a>
        <a href="../index.html">Live run page</a>
        <a href="https://testnet.ccdscan.io/">CCDScan testnet</a>
      </p>
    </div>
  </footer>`;

/**
 * Content hash of app/bundle.js as a cache busting query, so a
 * phone browser never runs a stale bundle against fresh pages.
 * The bundle step runs before page generation in build:frontend.
 * When no bundle exists yet the plain name is used.
 */
function bundleHref(): string {
  const bundlePath = join(APP_DIR, 'bundle.js');
  if (!existsSync(bundlePath)) return './bundle.js';
  const hash = createHash('sha256')
    .update(readFileSync(bundlePath))
    .digest('hex')
    .slice(0, 12);
  return `./bundle.js?v=${hash}`;
}

function shell(page: PageDef, body: string): string {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
    <meta name="color-scheme" content="light dark" />
    <link rel="icon" href="data:," />
    <title>${page.title}</title>
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link
      href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:wght@400;500;600;700&display=swap"
      rel="stylesheet"
    />
    <link rel="stylesheet" href="./styles.css" />
  </head>
  <body data-page="${page.page}">
    ${header(page.page)}
    <main>
${body.trimEnd()}
    </main>
    ${FOOTER}

    <script type="module" src="${bundleHref()}"></script>
  </body>
</html>
`;
}

export function buildFrontendPages(): void {
  for (const page of PAGES) {
    const body = readFileSync(join(PAGES_DIR, page.partial), 'utf-8');
    const out = join(APP_DIR, page.file);
    writeFileSync(out, `${shell(page, body)}\n`);
    console.log(`wrote ${out}`);
  }
}

buildFrontendPages();
