/**
 * Build the ROOTLINE product frontend.
 *
 * 1. Regenerate the live testnet snapshot (app/live-state.json) from the
 *    public indexer and wallet proxy. A failed fetch keeps the previous
 *    snapshot; the frontend falls back to it at runtime.
 * 2. Bundle src/frontend/app.ts with esbuild into app/bundle.js.
 * 3. Generate the HTML pages (app/*.html) from the partials in
 *    src/frontend/pages/, wrapped in the shared header and footer.
 *    Pages run last so each page can carry the bundle content hash
 *    as a cache busting query that matches the bundle just built.
 *    The passport engine is Node code: node:crypto is aliased to a
 *    browser shim and Buffer is injected from the `buffer` package.
 *
 * Run: npm run build:frontend
 */
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));

const gen = spawnSync('npx', ['tsx', 'scripts/generate-live-state.ts'], {
  cwd: ROOT,
  stdio: 'inherit',
  env: { ...process.env, NODE_USE_ENV_PROXY: '1' },
});
if (gen.status !== 0) {
  console.warn(
    'live-state generation failed; keeping the previous snapshot if one exists.',
  );
}

await build({
  entryPoints: [join(ROOT, 'src/frontend/app.ts')],
  bundle: true,
  platform: 'browser',
  format: 'iife',
  minify: true,
  outfile: join(ROOT, 'app/bundle.js'),
  alias: { 'node:crypto': join(ROOT, 'src/frontend/shims/crypto.ts') },
  inject: [join(ROOT, 'src/frontend/shims/buffer-inject.ts')],
  logLevel: 'info',
});

console.log('wrote app/bundle.js');

const pages = spawnSync('npx', ['tsx', 'scripts/build-frontend-pages.ts'], {
  cwd: ROOT,
  stdio: 'inherit',
  env: { ...process.env, NODE_USE_ENV_PROXY: '1' },
});
if (pages.status !== 0) {
  console.error('frontend page generation failed.');
  process.exit(1);
}

