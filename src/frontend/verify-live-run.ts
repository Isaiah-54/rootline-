/**
 * Browser bundle entry for the live-run dApp's "Verify the saved chain"
 * button (index.html).
 *
 * Exposes the REAL ROOTLINE engine verifier — the same verifyChain the
 * Node engine, the MCP verifier and the product frontend use — on
 * window.ROOTLINE_VERIFY, so the dApp can run it against the saved demo
 * chain in the browser with no wallet, no relay and no network.
 *
 * Bundled with esbuild (same config as scripts/build-frontend.ts:
 * node:crypto aliased to the browser shim, Buffer injected).
 * Output: lib/verify-bundle.js. Rebuild with:
 *   npx esbuild src/frontend/verify-live-run.ts --bundle --platform=browser \
 *     --format=iife --minify --outfile=lib/verify-bundle.js \
 *     --alias:node:crypto=src/frontend/shims/crypto.ts \
 *     --inject:src/frontend/shims/buffer-inject.ts
 */
import { verifyChain } from '../engine/verify.js';

(window as unknown as { ROOTLINE_VERIFY: { verifyChain: typeof verifyChain } }).ROOTLINE_VERIFY = {
  verifyChain,
};
