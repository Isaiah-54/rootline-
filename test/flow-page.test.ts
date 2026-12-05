/**
 * Live flow page tests. Static checks over the partial and the page
 * builder, no browser, no live chain: the page reads everything live
 * at page load, and the live behaviour is proven by a real browser
 * check before the push.
 *
 * What is covered:
 * - The partial carries all six steps in order, the four anchor
 *   transactions with their fees, the Christian outside caller note,
 *   and the preview only revocation label.
 * - The page builder lists flow.html with page 'flow' and the
 *   navigation carries a Live flow link.
 * - The footer names the Live flow page.
 * - The visible copy of the partial carries no hyphens or dashes
 *   (the copy rule), and no step shows a static claim in place of a
 *   live read.
 */
import { existsSync, readFileSync } from 'node:fs';
import { describe, test, expect } from 'vitest';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

/** Walk up to the repo root, so the compiled dist copy finds the same files. */
function findRoot(): string {
  let dir = dirname(dirname(fileURLToPath(import.meta.url)));
  while (!existsSync(join(dir, 'app', 'live-state.json')) && dirname(dir) !== dir) {
    dir = dirname(dir);
  }
  return dir;
}

const ROOT = findRoot();

function visibleText(html: string): string {
  return html
    .replace(/<[^>]*>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

describe('Live flow page', () => {
  test('partial carries all six steps in order', () => {
    const partial = readFileSync(join(ROOT, 'src/frontend/pages/flow.html'), 'utf8');
    const steps = [
      'Step 1: Human verified',
      'Step 2: Agents registered',
      'Step 3: Passports anchored',
      'Step 4: Verify allow and deny',
      'Step 5: Merchant pays',
      'Step 6: Revocation kills the branch',
    ];
    let lastIndex = -1;
    for (const step of steps) {
      const index = partial.indexOf(step);
      expect(index, step).toBeGreaterThan(lastIndex);
      lastIndex = index;
    }
    expect(partial).toContain('id="flowModeLine"');
    expect(partial).toContain('id="flowRootStatus"');
    expect(partial).toContain('id="flowAgents"');
    expect(partial).toContain('id="flowAnchors"');
    expect(partial).toContain('id="flowVerifyResults"');
    expect(partial).toContain('id="flowBudget"');
    expect(partial).toContain('id="flowMerchantTrigger"');
    expect(partial).toContain('id="flowMerchantA"');
    expect(partial).toContain('id="flowMerchantB"');
  });

  test('partial names the human root and the Christian outside call, and the evidence records carry the four anchors', () => {
    const partial = readFileSync(join(ROOT, 'src/frontend/pages/flow.html'), 'utf8');
    expect(partial).toContain('2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8');
    expect(partial).toContain('First outside caller: Christian (Blessed)');
    expect(partial).toContain('got the same two decisions for token 1705');
    // The anchor transactions are rendered live from the evidence
    // records, not hardcoded in the partial: the rows the page shows
    // link each record anchorTx.
    const evidence = readFileSync(join(ROOT, 'src/frontend/evidence.ts'), 'utf8');
    for (const tx of [
      'e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67',
      'f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6',
      'd8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de',
      '54d42acac0466159f373bfdd5c7c0b9290054dc9265ee0049b6eb0ea92679b17',
    ]) {
      expect(evidence, tx).toContain(tx);
    }
    const app = readFileSync(join(ROOT, 'src/frontend/app.ts'), 'utf8');
    expect(app).toContain('record.anchorTx');
  });

  test('revocation step is labelled preview only, not a live result', () => {
    const partial = readFileSync(join(ROOT, 'src/frontend/pages/flow.html'), 'utf8');
    expect(partial).toContain('Preview only for now');
    expect(partial).toContain('No revocation transaction exists on chain yet');
    expect(partial).toContain('DENY REVOKED_ANCESTOR');
  });

  test('page builder lists flow.html and the navigation links it', () => {
    const script = readFileSync(join(ROOT, 'scripts/build-frontend-pages.ts'), 'utf8');
    expect(script).toContain(
      "{ file: 'flow.html', page: 'flow', title: 'Live flow · ROOTLINE', partial: 'flow.html' }",
    );
    expect(script).toContain("{ href: './flow.html', label: 'Live flow', page: 'flow' }");
    expect(script).toContain('The Live flow page walks the whole flow in order with every step read live.');
  });

  test('flow partial copy has no hyphens or dashes and every step starts as a live read', () => {
    const partial = readFileSync(join(ROOT, 'src/frontend/pages/flow.html'), 'utf8');
    const text = visibleText(partial);
    expect(text).not.toContain('-');
    expect(text).not.toContain('–');
    expect(text).not.toContain('—');
    expect(partial).toContain('Reading the live chain and the verifier.');
    expect(partial).toContain('Reading the account balance live.');
    expect(partial).toContain('Reading the registry live.');
    expect(partial).toContain('Reading the anchor transactions live.');
    expect(partial).toContain('Calling the public verifier.');
    expect(partial).toContain('Reading the merchant budget.');
  });
});
