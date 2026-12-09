/**
 * Anyone run regression, 9 Dec 2026: a second friend finished the
 * anyone run with tokens 2099 to 2101, then the page still showed
 * root owner panels for tokens 1703 and 1704 with wrong account
 * errors demanding the ROOTLINE root. Owner panels must stay hidden
 * for anyone accounts and collapsed before connection, and show
 * only for the root account or an explicit owner reveal.
 */
import { describe, test, expect } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';

const candidates = ['../index.html', '../../index.html'].map((p) =>
  new URL(p, import.meta.url),
);
const html = readFileSync(candidates.find((u) => existsSync(u))!, 'utf8');
const identityCandidates = [
  '../src/frontend/pages/identity.html',
  '../../src/frontend/pages/identity.html',
].map((p) => new URL(p, import.meta.url));
const identity = readFileSync(
  identityCandidates.find((u) => existsSync(u))!,
  'utf8',
);

describe('owner panels stay away from anyone users', () => {
  test('root only panels carry the owner only class', () => {
    for (const id of [
      'walletProofPanel',
      'agentCardPanel',
      'revokeExperimentPanel',
      'exportPanel',
    ]) {
      expect(html).toContain(`class="panel owner-only" id="${id}"`);
    }
    expect(html).toContain('class="btn-quiet owner-only" id="seedBtn"');
    expect(html).toContain('class="owner-only" id="resignWrap"');
  });

  test('owner panels show only for root or explicit reveal', () => {
    expect(html).toContain('.owner-only { display: none !important; }');
    expect(html).toContain('body.owner-visible .owner-only');
    expect(html).toContain('body.owner-revealed .owner-only');
    expect(html).toContain('<body class="owner-unknown">');
    expect(html).toContain('function updateOwnerVisibility(account)');
    expect(html).toContain("account === ROOTLINE_ROOT_ACCOUNT");
    // Anyone connection clears a previous reveal.
    expect(html).toContain("body.classList.remove('owner-revealed')");
    // Every connect route and disconnect updates visibility.
    expect(html.match(/updateOwnerVisibility\(/g)?.length).toBeGreaterThanOrEqual(5);
    expect(html).toContain('updateOwnerVisibility(null)');
  });

  test('owner tools are labelled before connection', () => {
    expect(html).toContain('Owner tools for the ROOTLINE root account');
    expect(html).toContain(
      'Anyone running the demo does not need them',
    );
    expect(html).not.toContain('approve the 10 steps');
  });

  test('identity page explains itself to anyone accounts', () => {
    expect(identity).toContain('Root holder only.');
    expect(identity).toContain('nothing is wrong with your account');
    expect(identity).toContain('your agents stay yours');
    expect(identity).toContain('recorded root proof below');
  });
});
