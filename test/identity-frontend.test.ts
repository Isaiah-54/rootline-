/**
 * Identity page and evidence identity section rendering. Pins the
 * honest ceiling in visible copy: a ZK attribute proof against a
 * testnet identity issued without real world document
 * verification, and no proof claimed before one is recorded.
 */
import { describe, test, expect } from 'vitest';
import {
  IDENTITY_ROOT_ACCOUNT,
  IDENTITY_ROOT_CRED_ID,
  evidenceIdentityHtml,
  formatPolicyMonth,
  identityVerifyResultHtml,
  parseIdentityStatus,
  presentationFromWalletResult,
  walletConnectFailureMessage,
  walletDeepLink,
  withConnectTimeout,
} from '../src/frontend/identity.js';

function statusData(proofRecord: unknown = null, recordStoreConfigured = true): unknown {
  return {
    rootCredential: {
      account: IDENTITY_ROOT_ACCOUNT,
      credId: IDENTITY_ROOT_CRED_ID,
      ipIdentity: 3,
      issuerName: 'Digital Trust Solutions TestNet',
      validTo: '203112',
      createdAt: '202612',
      revealedAttributes: {},
      commitmentAttributes: ['firstName', 'dob', 'nationality'],
    },
    proofRecord,
    recordStoreConfigured,
  };
}

const RECORD = {
  account: IDENTITY_ROOT_ACCOUNT,
  agent: null,
  issuer: 3,
  credId: IDENTITY_ROOT_CRED_ID,
  validTo: '203112',
  revealedAttribute: 'firstName',
  revealedValue: 'Isaiah',
  provedAt: '2026-12-07T12:00:00Z',
};

describe('identity status parsing', () => {
  test('accepts the recorded root credential read live', () => {
    const parsed = parseIdentityStatus(statusData());
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.value.ipIdentity).toBe(3);
      expect(parsed.value.commitmentCount).toBe(3);
      expect(parsed.value.proofRecord).toBeNull();
    }
  });

  test('rejects a different credential as a failed check', () => {
    const data = statusData() as { rootCredential: Record<string, unknown> };
    data.rootCredential.credId = 'f'.repeat(96);
    const parsed = parseIdentityStatus(data);
    expect(parsed.ok).toBe(false);
  });

  test('rejects a different issuer as a failed check', () => {
    const data = statusData() as { rootCredential: Record<string, unknown> };
    data.rootCredential.ipIdentity = 0;
    expect(parseIdentityStatus(data).ok).toBe(false);
  });
});

describe('evidence identity rendering', () => {
  test('before any proof, states plainly that none is recorded yet', () => {
    const html = evidenceIdentityHtml(parseIdentityStatus(statusData()));
    expect(html).toContain('LIVE');
    expect(html).toContain('without real world document verification');
    expect(html).toContain('No identity proof has been recorded yet');
    expect(html).toContain('December 2031');
    expect(html).not.toContain('PROOF RECORDED');
  });

  test('with a record, shows the proof and the ceiling together', () => {
    const html = evidenceIdentityHtml(parseIdentityStatus(statusData(RECORD)));
    expect(html).toContain('PROOF RECORDED');
    expect(html).toContain('ZK attribute proof against this testnet identity');
    expect(html).toContain('does not prove a real world identity');
    expect(html).toContain('Isaiah');
  });

  test('failed read claims no credential state', () => {
    const html = evidenceIdentityHtml(null, 'The root credential could not be read live just now (HTTP 502).');
    expect(html).toContain('FAILED');
    expect(html).toContain('No credential state is claimed');
  });

  test('unreadable record store claims no recorded proof state', () => {
    const html = evidenceIdentityHtml(parseIdentityStatus(statusData(null, false)));
    expect(html).toContain('claims no recorded proof state');
    expect(html).not.toContain('No identity proof has been recorded yet');
  });
});

describe('wallet result handling', () => {
  test('extracts verifiablePresentationJson', () => {
    expect(
      presentationFromWalletResult({ verifiablePresentationJson: '{"a":1}' }),
    ).toBe('{"a":1}');
  });

  test('accepts a bare presentation object', () => {
    expect(
      presentationFromWalletResult({ verifiableCredential: [] }),
    ).toBe('{"verifiableCredential":[]}');
  });

  test('returns null for unusable answers', () => {
    expect(presentationFromWalletResult('nope')).toBeNull();
    expect(presentationFromWalletResult(null)).toBeNull();
    expect(presentationFromWalletResult({})).toBeNull();
  });

  test('deep link targets the testnet wallet scheme', () => {
    expect(walletDeepLink('wc:abc@2?relay=x')).toBe(
      'concordiumwallettest://wc?uri=wc%3Aabc%402%3Frelay%3Dx',
    );
  });
});

describe('verify result rendering', () => {
  test('verified answer renders the recorded proof', () => {
    const html = identityVerifyResultHtml({ verified: true, record: RECORD });
    expect(html).toContain('PROOF RECORDED');
  });

  test('rejected answer records nothing and says why', () => {
    const html = identityVerifyResultHtml({
      verified: false,
      explanation: 'Challenge is unknown, already used, or expired.',
    });
    expect(html).toContain('NOT VERIFIED');
    expect(html).toContain('Nothing was recorded');
  });

  test('policy month formatting', () => {
    expect(formatPolicyMonth('203112')).toBe('December 2031');
    expect(formatPolicyMonth('bogus')).toBe('bogus');
  });
});


describe('wallet connect failure handling', () => {
  test('withConnectTimeout rejects a step that never settles', async () => {
    await expect(
      withConnectTimeout(new Promise(() => undefined), 20, 'pairing-timeout'),
    ).rejects.toThrow('pairing-timeout');
  });

  test('withConnectTimeout passes a settled step through', async () => {
    await expect(withConnectTimeout(Promise.resolve(7), 1000, 'x')).resolves.toBe(7);
  });

  test('relay failure names the WARP fix and never claims a connection', () => {
    const text = walletConnectFailureMessage(new Error('relay-unreachable'));
    expect(text).toContain('relay did not connect');
    expect(text).toContain('Cloudflare WARP');
    expect(text).not.toContain('connected as');
  });

  test('every bounded step has plain wording with no dashes', () => {
    for (const label of [
      'relay-unreachable',
      'pairing-timeout',
      'init-timeout',
      'library-load-timeout',
      'library-load-failed',
      'proof-timeout',
    ]) {
      const text = walletConnectFailureMessage(new Error(label));
      expect(text.length).toBeGreaterThan(40);
      expect(text).not.toMatch(/[-\u2013\u2014]/);
    }
  });
});
