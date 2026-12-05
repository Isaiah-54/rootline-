/**
 * Public verifier anchor/revocation sender tests. No live chain, no
 * network: the registry client is a stub that answers per sender, so
 * these tests pin the rule that an anchor (or a revocation) sent by
 * the root principal OR the facilitator counts. The facilitator sends
 * the demo anchors because the Concordium wallet cannot send
 * registerData — a verifier that only scans the root principal denies
 * a real, anchored chain with ANCHOR_NOT_FOUND.
 */
import { describe, test, expect } from 'vitest';
import {
  verifyChainAgainstRegistry,
  FACILITATOR_ADDRESS,
  type PublicVerifierClient,
} from '../api/verify-authority.js';
import type { BadgeFact } from '../src/passport/types.js';
import { makeChain, hex, ROOT_PRINCIPAL } from './helpers.js';

interface SenderCalls {
  hasAnchor: string[];
  getRevocation: string[];
}

function senderClient(opts: {
  anchorSenders?: Set<string>;
  revocationSenders?: Set<string>;
  /** Badge status every hop reports. Defaults to 'valid'. */
  badgeStatus?: BadgeFact['status'];
  calls?: SenderCalls;
}): { client: PublicVerifierClient; chain: ReturnType<typeof makeChain> } {
  const chain = makeChain();
  const anchorSenders = opts.anchorSenders ?? new Set<string>();
  const revocationSenders = opts.revocationSenders ?? new Set<string>();
  const badgeStatus = opts.badgeStatus ?? 'valid';
  const client: PublicVerifierClient = {
    getAgent: async () => ({ owner: ROOT_PRINCIPAL, status: 'active' as const }),
    getBadgeFact: async (token) => ({
      badge: `JyP9TestBadge${token.tokenId.slice(0, 6)}`,
      status: badgeStatus,
      issues:
        badgeStatus === 'invalid' ? ['status: agent is not Active on chain'] : [],
    }),
    hasAnchor: async (_fingerprint, sender) => {
      opts.calls?.hasAnchor.push(sender ?? '');
      return anchorSenders.has(sender ?? '');
    },
    getRevocation: async (fingerprint, sender) => {
      opts.calls?.getRevocation.push(sender ?? '');
      if (fingerprint === chain.price.fingerprint && revocationSenders.has(sender ?? '')) {
        return { revokedBy: ROOT_PRINCIPAL, revokedAt: '2026-12-04T10:00:00Z' };
      }
      return null;
    },
    getAccountKeys: async () => [hex(chain.human.publicKey)],
    getConsensusStatus: async () => ({
      lastFinalizedBlockHeight: 51701868n,
      lastFinalizedTime: new Date(),
      lastFinalizedBlock: '635610c38aa9f2240dcfaf76deb4aa5c072c6d8749145045d136333f5f2c4db1',
    }),
  };
  return { client, chain };
}

describe('verifyChainAgainstRegistry anchor senders', () => {
  test('anchor found only via the facilitator allows the read', async () => {
    const calls: SenderCalls = { hasAnchor: [], getRevocation: [] };
    const { client, chain } = senderClient({
      anchorSenders: new Set([FACILITATOR_ADDRESS]),
      calls,
    });
    const decision = await verifyChainAgainstRegistry(
      client,
      chain.priceAgent,
      'READ_DATA',
      undefined,
      [chain.price, chain.research, chain.root],
    );
    expect(decision.decision).toBe('ALLOW');
    // Both senders were actually consulted for the anchor check.
    expect(new Set(calls.hasAnchor)).toEqual(new Set([ROOT_PRINCIPAL, FACILITATOR_ADDRESS]));
  });

  test('anchor found only via the root principal still allows the read', async () => {
    const { client, chain } = senderClient({
      anchorSenders: new Set([ROOT_PRINCIPAL]),
    });
    const decision = await verifyChainAgainstRegistry(
      client,
      chain.priceAgent,
      'READ_DATA',
      undefined,
      [chain.price, chain.research, chain.root],
    );
    expect(decision.decision).toBe('ALLOW');
  });

  test('anchor found under neither sender denies ANCHOR_NOT_FOUND', async () => {
    const { client, chain } = senderClient({ anchorSenders: new Set() });
    const decision = await verifyChainAgainstRegistry(
      client,
      chain.priceAgent,
      'READ_DATA',
      undefined,
      [chain.price, chain.research, chain.root],
    );
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('ANCHOR_NOT_FOUND');
  });

  test('revocation found only via the facilitator denies the leaf', async () => {
    const { client, chain } = senderClient({
      anchorSenders: new Set([ROOT_PRINCIPAL, FACILITATOR_ADDRESS]),
      revocationSenders: new Set([FACILITATOR_ADDRESS]),
    });
    const decision = await verifyChainAgainstRegistry(
      client,
      chain.priceAgent,
      'READ_DATA',
      undefined,
      [chain.price, chain.research, chain.root],
    );
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('REVOKED');
  });

  test('revocation found only via the root principal denies the leaf', async () => {
    const { client, chain } = senderClient({
      anchorSenders: new Set([ROOT_PRINCIPAL, FACILITATOR_ADDRESS]),
      revocationSenders: new Set([ROOT_PRINCIPAL]),
    });
    const decision = await verifyChainAgainstRegistry(
      client,
      chain.priceAgent,
      'READ_DATA',
      undefined,
      [chain.price, chain.research, chain.root],
    );
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('REVOKED');
  });
});

describe('verifyChainAgainstRegistry CIS-8 badge enforcement', () => {
  test('valid badges on every hop allow the read', async () => {
    const { client, chain } = senderClient({
      anchorSenders: new Set([ROOT_PRINCIPAL, FACILITATOR_ADDRESS]),
      badgeStatus: 'valid',
    });
    const decision = await verifyChainAgainstRegistry(
      client,
      chain.priceAgent,
      'READ_DATA',
      undefined,
      [chain.price, chain.research, chain.root],
    );
    expect(decision.decision).toBe('ALLOW');
    expect(decision.reason).toBe('ALLOW');
  });

  test('an invalid badge denies BADGE_INVALID on the failing hop', async () => {
    const { client, chain } = senderClient({
      anchorSenders: new Set([ROOT_PRINCIPAL, FACILITATOR_ADDRESS]),
      badgeStatus: 'invalid',
    });
    const decision = await verifyChainAgainstRegistry(
      client,
      chain.priceAgent,
      'READ_DATA',
      undefined,
      [chain.price, chain.research, chain.root],
    );
    expect(decision.decision).toBe('DENY');
    expect(decision.reason).toBe('BADGE_INVALID');
    expect(decision.failedOn).toBe(chain.price.fingerprint);
    expect(decision.explanation).toContain('agent is not Active on chain');
  });

  test('a hop with no card (badge none) is decided by the passport chain alone', async () => {
    const { client, chain } = senderClient({
      anchorSenders: new Set([ROOT_PRINCIPAL, FACILITATOR_ADDRESS]),
      badgeStatus: 'none',
    });
    const decision = await verifyChainAgainstRegistry(
      client,
      chain.priceAgent,
      'READ_DATA',
      undefined,
      [chain.price, chain.research, chain.root],
    );
    expect(decision.decision).toBe('ALLOW');
    expect(decision.reason).toBe('ALLOW');
  });
});
