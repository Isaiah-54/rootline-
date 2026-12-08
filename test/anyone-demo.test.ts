/**
 * Anyone can run the live demo: a wallet owner signs the root passport
 * with the Concordium wallet account signature form, the recorded signer
 * key is null, and the fingerprint link in token metadata anchors each
 * passport. The public verifier must allow that chain.
 */
import { describe, test, expect } from 'vitest';
import { createHash } from 'node:crypto';
import nacl from 'tweetnacl';
import { verifyChainAgainstRegistry, type PublicVerifierClient } from '../api/verify-authority.js';
import { issuePassport } from '../src/passport/issue.js';
import { canonicalBytes, passportBody } from '../src/passport/canonical.js';
import { agent, hex, ISSUED_AT, EXPIRY } from './helpers.js';

const ANYONE = '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';

function accountBytes(address: string): Buffer {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let n = 0n;
  for (const char of address) n = n * 58n + BigInt(alphabet.indexOf(char));
  const bytes: number[] = [];
  while (n > 0n) { bytes.unshift(Number(n & 0xffn)); n >>= 8n; }
  const decoded = Buffer.from(bytes);
  return decoded.length === 37 ? decoded.subarray(1, 33) : decoded.subarray(0, 32);
}

describe('anyone live demo chain', () => {
  test('wallet signed root with null recorded key and metadata anchors allows', async () => {
    const human = nacl.sign.keyPair();
    const procurement = nacl.sign.keyPair();
    const research = nacl.sign.keyPair();
    const price = nacl.sign.keyPair();
    const root = issuePassport({
      agent: agent(101), agentPublicKey: hex(procurement.publicKey), parent: null,
      rootPrincipal: ANYONE, grantedBy: { kind: 'human', account: ANYONE },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'MAKE_PURCHASE', 'CREATE_SUBAGENTS'],
      prohibited: [], expiry: EXPIRY, issuedAt: ISSUED_AT,
    }, human.secretKey);
    // Replace the raw signature with the wallet account signature form.
    const walletHash = createHash('sha256')
      .update(accountBytes(ANYONE)).update(Buffer.alloc(8))
      .update(canonicalBytes(passportBody(root))).digest();
    root.signature = {
      algorithm: 'ed25519', publicKey: null,
      signature: hex(nacl.sign.detached(new Uint8Array(walletHash), human.secretKey)),
    };
    const researchPassport = issuePassport({
      agent: agent(102), agentPublicKey: hex(research.publicKey), parent: root,
      rootPrincipal: ANYONE, grantedBy: { kind: 'agent', tokenId: agent(101).tokenId },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'CREATE_SUBAGENTS'],
      prohibited: ['TRANSFER_FUNDS'], expiry: EXPIRY, issuedAt: ISSUED_AT,
      constraints: { maxSpendCcd: 50 },
    }, procurement.secretKey);
    const pricePassport = issuePassport({
      agent: agent(103), agentPublicKey: hex(price.publicKey), parent: researchPassport,
      rootPrincipal: ANYONE, grantedBy: { kind: 'agent', tokenId: agent(102).tokenId },
      permitted: ['READ_DATA', 'QUERY_PRICE_API'],
      prohibited: ['MAKE_PURCHASE', 'TRANSFER_FUNDS'], expiry: EXPIRY, issuedAt: ISSUED_AT,
      constraints: { maxSpendCcd: 0 },
    }, research.secretKey);
    const byToken = new Map([
      [agent(101).tokenId, root.fingerprint],
      [agent(102).tokenId, researchPassport.fingerprint],
      [agent(103).tokenId, pricePassport.fingerprint],
    ]);
    const client: PublicVerifierClient = {
      getAgent: async () => ({ owner: ANYONE, status: 'active' as const }),
      getBadgeFact: async (token) => ({ badge: 'JyP9Test', status: 'none' as const, issues: [] }),
      hasAnchor: async () => false,
      getMetadata: async (tokenId) => {
        const fp = byToken.get(tokenId);
        return fp ? Buffer.from(fp, 'utf8') : undefined;
      },
      getRevocation: async () => null,
      getAccountKeys: async () => [hex(human.publicKey)],
      getConsensusStatus: async () => ({
        lastFinalizedBlockHeight: 1n, lastFinalizedTime: new Date(),
        lastFinalizedBlock: '635610c38aa9f2240dcfaf76deb4aa5c072c6d8749145045d136333f5f2c4db1',
      }),
    };
    const decision = await verifyChainAgainstRegistry(
      client, agent(103), 'READ_DATA', undefined,
      [pricePassport, researchPassport, root],
    );
    expect(decision.decision).toBe('ALLOW');
    const denied = await verifyChainAgainstRegistry(
      client, agent(103), 'MAKE_PURCHASE', undefined,
      [pricePassport, researchPassport, root],
    );
    expect(denied.decision).toBe('DENY');
    expect(denied.reason).toBe('ACTION_NOT_PERMITTED');
  });
});
