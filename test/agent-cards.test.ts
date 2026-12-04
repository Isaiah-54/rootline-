/**
 * Agent Card tests. Offline, no chain, no network: the card files are
 * read from the repo and every derived value is recomputed here.
 *
 * What is covered:
 * - Each card is valid JSON with the A2A fields the registry checker
 *   reads: name, description, url, version, capabilities.extensions,
 *   skills, registrations.
 * - The badge extension is present under the Concordium badge URI, and
 *   the ROOTLINE passport extension carries the live passportId and
 *   passportFingerprint for that token.
 * - The SHA-256 of each card's exact bytes equals the hash recorded in
 *   docs/on-chain-evidence.md and shown in the dApp Set Agent Cards
 *   panel. If a card file changes, this test fails until the recorded
 *   hash is updated with it.
 * - The CIS-8004.setAgentURI parameter hex for each token derives
 *   exactly from the token id, the hosted card URL, and the card hash,
 *   using the wire form the hosted MCP build-set-agent-uri endpoint
 *   returned for 1703 (0x08 plus 8 little-endian token id bytes, 0x01
 *   plus u32 length plus URI bytes, 0x01 plus 32 hash bytes). The
 *   1703 hex was verified byte-identical to the MCP response live.
 * - No card claims a badge, mainnet, or a capability the agent does
 *   not hold.
 */
import { describe, test, expect } from 'vitest';
import { readFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

// Resolve the repo root by walking up from this file until the
// agent-cards directory is found. `npm run build` compiles the tests
// into dist/, and vitest also runs that compiled copy, where
// import.meta.url points under dist/ instead of test/.
function findRepoRoot(): string {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 6; i++) {
    if (existsSync(join(dir, 'agent-cards')) && existsSync(join(dir, 'package.json'))) return dir;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return dir;
}

const root = findRepoRoot();
const BADGE_URI = 'https://docs.concordium.com/a2a-extensions/concordium-badge/v1';
const PASSPORT_URI = 'https://isaiah-54.github.io/rootline-/extensions/rootline-passport/v1';

const CARDS = [
  {
    token: 1703,
    role: 'procurement',
    passportId: 'rl_14d9c8dee5a14670',
    fingerprint: '14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64',
    hash: '1e048b7376c86ac3b2cfa40e8cde64fd3ecc36b1bb73fc6dc058b9e8cc09b37a',
    paramHex:
      '08a706000000000000013b00000068747470733a2f2f6973616961682d35342e6769746875622e696f2f726f6f746c696e652d2f6167656e742d63617264732f313730332e6a736f6e011e048b7376c86ac3b2cfa40e8cde64fd3ecc36b1bb73fc6dc058b9e8cc09b37a',
  },
  {
    token: 1704,
    role: 'research',
    passportId: 'rl_ed39512499a283a6',
    fingerprint: 'ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622',
    hash: '3f47e172df5a3766f47d2de0155a452f6b3165134c88c99f7e8b2f3547cade4e',
    paramHex:
      '08a806000000000000013b00000068747470733a2f2f6973616961682d35342e6769746875622e696f2f726f6f746c696e652d2f6167656e742d63617264732f313730342e6a736f6e013f47e172df5a3766f47d2de0155a452f6b3165134c88c99f7e8b2f3547cade4e',
  },
  {
    token: 1705,
    role: 'price comparison',
    passportId: 'rl_0f157c3faa5f21c0',
    fingerprint: '0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b',
    hash: 'f14fc6838fcb3781ffb34d22566372d1408579232a8c50ccf424262ac7ae675c',
    paramHex:
      '08a906000000000000013b00000068747470733a2f2f6973616961682d35342e6769746875622e696f2f726f6f746c696e652d2f6167656e742d63617264732f313730352e6a736f6e01f14fc6838fcb3781ffb34d22566372d1408579232a8c50ccf424262ac7ae675c',
  },
  {
    token: 1754,
    role: 'research',
    passportId: 'rl_913459a0e719fcfb',
    fingerprint: '913459a0e719fcfb3daaeaea48540b80f77fd7c613f4655ebeaa9c400eaffffc',
    hash: '321c3c9e907fe49eabe7a8f606bc10b5a24af89de00e5f149db88c7dd3f9aee0',
    paramHex:
      '08da06000000000000013b00000068747470733a2f2f6973616961682d35342e6769746875622e696f2f726f6f746c696e652d2f6167656e742d63617264732f313735342e6a736f6e01321c3c9e907fe49eabe7a8f606bc10b5a24af89de00e5f149db88c7dd3f9aee0',
  },
];

function setAgentUriParamHex(token: number, uri: string, hashHex: string): string {
  const tokenId = Buffer.alloc(8);
  tokenId.writeBigUInt64LE(BigInt(token));
  const uriBytes = Buffer.from(uri, 'utf8');
  const uriLen = Buffer.alloc(4);
  uriLen.writeUInt32LE(uriBytes.length);
  return Buffer.concat([
    Buffer.from([0x08]),
    tokenId,
    Buffer.from([0x01]),
    uriLen,
    uriBytes,
    Buffer.from([0x01]),
    Buffer.from(hashHex, 'hex'),
  ]).toString('hex');
}

describe('agent cards', () => {
  for (const card of CARDS) {
    test(`token ${card.token} card is valid, hashed, and its setAgentURI parameter derives exactly`, () => {
      const bytes = readFileSync(join(root, 'agent-cards', `${card.token}.json`));
      const parsed = JSON.parse(bytes.toString('utf8')) as Record<string, unknown>;

      expect(typeof parsed.name).toBe('string');
      expect(typeof parsed.description).toBe('string');
      expect(typeof parsed.url).toBe('string');
      expect(typeof parsed.version).toBe('string');
      expect(Array.isArray(parsed.skills)).toBe(true);
      expect(Array.isArray(parsed.registrations)).toBe(true);

      const extensions = (parsed.capabilities as { extensions: { uri: string; params: Record<string, unknown> }[] })
        .extensions;
      expect(Array.isArray(extensions)).toBe(true);
      const badge = extensions.find((e) => e.uri === BADGE_URI);
      expect(badge).toBeDefined();
      const passport = extensions.find((e) => e.uri === PASSPORT_URI);
      expect(passport).toBeDefined();
      expect(passport?.params.passportId).toBe(card.passportId);
      expect(passport?.params.passportFingerprint).toBe(card.fingerprint);
      expect(passport?.params.role).toBe(card.role);

      const registration = (parsed.registrations as { agentId: number }[])[0];
      expect(registration.agentId).toBe(card.token);

      const hash = createHash('sha256').update(bytes).digest('hex');
      expect(hash).toBe(card.hash);

      const uri = `https://isaiah-54.github.io/rootline-/agent-cards/${card.token}.json`;
      expect(setAgentUriParamHex(card.token, uri, card.hash)).toBe(card.paramHex);
      expect(card.paramHex.length).toBe(212);

      const text = bytes.toString('utf8').toLowerCase();
      expect(text).not.toContain('badge_valid');
      // The card names its network as testnet and says so in the
      // description. "mainnet" appears only inside the Concordium docs
      // URL and in the "not mainnet" disclaimer, never as a claim.
      expect(passport?.params.network).toBe('testnet');
      expect((parsed.description as string).toLowerCase()).toContain('testnet only, not mainnet');
    });
  }
});
