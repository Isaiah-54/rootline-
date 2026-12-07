/**
 * Judges evidence page tests.
 *
 * The evidence page reads Concordium testnet live with no wallet, no
 * seed and no saved chain: registry entry from the indexer, role and
 * fingerprint metadata from the indexer history, badge check from the
 * hosted MCP, anchor and payments from the wallet proxy. These tests
 * pin the verified record (four agents, badge check answers, anchor
 * transactions, payment transactions), the parsers for the three live
 * endpoints, the latest wins rule for metadata history, the honest
 * rendering (LIVE, Record and FAILED states, badge_valid false with
 * no agent URI set on chain), and the copy rule (no hyphens or dashes
 * in visible copy).
 *
 * No chain, no network: every live answer below is a fixture copied
 * from a real response verified from this VM on 2026-12-04.
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, test } from 'vitest';
import {
  CCDSCAN_TX,
  formatCcd,
} from '../src/frontend/live-agents.js';
import {
  CONTRACT_WALLET_EXPECTED,
  CONTRACT_WALLET_INDEX,
  CONTRACT_WALLET_SUBINDEX,
  CONTRACT_WALLET_TEST_AGENT_TOKEN_ID,
  CONTRACT_WALLET_VERIFIER_PUBLIC_KEY,
  EVIDENCE_AGENTS,
  EVIDENCE_FACILITATOR,
  EVIDENCE_OWNER,
  MERCHANT_PAYMENT_TX,
  X402_SETTLE_TX,
  decodeMetadataEvent,
  evidenceAgentCardHtml,
  evidenceCardNoteHtml,
  evidenceContractWalletHtml,
  evidencePaymentCardHtml,
  evidenceSummaryHtml,
  metadataFromHistory,
  parseBadgeCheckResponse,
  parseRegistryResponse,
  parseSubmissionStatus,
  plainIssueMessage,
  type EvidenceAgentResult,
  type EvidenceContractWallet,
  type EvidencePayment,
} from '../src/frontend/evidence.js';

function findRoot(): string {
  let dir = dirname(dirname(fileURLToPath(import.meta.url)));
  while (!existsSync(join(dir, 'app', 'live-state.json')) && dirname(dir) !== dir) {
    dir = dirname(dir);
  }
  return dir;
}

const ROOT = findRoot();
const PAYER = '31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j';

/** Visible text only: strip tags, then check the copy itself. */
function visibleText(html: string): string {
  return html
    .replace(/<[^>]*>/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

/** Build a setMetadata payload: prefix bytes, key, u32 LE length, value. */
function metadataRawHex(key: string, value: string): string {
  const keyBytes = new TextEncoder().encode(key);
  const valueBytes = new TextEncoder().encode(value);
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, valueBytes.length, true);
  const bytes = new Uint8Array([
    ...new Uint8Array([0x08, 0, 0, 0, 0, 0, 0, 0]),
    ...keyBytes,
    ...len,
    ...valueBytes,
  ]);
  return Buffer.from(bytes).toString('hex');
}

const BADGE_1703 = {
  token_id: 1703,
  token_address: 'JyP9X3D6timub2z8EBXhg',
  agent_uri: null,
  http_status: null,
  card_sha256: null,
  on_chain: {
    owner_account: EVIDENCE_OWNER,
    status: 'Active',
    agent_uri: null,
    metadata_hash_hex: null,
  },
  checks: { on_chain_agent_found: true, status_active: true, has_agent_uri: false },
  badge_valid: false,
  issues: [
    {
      severity: 'error',
      field: 'agent_uri',
      message: 'no agent_uri set on chain — the agent has no card to check',
      expected: 'an https URL to the agent card',
    },
  ],
  network: 'testnet',
};

const REGISTRY_1703 = {
  network: 'testnet',
  agent: {
    network: 'testnet',
    token_id: 1703,
    owner_account: EVIDENCE_OWNER,
    agent_wallet: EVIDENCE_OWNER,
    status: 'Active',
    registered_at: '2026-12-03T15:58:08.605+00:00',
    last_event_block: 51627183,
  },
  metadata: {},
};

const ANCHOR_1703 = {
  blockHashes: ['e0229410e6825ab171bd3d44b90fe3f9e276688fe947eda307c91356a40812b4'],
  cost: '5222906',
  outcome: 'success',
  registeredData:
    '7b2274797065223a22726f6f746c696e652f70617373706f72742f31222c2270617373706f72744964223a22726c5f31346439633864656535613134363730222c2270617373706f727446696e6765727072696e74223a2231346439633864656535613134363730313336663566626432643834666437313431653239343635633637396537306533393237383435623135306266663634227d',
  sender: EVIDENCE_FACILITATOR,
  status: 'finalized',
  transactionHash: 'e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67',
};

const MERCHANT_PAYMENT = {
  amount: '1000000',
  blockHashes: ['893bb9634ac410c7b6c1d6d341e7dd3496f7a381a6e7da6b9fd2e73cb92e598d'],
  cost: '0',
  outcome: 'success',
  sender: PAYER,
  sponsor: { cost: '5375053', sponsor: EVIDENCE_FACILITATOR },
  status: 'finalized',
  to: EVIDENCE_OWNER,
  transactionHash: MERCHANT_PAYMENT_TX,
};

/** A fully live result for token 1703, as the page renders it. */
function liveResult1703(): EvidenceAgentResult {
  const record = EVIDENCE_AGENTS[0]!;
  return {
    record,
    registry: {
      status: 'live',
      owner: EVIDENCE_OWNER,
      agentStatus: 'Active',
      agentUri: null,
      registeredAt: '2026-12-03T15:58:08.605+00:00',
      error: null,
    },
    metadata: {
      status: 'live',
      role: 'procurement',
      fingerprint: record.fingerprint,
      roleTx: record.roleTx,
      fingerprintTx: record.fingerprintTx,
      mismatch: false,
      error: null,
    },
    badge: {
      status: 'live',
      badgeValid: false,
      agentUri: null,
      owner: EVIDENCE_OWNER,
      agentStatus: 'Active',
      issues: [{ field: 'agent_uri', message: BADGE_1703.issues[0]!.message }],
      error: null,
      checkUrl:
        'https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9X3D6timub2z8EBXhg?network=testnet',
      raw: '{\n  "badge_valid": false\n}',
    },
    anchor: {
      status: 'live',
      txStatus: 'finalized',
      outcome: 'success',
      blockHash: record.anchorBlockHash,
      sender: EVIDENCE_FACILITATOR,
      costMicroCcd: '5222906',
      payloadPassportId: record.passportId,
      payloadFingerprint: record.fingerprint,
      error: null,
    },
  };
}

function livePayment(kind: 'merchant' | 'x402'): EvidencePayment {
  return {
    kind,
    label: kind === 'merchant' ? 'Live merchant payment' : 'x402 settlement',
    note: '1 test CCD settled on Concordium testnet.',
    txHash: kind === 'merchant' ? MERCHANT_PAYMENT_TX : X402_SETTLE_TX,
    status: 'live',
    txStatus: 'finalized',
    outcome: 'success',
    amountMicroCcd: '1000000',
    sender: PAYER,
    sponsor: EVIDENCE_FACILITATOR,
    sponsorCostMicroCcd: kind === 'merchant' ? '5375053' : '5561565',
    to: EVIDENCE_OWNER,
    blockHash: '893bb9634ac410c7b6c1d6d341e7dd3496f7a381a6e7da6b9fd2e73cb92e598d',
    error: null,
  };
}

function liveContractWallet(): EvidenceContractWallet {
  return {
    status: 'live',
    contractIndex: CONTRACT_WALLET_INDEX,
    contractSubindex: CONTRACT_WALLET_SUBINDEX,
    paused: false,
    balanceCcd: '3',
    verifierPublicKey: CONTRACT_WALLET_VERIFIER_PUBLIC_KEY,
    totalCcd: '10',
    spentCcd: '10',
    remainingCcd: '0',
    revoked: true,
    error: null,
  };
}

describe('evidence record', () => {
  test('four agents, 1703, 1704, 1705 and the 1754 child of 1703', () => {
    expect(EVIDENCE_AGENTS.map((a) => a.tokenId)).toEqual([1703, 1704, 1705, 1754]);
    expect(EVIDENCE_AGENTS.map((a) => a.parentTokenId)).toEqual([null, 1703, 1704, 1703]);
    expect(EVIDENCE_AGENTS.map((a) => a.role)).toEqual([
      'procurement',
      'research',
      'price comparison',
      'research',
    ]);
  });

  test('badges, passports and fingerprints match the verified record', () => {
    const byId = new Map(EVIDENCE_AGENTS.map((a) => [a.tokenId, a]));
    expect(byId.get(1703)?.badge).toBe('JyP9X3D6timub2z8EBXhg');
    expect(byId.get(1703)?.passportId).toBe('rl_14d9c8dee5a14670');
    expect(byId.get(1703)?.fingerprint).toBe(
      '14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64',
    );
    expect(byId.get(1704)?.badge).toBe('JyP9X4JapkGqRADtmDW4F');
    expect(byId.get(1704)?.passportId).toBe('rl_ed39512499a283a6');
    expect(byId.get(1704)?.fingerprint).toBe(
      'ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622',
    );
    expect(byId.get(1705)?.badge).toBe('JyP9X5Q4kmmmFHTkYhrqE');
    expect(byId.get(1705)?.passportId).toBe('rl_0f157c3faa5f21c0');
    expect(byId.get(1705)?.fingerprint).toBe(
      '0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b',
    );
    expect(byId.get(1754)?.badge).toBe('JyP9Y12fQ3DEuQ6wU3Qn1');
    expect(byId.get(1754)?.passportId).toBe('rl_913459a0e719fcfb');
    expect(byId.get(1754)?.fingerprint).toBe(
      '913459a0e719fcfb3daaeaea48540b80f77fd7c613f4655ebeaa9c400eaffffc',
    );
  });

  test('register, metadata and anchor transactions match the verified record', () => {
    const byId = new Map(EVIDENCE_AGENTS.map((a) => [a.tokenId, a]));
    expect(byId.get(1703)?.registerTx).toBe(
      'b5fdc6b706a33948dc3c82eca14e681adfe661d29797fc099f82362a4c039695',
    );
    // Token 1703 role link is the last role set in its history, not
    // the fingerprint transaction.
    expect(byId.get(1703)?.roleTx).toBe(
      '52edf1c44882656b7f8b475313eec4f6dd936468c364533ea6765aa8c427194d',
    );
    expect(byId.get(1703)?.fingerprintTx).toBe(
      'c1fe24af3c847d0e95769d6b921306f227cd54872ac61e8dfcc5f3e1fe818ab1',
    );
    expect(byId.get(1703)?.anchorTx).toBe(
      'e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67',
    );
    expect(byId.get(1704)?.roleTx).toBe(
      '1c335c118a745532c70ef3deca9b4aab1a6242fde997a384edbb583179dd6fcd',
    );
    expect(byId.get(1704)?.fingerprintTx).toBe(
      '177e6ee53da97c4b2e142767e570a267f31462da67c521e19ecc950a9e3fd06a',
    );
    expect(byId.get(1704)?.anchorTx).toBe(
      'f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6',
    );
    expect(byId.get(1705)?.roleTx).toBe(
      'eb1596080eb4fda1048f443be38a5bb6b4bb85907ca5f91586b22ecdb8ab8ee1',
    );
    expect(byId.get(1705)?.fingerprintTx).toBe(
      '9c8b6ae256ddad722f73c8977dc2d0f2b7399e9cfba4ec775519a090b8792cc0',
    );
    expect(byId.get(1705)?.anchorTx).toBe(
      'd8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de',
    );
    expect(byId.get(1754)?.registerTx).toBe(
      'bddd4d3e0f55c8fe7d21a9fe08b24114ff1834ea6b820a3acb2984ea7702330e',
    );
    expect(byId.get(1754)?.roleTx).toBe(
      '49d203c67f91e190f5445c49dd1dbae5cdce8b5d583236e92c8d6875140bc027',
    );
    expect(byId.get(1754)?.fingerprintTx).toBe(
      '8fc913ddf8f9de7f4c88364589fe374f29039c237c10cd5e5614c4330d959e47',
    );
    expect(byId.get(1754)?.anchorTx).toBe(
      '54d42acac0466159f373bfdd5c7c0b9290054dc9265ee0049b6eb0ea92679b17',
    );
    expect(MERCHANT_PAYMENT_TX).toBe(
      '66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558',
    );
    expect(X402_SETTLE_TX).toBe(
      'cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910',
    );
  });

  test('anchor fees and blocks match the verified record', () => {
    const byId = new Map(EVIDENCE_AGENTS.map((a) => [a.tokenId, a]));
    expect(byId.get(1703)?.anchorFeeCcd).toBe('5.222906');
    expect(byId.get(1704)?.anchorFeeCcd).toBe('5.1639');
    expect(byId.get(1705)?.anchorFeeCcd).toBe('5.1639');
    expect(byId.get(1754)?.anchorFeeCcd).toBe('5.218732');
    expect(byId.get(1754)?.anchorBlockHash).toBe(
      'c6492eb9cab97e023ad3721cb5180f5d37dcdcb4ef82c8e276df2c657a4b8f8d',
    );
    expect(formatCcd('5222906')).toBe('5.22 CCD');
  });
});

describe('live endpoint parsers', () => {
  test('registry record parses, agent URI absent reads as null', () => {
    const parsed = parseRegistryResponse(REGISTRY_1703);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.owner).toBe(EVIDENCE_OWNER);
    expect(parsed.value.agentStatus).toBe('Active');
    expect(parsed.value.agentUri).toBe(null);
    expect(parsed.value.registeredAt).toBe('2026-12-03T15:58:08.605+00:00');
  });

  test('registry record without an agent fails', () => {
    expect(parseRegistryResponse({})).toEqual({
      ok: false,
      error: 'The indexer answer did not carry an agent record.',
    });
    expect(parseRegistryResponse({ agent: { status: 'Active' } }).ok).toBe(false);
  });

  test('badge check parses badge valid false with the agent URI issue', () => {
    const parsed = parseBadgeCheckResponse(BADGE_1703);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.badgeValid).toBe(false);
    expect(parsed.value.agentUri).toBe(null);
    expect(parsed.value.owner).toBe(EVIDENCE_OWNER);
    expect(parsed.value.agentStatus).toBe('Active');
    expect(parsed.value.issues).toEqual([
      {
        field: 'agent_uri',
        message: 'no agent_uri set on chain — the agent has no card to check',
      },
    ]);
  });

  test('badge check without a badge valid value fails', () => {
    expect(parseBadgeCheckResponse({ on_chain: {} }).ok).toBe(false);
  });

  test('anchor submission status parses and decodes the RegisterData payload', () => {
    const parsed = parseSubmissionStatus(ANCHOR_1703);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.txStatus).toBe('finalized');
    expect(parsed.value.outcome).toBe('success');
    expect(parsed.value.blockHash).toBe(
      'e0229410e6825ab171bd3d44b90fe3f9e276688fe947eda307c91356a40812b4',
    );
    expect(parsed.value.sender).toBe(EVIDENCE_FACILITATOR);
    expect(parsed.value.costMicroCcd).toBe('5222906');
    expect(parsed.value.payloadPassportId).toBe('rl_14d9c8dee5a14670');
    expect(parsed.value.payloadFingerprint).toBe(
      '14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64',
    );
  });

  test('payment submission status parses sponsor and amount', () => {
    const parsed = parseSubmissionStatus(MERCHANT_PAYMENT);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.value.txStatus).toBe('finalized');
    expect(parsed.value.outcome).toBe('success');
    expect(parsed.value.amountMicroCcd).toBe('1000000');
    expect(parsed.value.sender).toBe(PAYER);
    expect(parsed.value.sponsor).toBe(EVIDENCE_FACILITATOR);
    expect(parsed.value.sponsorCostMicroCcd).toBe('5375053');
    expect(parsed.value.to).toBe(EVIDENCE_OWNER);
    expect(parsed.value.payloadPassportId).toBe(null);
  });

  test('submission status without a status fails', () => {
    expect(parseSubmissionStatus({ outcome: 'success' }).ok).toBe(false);
  });

  test('metadata event decodes role and fingerprint payloads', () => {
    expect(
      decodeMetadataEvent(metadataRawHex('rootline-role', 'Research')),
    ).toEqual({ key: 'rootline-role', value: 'Research' });
    expect(
      decodeMetadataEvent(
        metadataRawHex(
          'rootline-passport-fingerprint',
          '913459a0e719fcfb3daaeaea48540b80f77fd7c613f4655ebeaa9c400eaffffc',
        ),
      ),
    ).toEqual({
      key: 'rootline-passport-fingerprint',
      value: '913459a0e719fcfb3daaeaea48540b80f77fd7c613f4655ebeaa9c400eaffffc',
    });
    expect(decodeMetadataEvent('00'.repeat(16))).toBe(null);
    expect(decodeMetadataEvent('not hex')).toBe(null);
  });

  test('metadata history takes the latest entry per key', () => {
    const history = {
      events: [
        {
          event_name: 'MetadataSet',
          tx_hash: '11'.repeat(32),
          payload: {
            raw_hex: metadataRawHex(
              'rootline-passport-fingerprint',
              '67c64bcf082f0a260c7d77f16778f1305f347091a97ac792783f900e1f577050',
            ),
          },
        },
        {
          event_name: 'MetadataSet',
          tx_hash: '22'.repeat(32),
          payload: { raw_hex: metadataRawHex('rootline-role', 'procurement') },
        },
        {
          event_name: 'Registered',
          tx_hash: '33'.repeat(32),
          payload: { raw_hex: '00' },
        },
        {
          event_name: 'MetadataSet',
          tx_hash: '44'.repeat(32),
          payload: {
            raw_hex: metadataRawHex(
              'rootline-passport-fingerprint',
              '14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64',
            ),
          },
        },
      ],
    };
    expect(metadataFromHistory(history)).toEqual({
      role: 'procurement',
      roleTx: '22'.repeat(32),
      fingerprint: '14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64',
      fingerprintTx: '44'.repeat(32),
    });
    expect(metadataFromHistory({ events: [] })).toEqual({
      role: null,
      roleTx: null,
      fingerprint: null,
      fingerprintTx: null,
    });
  });

  test('badge issue message restates without the em dash', () => {
    expect(
      plainIssueMessage('no agent_uri set on chain — the agent has no card to check'),
    ).toBe('no agent_uri set on chain. The agent has no card to check');
    expect(plainIssueMessage('already plain')).toBe('already plain');
  });
});

describe('evidence rendering', () => {
  test('live agent card shows all four checks LIVE with real values', () => {
    const html = evidenceAgentCardHtml(liveResult1703());
    expect(html).toContain('Procurement agent');
    expect(html).toContain('Token 1703');
    expect(html).toContain(EVIDENCE_OWNER);
    expect(html).toContain('None set on chain');
    expect(html).toContain('Badge valid');
    expect(html).toContain('false');
    expect(html).toContain('no agent_uri set on chain');
    expect(html).toContain('The agent has no card to check');
    expect(html).toContain('No Agent Card is claimed for this agent until a card URI is set on chain.');
    expect(html).toContain('finalized');
    expect(html).toContain('success');
    expect(html).toContain('Anchor payload names passport rl_14d9c8dee5a14670');
    expect(html).toContain('the fingerprint matches the metadata above');
    expect(html).toContain('Sent by the facilitator account, not the human wallet');
    expect(html.match(/>LIVE</g)?.length).toBe(4);
    expect(html).not.toContain('>FAILED<');
    expect(html).not.toContain('>Record<');
  });

  test('live agent card with a valid badge says the card is set on chain', () => {
    const result = liveResult1703();
    const cardUri = 'https://isaiah-54.github.io/rootline-/agent-cards/1703.json';
    result.badge = {
      status: 'live',
      badgeValid: true,
      agentUri: cardUri,
      owner: EVIDENCE_OWNER,
      agentStatus: 'Active',
      issues: [],
      error: null,
      checkUrl:
        'https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9X3D6timub2z8EBXhg?network=testnet',
      raw: '{\n  "badge_valid": true\n}',
    };
    const html = evidenceAgentCardHtml(result);
    expect(html).toContain('Badge valid');
    expect(html).toContain('true');
    expect(html).toContain('Agent Card set on chain at');
    expect(html).toContain(cardUri);
    expect(html).toContain('The badge is valid.');
    expect(html).toContain('Badge check endpoint');
    expect(html).toContain(
      'https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9X3D6timub2z8EBXhg?network=testnet',
    );
    expect(html).toContain('Raw badge check response');
    expect(html).toContain('&quot;badge_valid&quot;: true');
    expect(html).not.toContain('No Agent Card is claimed');
  });

  test('live agent card links every transaction in the CCDScan query format', () => {
    const html = evidenceAgentCardHtml(liveResult1703());
    for (const tx of [
      'b5fdc6b706a33948dc3c82eca14e681adfe661d29797fc099f82362a4c039695',
      '52edf1c44882656b7f8b475313eec4f6dd936468c364533ea6765aa8c427194d',
      'c1fe24af3c847d0e95769d6b921306f227cd54872ac61e8dfcc5f3e1fe818ab1',
      'e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67',
    ]) {
      expect(html).toContain(`${CCDSCAN_TX}${tx}`);
    }
    expect(html).not.toContain('/transactions/');
    expect(html).not.toContain('/transaction/');
  });

  test('record metadata shows the on chain record values, never LIVE', () => {
    const result = liveResult1703();
    result.metadata = {
      status: 'record',
      role: 'procurement',
      fingerprint: result.record.fingerprint,
      roleTx: result.record.roleTx,
      fingerprintTx: result.record.fingerprintTx,
      mismatch: false,
      error: 'Failed to fetch',
    };
    const html = evidenceAgentCardHtml(result);
    expect(html).toContain('>Record<');
    expect(html).toContain('These values are from the on chain record, not a live fetch.');
    expect(html).toContain('Failed to fetch');
    expect(html).toContain('14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64');
    expect(html.match(/>LIVE</g)?.length).toBe(3);
  });

  test('failed registry shows the reason and no invented owner', () => {
    const result = liveResult1703();
    result.registry = {
      status: 'failed',
      owner: null,
      agentStatus: null,
      agentUri: null,
      registeredAt: null,
      error: 'Failed to fetch',
    };
    const html = evidenceAgentCardHtml(result);
    expect(html).toContain('>FAILED<');
    expect(html).toContain('The registry entry could not be read live: Failed to fetch');
    expect(html).not.toContain('Registered</span>');
  });

  test('mismatched live metadata fails with both fingerprints shown', () => {
    const result = liveResult1703();
    result.metadata = {
      status: 'failed',
      role: 'procurement',
      fingerprint: '00'.repeat(32),
      roleTx: result.record.roleTx,
      fingerprintTx: result.record.fingerprintTx,
      mismatch: true,
      error: 'The live metadata does not match the on chain record.',
    };
    const html = evidenceAgentCardHtml(result);
    expect(html).toContain('>FAILED<');
    expect(html).toContain('The live metadata does not match the on chain record');
    expect(html).toContain('00'.repeat(32));
    expect(html).toContain(result.record.fingerprint);
  });

  test('child card names its parent token', () => {
    const result = liveResult1703();
    result.record = EVIDENCE_AGENTS[3]!;
    const html = evidenceAgentCardHtml(result);
    expect(html).toContain('Child of token 1703');
  });

  test('payment cards show the settled payment with sponsor gas', () => {
    const merchant = evidencePaymentCardHtml(livePayment('merchant'));
    expect(merchant).toContain('Live merchant payment');
    expect(merchant).toContain('>LIVE<');
    expect(merchant).toContain('1 CCD');
    expect(merchant).toContain('finalized');
    expect(merchant).toContain('success');
    expect(merchant).toContain(PAYER);
    expect(merchant).toContain(EVIDENCE_FACILITATOR);
    expect(merchant).toContain('5.38 CCD');
    expect(merchant).toContain(`${CCDSCAN_TX}${MERCHANT_PAYMENT_TX}`);
    const x402 = evidencePaymentCardHtml(livePayment('x402'));
    expect(x402).toContain('x402 settlement');
    expect(x402).toContain(`${CCDSCAN_TX}${X402_SETTLE_TX}`);
  });

  test('failed payment shows the reason and the transaction link', () => {
    const payment = livePayment('merchant');
    payment.status = 'failed';
    payment.error = 'Failed to fetch';
    const html = evidencePaymentCardHtml(payment);
    expect(html).toContain('>FAILED<');
    expect(html).toContain('The payment transaction could not be read live: Failed to fetch');
    expect(html).toContain(`${CCDSCAN_TX}${MERCHANT_PAYMENT_TX}`);
    expect(html).not.toContain('finalized');
  });

  test('summary counts live, failed and record checks over 18 checks', () => {
    const allLive = evidenceSummaryHtml(
      [liveResult1703(), liveResult1703(), liveResult1703(), liveResult1703()],
      [livePayment('merchant'), livePayment('x402')],
      '2026-12-04T23:00:00.000Z',
    );
    expect(allLive).toContain('18 of 18 checks read live, 0 failed, 0 shown from the on chain record.');
    const mixed = liveResult1703();
    mixed.registry = {
      status: 'failed',
      owner: null,
      agentStatus: null,
      agentUri: null,
      registeredAt: null,
      error: 'Failed to fetch',
    };
    mixed.metadata = { ...mixed.metadata, status: 'record', error: 'Failed to fetch' };
    const summary = evidenceSummaryHtml(
      [mixed, liveResult1703(), liveResult1703(), liveResult1703()],
      [livePayment('merchant'), livePayment('x402')],
      '2026-12-04T23:00:00.000Z',
    );
    expect(summary).toContain('16 of 18 checks read live, 1 failed, 1 shown from the on chain record.');
  });

  test('rendered evidence copy has no hyphens or dashes', () => {
    const html =
      evidenceSummaryHtml(
        [liveResult1703(), liveResult1703(), liveResult1703(), liveResult1703()],
        [livePayment('merchant'), livePayment('x402')],
        '2026-12-04T23:00:00.000Z',
        liveContractWallet(),
      ) +
      EVIDENCE_AGENTS.map((record) => {
        const result = liveResult1703();
        result.record = record;
        return evidenceAgentCardHtml(result);
      }).join('') +
      evidencePaymentCardHtml(livePayment('merchant')) +
      evidencePaymentCardHtml(livePayment('x402')) +
      evidenceContractWalletHtml(liveContractWallet());
    const text = visibleText(html);
    expect(text).not.toContain('-');
    expect(text).not.toContain('–');
    expect(text).not.toContain('—');
    expect(text).not.toContain('on-chain');
  });
});

describe('evidence contract wallet', () => {
  test('live contract wallet shows the proof state with a LIVE badge', () => {
    const html = evidenceContractWalletHtml(liveContractWallet());
    expect(html).toContain('>LIVE<');
    expect(html).toContain('19 of 19 tests passed on chain on 6 Dec 2026');
    expect(html).toContain('13266, 0');
    expect(html).toContain('Token 1825');
    expect(html).toContain('10 CCD');
    expect(html).toContain('0 CCD');
    expect(html).toContain('true');
    expect(html).toContain('3 CCD');
    expect(html).toContain('merchant purchase settled through the contract wallet');
    expect(html).toContain('REVOKED_ANCESTOR');
    expect(html).toContain('No funds moved on either denied attempt');
    expect(html).toContain('Deploy transaction');
    expect(html).toContain(CONTRACT_WALLET_VERIFIER_PUBLIC_KEY.slice(0, 16));
  });

  test('failed contract wallet shows FAILED with the reason and the expected state', () => {
    const failed = liveContractWallet();
    failed.status = 'failed';
    failed.error = 'Failed to fetch';
    const html = evidenceContractWalletHtml(failed);
    expect(html).toContain('>FAILED<');
    expect(html).toContain('The contract state could not be read live, or it does not match the recorded proof state: Failed to fetch');
    expect(html).toContain('Expected from the proof on 6 Dec 2026, the merchant purchase and the revocation demonstration on 7 Dec 2026');
    expect(html).toContain('budget 10 CCD, spent 10 CCD, 0 CCD left, revoked, balance 3 CCD');
    expect(html).not.toContain('19 of 19 tests passed on chain on 6 Dec 2026. The contract holds the funds');
  });

  test('summary counts the contract wallet check, 19 of 19 when all live', () => {
    const summary = evidenceSummaryHtml(
      [liveResult1703(), liveResult1703(), liveResult1703(), liveResult1703()],
      [livePayment('merchant'), livePayment('x402')],
      '2026-12-06T12:00:00.000Z',
      liveContractWallet(),
    );
    expect(summary).toContain('19 of 19 checks read live, 0 failed, 0 shown from the on chain record.');
    const failed = liveContractWallet();
    failed.status = 'failed';
    failed.error = 'Failed to fetch';
    const failedSummary = evidenceSummaryHtml(
      [liveResult1703(), liveResult1703(), liveResult1703(), liveResult1703()],
      [livePayment('merchant'), livePayment('x402')],
      '2026-12-06T12:00:00.000Z',
      failed,
    );
    expect(failedSummary).toContain('18 of 19 checks read live, 1 failed, 0 shown from the on chain record.');
    const withIdentity = evidenceSummaryHtml(
      [liveResult1703(), liveResult1703(), liveResult1703(), liveResult1703()],
      [livePayment('merchant'), livePayment('x402')],
      '2026-12-07T12:00:00.000Z',
      liveContractWallet(),
      { ok: true, value: {} as never },
    );
    expect(withIdentity).toContain('20 of 20 checks read live, 0 failed, 0 shown from the on chain record.');
    const identityFailed = evidenceSummaryHtml(
      [liveResult1703(), liveResult1703(), liveResult1703(), liveResult1703()],
      [livePayment('merchant'), livePayment('x402')],
      '2026-12-07T12:00:00.000Z',
      liveContractWallet(),
      { ok: false, error: 'unreadable' },
    );
    expect(identityFailed).toContain('19 of 20 checks read live, 1 failed, 0 shown from the on chain record.');
  });

  test('expected proof state matches the live contract record', () => {
    expect(CONTRACT_WALLET_INDEX).toBe(13266);
    expect(CONTRACT_WALLET_SUBINDEX).toBe(0);
    expect(CONTRACT_WALLET_TEST_AGENT_TOKEN_ID).toBe('1825');
    expect(CONTRACT_WALLET_EXPECTED).toEqual({
      paused: false,
      // 5 CCD after the 6 Dec proof, 4 CCD after the 7 Dec purchase,
      // 3 CCD after the 7 Dec revocation demonstration child purchase.
      balanceCcd: '3',
      totalCcd: '10',
      spentCcd: '10',
      remainingCcd: '0',
      revoked: true,
    });
  });

  test('contract wallet copy has no hyphens or dashes', () => {
    const failed = liveContractWallet();
    failed.status = 'failed';
    failed.error = 'Failed to fetch';
    for (const html of [evidenceContractWalletHtml(liveContractWallet()), evidenceContractWalletHtml(failed)]) {
      const text = visibleText(html);
      expect(text).not.toContain('-');
      expect(text).not.toContain('–');
      expect(text).not.toContain('—');
    }
  });
});

describe('evidence card note', () => {
  function noteResult(tokenId: number, badgeValid: boolean | null): EvidenceAgentResult {
    const record = EVIDENCE_AGENTS.find((a) => a.tokenId === tokenId)!;
    const result = liveResult1703();
    result.record = record;
    result.badge =
      badgeValid === null
        ? {
            status: 'failed',
            badgeValid: null,
            agentUri: null,
            owner: null,
            agentStatus: null,
            issues: [],
            error: 'Failed to fetch',
            checkUrl: null,
            raw: null,
          }
        : {
            status: 'live',
            badgeValid,
            agentUri: badgeValid
              ? `https://isaiah-54.github.io/rootline-/agent-cards/${tokenId}.json`
              : null,
            owner: EVIDENCE_OWNER,
            agentStatus: 'Active',
            issues: [],
            error: null,
            checkUrl: null,
            raw: null,
          };
    return result;
  }

  test('all four badges valid says the cards are set', () => {
    const html = evidenceCardNoteHtml([1703, 1704, 1705, 1754].map((id) => noteResult(id, true)));
    expect(html).toContain('Agent Cards are set.');
    expect(html).toContain('badge valid true');
    expect(html).toContain('It proves no identity');
    expect(html).not.toContain('verified human');
    expect(html).not.toContain('are not set');
    expect(html).not.toContain('badge valid false');
  });

  test('no badge valid says the cards are not set', () => {
    const html = evidenceCardNoteHtml([1703, 1704, 1705, 1754].map((id) => noteResult(id, false)));
    expect(html).toContain('Agent Cards are not set.');
    expect(html).toContain('badge valid false');
    expect(html).toContain('Setting a card needs an owner setAgentURI call');
    expect(html).not.toContain('badge valid true');
  });

  test('mixed state names the set tokens and the unset tokens', () => {
    const html = evidenceCardNoteHtml([
      noteResult(1703, true),
      noteResult(1704, true),
      noteResult(1705, false),
      noteResult(1754, false),
    ]);
    expect(html).toContain('Agent Cards are set for tokens 1703, 1704.');
    expect(html).toContain('Agent Cards are not set for tokens 1705, 1754');
    expect(html).toContain('badge valid true');
    expect(html).toContain('badge valid false');
  });

  test('an unread badge check claims no badge state for that agent', () => {
    const html = evidenceCardNoteHtml([
      noteResult(1703, true),
      noteResult(1704, true),
      noteResult(1705, true),
      noteResult(1754, null),
    ]);
    expect(html).toContain('Agent Cards are set.');
    expect(html).toContain('could not be read live for tokens 1754');
    expect(html).toContain('claims no badge state for those agents');
  });

  test('no badge read live claims no badge state at all', () => {
    const html = evidenceCardNoteHtml([1703, 1704, 1705, 1754].map((id) => noteResult(id, null)));
    expect(html).toContain('claims no badge state for any agent');
    expect(html).not.toContain('badge valid true');
    expect(html).not.toContain('badge valid false');
  });

  test('card note copy has no hyphens or dashes', () => {
    const variants = [
      [1703, 1704, 1705, 1754].map((id) => noteResult(id, true)),
      [1703, 1704, 1705, 1754].map((id) => noteResult(id, false)),
      [noteResult(1703, true), noteResult(1704, false), noteResult(1705, null), noteResult(1754, true)],
    ];
    for (const variant of variants) {
      const text = visibleText(evidenceCardNoteHtml(variant));
      expect(text).not.toContain('-');
      expect(text).not.toContain('–');
      expect(text).not.toContain('—');
    }
  });
});

describe('evidence page partials', () => {
  test('evidence partial has the summary, agents, payments and recheck button', () => {
    const partial = readFileSync(join(ROOT, 'src/frontend/pages/evidence.html'), 'utf8');
    expect(partial).toContain('id="evidenceSummary"');
    expect(partial).toContain('id="evidenceAgents"');
    expect(partial).toContain('id="evidencePayments"');
    expect(partial).toContain('id="evidenceContractWallet"');
    expect(partial).toContain('id="evidenceRecheckBtn"');
    expect(partial).toContain('Every check on this page reads Concordium testnet live');
    expect(partial).toContain('id="evidenceCardNote"');
    expect(partial).toContain('Anchors were sent by the facilitator');
    expect(partial).toContain('Metadata and anchor are different proofs');
  });

  test('dashboard partial links the evidence page', () => {
    const partial = readFileSync(join(ROOT, 'src/frontend/pages/dashboard.html'), 'utf8');
    expect(partial).toContain('href="./evidence.html"');
    expect(partial).toContain('Judges evidence');
  });

  test('dashboard partial has the start here path and the merchant line in the lede', () => {
    const partial = readFileSync(join(ROOT, 'src/frontend/pages/dashboard.html'), 'utf8');
    const flat = partial.replace(/\s+/g, ' ');
    expect(partial).toContain('Start here');
    expect(partial).toContain('href="./flow.html"');
    expect(partial).toContain('href="./rogue-test.html"');
    expect(partial).toContain('href="./index.html#contract-wallet"');
    expect(partial).toContain('id="contract-wallet"');
    expect(flat).toContain('A human owns a registered agent on Concordium.');
    expect(flat).toContain('Any merchant or service sends an agent and an action to the public verifier, and the verifier answers allow or deny with the reason.');
  });

  test('dashboard partial names four agents with the badge valid and no mock section', () => {
    const partial = readFileSync(join(ROOT, 'src/frontend/pages/dashboard.html'), 'utf8');
    expect(partial).toContain('the four agents are registered');
    expect(partial).toContain('badge valid true for each');
    expect(partial).toContain('All four agents are anchored on chain');
    expect(partial).toContain('research child (token 1754)');
    expect(partial).toContain('What is live');
    expect(partial).not.toContain('What is live and what is mock');
    expect(partial).not.toContain('Mock in this browser');
    expect(partial).not.toContain('three demo agents');
    expect(partial).not.toContain('All three agents');
  });

  test('frontend footer names four agents with the badge valid and the public passports live chain', () => {
    const footer = readFileSync(join(ROOT, 'scripts/build-frontend-pages.ts'), 'utf8');
    expect(footer).toContain('the four agents are registered');
    expect(footer).toContain('badge valid true for all four');
    expect(footer).toContain('the public passports published on this site with each fingerprint verified against the chain just now');
    expect(footer).toContain('issuing a real child needs the parent agent private key, which is never published');
    expect(footer).not.toContain('three demo agents');
    expect(footer).not.toContain('runs on a demo chain built in this browser');
    expect(footer).not.toContain('its pages run the demo chain');
  });

  test('evidence and dashboard partial copy has no hyphens or dashes', () => {
    for (const file of ['evidence.html', 'dashboard.html']) {
      const partial = readFileSync(join(ROOT, 'src/frontend/pages', file), 'utf8');
      const text = visibleText(partial);
      expect(text, file).not.toContain('-');
      expect(text, file).not.toContain('–');
      expect(text, file).not.toContain('—');
    }
  });
});
