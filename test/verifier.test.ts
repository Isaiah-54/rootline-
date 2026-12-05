/**
 * Verifier tests (MCP tools + REST mirror). No live chain, no network:
 * the RegistryClient is a plain in-memory mock and the passports are
 * built locally with tweetnacl + the canonical fingerprint helpers.
 *
 * Passport issuance convention used here (and in src/passport/issue.ts):
 * the fingerprint and the signature are both taken over the canonical
 * body with passportId omitted, because passportId derives from the
 * fingerprint (ARCHITECTURE.md sections 3.3 and 4.1). The passportId is
 * then set to "rl_" + fingerprint[0:16].
 */
import express from 'express';
import nacl from 'tweetnacl';
import { describe, test, expect } from 'vitest';
import type { AddressInfo } from 'node:net';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import type { Server } from 'node:http';
import {
  canonicalBytes,
  fingerprint as computeFingerprint,
  passportId as computePassportId,
} from '../src/passport/canonical.js';
import type {
  Passport,
  Permission,
  RevocationRecord,
  TokenAddress,
} from '../src/passport/types.js';
import type { RegistryClient } from '../src/registry/client.js';
import {
  createVerifierServer,
  MCP_FACILITATOR_ADDRESS,
  type PassportSource,
  type VerifierDeps,
} from '../src/verifier/mcp.js';
import { signRevocationAuthorization } from '../src/verifier/revoke-auth.js';
import { registerVerifierRoutes } from '../src/verifier/rest.js';

const REGISTRY = { index: 12802, subindex: 0 };
const ROOT_PRINCIPAL = '3RootPrincipalTestAddress00000000000000000000000001';
const PROCUREMENT: TokenAddress = { registryContract: REGISTRY, tokenId: '0100000000000000' };
const RESEARCH: TokenAddress = { registryContract: REGISTRY, tokenId: '0200000000000000' };
const PRICE: TokenAddress = { registryContract: REGISTRY, tokenId: '0300000000000000' };
const UNKNOWN_AGENT: TokenAddress = { registryContract: REGISTRY, tokenId: '0900000000000000' };

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');

interface Keypair {
  publicKey: string;
  secretKey: Uint8Array;
}

function makeKeypair(): Keypair {
  const kp = nacl.sign.keyPair();
  return { publicKey: hex(kp.publicKey), secretKey: kp.secretKey };
}

const human = makeKeypair();
const procurementKeys = makeKeypair();
const researchKeys = makeKeypair();
const priceKeys = makeKeypair();

interface IssueInput {
  agent: TokenAddress;
  agentPublicKey: string;
  parent: Passport | null;
  grantedBy: Passport['grantedBy'];
  permitted: Permission[];
  prohibited: Permission[];
  expiry: string;
  depth: number;
  maxDepth: number;
  constraints?: Passport['constraints'];
}

/** Issue a passport the way src/passport/issue.ts does: fingerprint and signature over the body with passportId omitted, then set the id from the fingerprint. */
function issue(input: IssueInput, signer: Keypair): Passport {
  const body = {
    version: 'rootline/1' as const,
    agent: input.agent,
    agentPublicKey: input.agentPublicKey,
    parentPassportHash: input.parent ? input.parent.fingerprint : null,
    rootPrincipal: ROOT_PRINCIPAL,
    grantedBy: input.grantedBy,
    permitted: input.permitted,
    prohibited: input.prohibited,
    expiry: input.expiry,
    issuedAt: '2026-12-03T10:00:00Z',
    depth: input.depth,
    maxDepth: input.maxDepth,
    ...(input.constraints ? { constraints: input.constraints } : {}),
  };
  const fp = computeFingerprint(body);
  const signature = hex(nacl.sign.detached(canonicalBytes(body), signer.secretKey));
  return {
    ...body,
    passportId: computePassportId(fp),
    signature: { algorithm: 'ed25519', publicKey: signer.publicKey, signature },
    fingerprint: fp,
  };
}

/** The demo chain: procurement (root) -> research -> price comparison (read only). */
function buildChain(): { root: Passport; research: Passport; price: Passport } {
  const root = issue(
    {
      agent: PROCUREMENT,
      agentPublicKey: procurementKeys.publicKey,
      parent: null,
      grantedBy: { kind: 'human', account: ROOT_PRINCIPAL },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'MAKE_PURCHASE', 'CREATE_SUBAGENTS'],
      prohibited: [],
      expiry: '2027-12-09T23:59:00Z',
      depth: 0,
      maxDepth: 3,
      constraints: { maxSpendCcd: 10 },
    },
    human,
  );
  const research = issue(
    {
      agent: RESEARCH,
      agentPublicKey: researchKeys.publicKey,
      parent: root,
      grantedBy: { kind: 'agent', tokenId: PROCUREMENT.tokenId },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'CREATE_SUBAGENTS'],
      prohibited: ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
      expiry: '2027-06-09T23:59:00Z',
      depth: 1,
      maxDepth: 2,
      constraints: { maxSpendCcd: 5 },
    },
    procurementKeys,
  );
  const price = issue(
    {
      agent: PRICE,
      agentPublicKey: priceKeys.publicKey,
      parent: research,
      grantedBy: { kind: 'agent', tokenId: RESEARCH.tokenId },
      permitted: ['READ_DATA', 'QUERY_PRICE_API'],
      prohibited: ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
      expiry: '2027-03-09T23:59:00Z',
      depth: 2,
      maxDepth: 1,
      constraints: { maxSpendCcd: 0 },
    },
    researchKeys,
  );
  return { root, research, price };
}

interface MockSetup {
  deps: VerifierDeps;
  revocations: Map<string, RevocationRecord>;
  anchorRevocationCalls: RevocationRecord[];
}

function buildMockDeps(
  rootOwner: string = ROOT_PRINCIPAL,
  badgeFor: (token: TokenAddress) => { badge: string; status: 'valid' | 'invalid' | 'none'; issues: string[] } = (token) => ({
    badge: `JyP9TestBadge${token.tokenId.slice(0, 6)}`,
    status: 'valid',
    issues: [],
  }),
): MockSetup {
  const { root, research, price } = buildChain();
  const byFingerprint = new Map([root, research, price].map((p) => [p.fingerprint, p]));
  const passports: PassportSource = {
    get: (fingerprint) => byFingerprint.get(fingerprint),
    all: () => [root, research, price],
  };
  const anchors = new Set(byFingerprint.keys());
  const revocations = new Map<string, RevocationRecord>();
  const anchorRevocationCalls: RevocationRecord[] = [];
  const client = {
    getAgent: async (token: TokenAddress) => ({
      token,
      owner: rootOwner,
      status: 'active' as const,
    }),
    getBadgeFact: async (token: TokenAddress) => badgeFor(token),
    getAccountKeys: async (_account: string) => [human.publicKey],
    getConsensusStatus: async () => ({
      lastFinalizedBlockHeight: 51701868n,
      lastFinalizedTime: new Date(),
      lastFinalizedBlock: '635610c38aa9f2240dcfaf76deb4aa5c072c6d8749145045d136333f5f2c4db1',
    }),
    anchorPassport: async (passport: Passport) => {
      anchors.add(passport.fingerprint);
      return {
        fingerprint: passport.fingerprint,
        transactionHash: `mock_tx_anchor_${passport.fingerprint.slice(0, 8)}`,
      };
    },
    hasAnchor: async (fingerprint: string) => anchors.has(fingerprint),
    anchorRevocation: async (record: RevocationRecord) => {
      anchorRevocationCalls.push(record);
      revocations.set(record.passportFingerprint, record);
      return `mock_tx_revoke_${record.passportFingerprint.slice(0, 8)}`;
    },
    getRevocation: async (fingerprint: string) => revocations.get(fingerprint) ?? null,
  };
  return {
    deps: { client: client as unknown as RegistryClient, passports },
    revocations,
    anchorRevocationCalls,
  };
}

/**
 * Sign a revocation authorization for `fingerprint`/`reason` with a
 * keypair. Nonces are unique per call so tests never trip the replay
 * guard on each other; expiry is 5 minutes out, inside the 600s TTL.
 */
let authNonceCounter = 0;
function signAuth(
  fingerprint: string,
  reason: string,
  signer: { secretKey: Uint8Array },
  overrides: { nonce?: string; expiry?: string } = {},
) {
  authNonceCounter += 1;
  return signRevocationAuthorization(
    {
      passportFingerprint: fingerprint,
      reason,
      nonce: overrides.nonce ?? `test-nonce-${authNonceCounter}`,
      expiry: overrides.expiry ?? new Date(Date.now() + 300_000).toISOString(),
    },
    signer.secretKey,
  );
}

/** Call one MCP tool over an in-memory transport and parse its JSON text result. */
async function mcpCall(deps: VerifierDeps, name: string, args: Record<string, unknown>): Promise<any> {
  const server = createVerifierServer(deps);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'verifier-test-client', version: '0.0.0' });
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  try {
    const result = await client.callTool({ name, arguments: args });
    const text = (result.content as { type: string; text: string }[])[0]?.text ?? '';
    return JSON.parse(text);
  } finally {
    await client.close();
    await server.close();
  }
}

function startRestServer(deps: VerifierDeps): Promise<{ url: string; close: () => Promise<void> }> {
  const app = express();
  registerVerifierRoutes(app, deps);
  return new Promise((resolvePromise) => {
    const server: Server = app.listen(0, () => {
      const port = (server.address() as AddressInfo).port;
      resolvePromise({
        url: `http://127.0.0.1:${port}`,
        close: () => new Promise<void>((done) => server.close(() => done())),
      });
    });
  });
}

async function postJson(url: string, path: string, body: unknown): Promise<{ status: number; json: any }> {
  const res = await fetch(`${url}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { status: res.status, json: await res.json() };
}

describe('verify_authority (MCP)', () => {
  test('ALLOW for a legitimate read only action', async () => {
    const { deps } = buildMockDeps();
    const result = await mcpCall(deps, 'verify_authority', { agent: PRICE, action: 'READ_DATA' });
    expect(result.decision).toBe('ALLOW');
    expect(result.reason).toBe('ALLOW');
    expect(result.chain).toHaveLength(3);
    expect(result.rootPrincipal).toBe(ROOT_PRINCIPAL);
  });

  test('DENY ACTION_NOT_PERMITTED for a purchase on a read only passport', async () => {
    const { deps } = buildMockDeps();
    const result = await mcpCall(deps, 'verify_authority', { agent: PRICE, action: 'MAKE_PURCHASE' });
    expect(result.decision).toBe('DENY');
    expect(result.reason).toBe('ACTION_NOT_PERMITTED');
    expect(result.explanation).toContain('MAKE_PURCHASE');
  });

  test('DENY SPEND_LIMIT_EXCEEDED when the amount is above the leaf limit', async () => {
    const { deps } = buildMockDeps();
    const result = await mcpCall(deps, 'verify_authority', {
      agent: PRICE,
      action: 'READ_DATA',
      amountCcd: 5,
    });
    expect(result.decision).toBe('DENY');
    expect(result.reason).toBe('SPEND_LIMIT_EXCEEDED');
  });

  test('DENY UNKNOWN_AGENT for an agent with no passport', async () => {
    const { deps } = buildMockDeps();
    const result = await mcpCall(deps, 'verify_authority', { agent: UNKNOWN_AGENT, action: 'READ_DATA' });
    expect(result.decision).toBe('DENY');
    expect(result.reason).toBe('UNKNOWN_AGENT');
  });
});

describe('verify_authority CIS-8 badge enforcement (MCP)', () => {
  const invalidBadge = (token: TokenAddress) => ({
    badge: `JyP9TestBadge${token.tokenId.slice(0, 6)}`,
    status: 'invalid' as const,
    issues: ['status: agent is not Active on chain'],
  });
  const noCardBadge = (token: TokenAddress) => ({
    badge: `JyP9TestBadge${token.tokenId.slice(0, 6)}`,
    status: 'none' as const,
    issues: ['no agent_uri set on chain, the agent has no card to check'],
  });

  test('DENY BADGE_INVALID when the leaf badge fails the hosted check', async () => {
    const { deps } = buildMockDeps(ROOT_PRINCIPAL, (token) =>
      token.tokenId === PRICE.tokenId ? invalidBadge(token) : {
        badge: `JyP9TestBadge${token.tokenId.slice(0, 6)}`,
        status: 'valid' as const,
        issues: [],
      },
    );
    const result = await mcpCall(deps, 'verify_authority', { agent: PRICE, action: 'READ_DATA' });
    expect(result.decision).toBe('DENY');
    expect(result.reason).toBe('BADGE_INVALID');
    expect(result.explanation).toContain('agent is not Active on chain');
  });

  test('DENY BADGE_INVALID when a parent badge fails, on the parent hop', async () => {
    const { deps } = buildMockDeps(ROOT_PRINCIPAL, (token) =>
      token.tokenId === RESEARCH.tokenId ? invalidBadge(token) : {
        badge: `JyP9TestBadge${token.tokenId.slice(0, 6)}`,
        status: 'valid' as const,
        issues: [],
      },
    );
    const result = await mcpCall(deps, 'verify_authority', { agent: PRICE, action: 'READ_DATA' });
    expect(result.decision).toBe('DENY');
    expect(result.reason).toBe('BADGE_INVALID');
  });

  test('ALLOW when every hop has no card (badge none)', async () => {
    const { deps } = buildMockDeps(ROOT_PRINCIPAL, noCardBadge);
    const result = await mcpCall(deps, 'verify_authority', { agent: PRICE, action: 'READ_DATA' });
    expect(result.decision).toBe('ALLOW');
    expect(result.reason).toBe('ALLOW');
  });

  test('a revoked ancestor still denies REVOKED_ANCESTOR, not BADGE_INVALID', async () => {
    // The badge step runs after revocation in the per-passport loop,
    // so the revocation proof keeps its reason when both apply: the
    // parent hop is revoked AND has no card.
    const { deps, revocations } = buildMockDeps(ROOT_PRINCIPAL, noCardBadge);
    const { root } = buildChain();
    revocations.set(root.fingerprint, {
      type: 'rootline/revoke/1',
      passportFingerprint: root.fingerprint,
      revokedBy: ROOT_PRINCIPAL,
      revokedAt: '2026-12-05T10:00:00Z',
      reason: 'test revocation',
    });
    const result = await mcpCall(deps, 'verify_authority', { agent: PRICE, action: 'READ_DATA' });
    expect(result.decision).toBe('DENY');
    expect(result.reason).toBe('REVOKED_ANCESTOR');
  });
});

describe('verify_authority anchor and revocation sender scan (MCP)', () => {
  /**
   * A client that only answers when the caller names a sender, and
   * only for the facilitator: the real RegistryClient behaves this
   * way (a call with no sender scans nothing). Before the sender
   * scan fix, verify_authority called hasAnchor and getRevocation
   * with no sender, so it denied every chain for a missing anchor
   * and never saw a revocation.
   */
  function buildSenderAwareDeps(revokedRoot: boolean): VerifierDeps {
    const { root, research, price } = buildChain();
    const byFingerprint = new Map([root, research, price].map((p) => [p.fingerprint, p]));
    const passports: PassportSource = {
      get: (fingerprint) => byFingerprint.get(fingerprint),
      all: () => [root, research, price],
    };
    const client = {
      getAgent: async (token: TokenAddress) => ({
        token,
        owner: ROOT_PRINCIPAL,
        status: 'active' as const,
      }),
      getBadgeFact: async (token: TokenAddress) => ({
        badge: `JyP9TestBadge${token.tokenId.slice(0, 6)}`,
        status: 'valid' as const,
        issues: [] as string[],
      }),
      getAccountKeys: async (_account: string) => [human.publicKey],
      getConsensusStatus: async () => ({
        lastFinalizedBlockHeight: 51701868n,
        lastFinalizedTime: new Date(),
        lastFinalizedBlock: '635610c38aa9f2240dcfaf76deb4aa5c072c6d8749145045d136333f5f2c4db1',
      }),
      hasAnchor: async (_fingerprint: string, sender?: string) =>
        sender === MCP_FACILITATOR_ADDRESS,
      getRevocation: async (fingerprint: string, sender?: string) => {
        if (
          revokedRoot &&
          fingerprint === root.fingerprint &&
          sender === MCP_FACILITATOR_ADDRESS
        ) {
          return { revokedBy: ROOT_PRINCIPAL, revokedAt: '2026-12-05T10:00:00Z' };
        }
        return null;
      },
    };
    return { client: client as unknown as RegistryClient, passports };
  }

  test('ALLOW when the anchor is found only through the facilitator sender', async () => {
    const deps = buildSenderAwareDeps(false);
    const result = await mcpCall(deps, 'verify_authority', { agent: PRICE, action: 'READ_DATA' });
    expect(result.decision).toBe('ALLOW');
    expect(result.reason).toBe('ALLOW');
  });

  test('DENY REVOKED_ANCESTOR when the revocation is found only through the facilitator sender', async () => {
    const deps = buildSenderAwareDeps(true);
    const result = await mcpCall(deps, 'verify_authority', { agent: PRICE, action: 'READ_DATA' });
    expect(result.decision).toBe('DENY');
    expect(result.reason).toBe('REVOKED_ANCESTOR');
  });
});

describe('trace_authority (MCP)', () => {
  test('every hop names what narrowed against its parent', async () => {
    const { deps } = buildMockDeps();
    const result = await mcpCall(deps, 'trace_authority', { agent: PRICE });
    expect(result.rootPrincipal).toBe(ROOT_PRINCIPAL);
    expect(result.chain).toHaveLength(3);
    const [priceHop, researchHop, rootHop] = result.chain;
    expect(priceHop.fingerprint).toBeDefined();
    expect(priceHop.status).toBe('valid');
    expect(priceHop.narrowed).toContain('removed permission SEARCH_WEB');
    expect(priceHop.narrowed).toContain('removed permission CREATE_SUBAGENTS');
    expect(priceHop.narrowed).toContain('maxSpend lowered to 0 CCD');
    expect(priceHop.narrowed.join(' ')).toContain('expiry shortened');
    expect(researchHop.narrowed).toContain('removed permission MAKE_PURCHASE');
    expect(rootHop.narrowed).toEqual([]);
  });
});

describe('check_attenuation (MCP)', () => {
  test('refuses a delegation that grants MAKE_PURCHASE the parent lacks', async () => {
    const { deps } = buildMockDeps();
    const { research, price } = buildChain();
    const escalated = issue(
      {
        agent: PRICE,
        agentPublicKey: priceKeys.publicKey,
        parent: research,
        grantedBy: { kind: 'agent', tokenId: RESEARCH.tokenId },
        permitted: ['READ_DATA', 'QUERY_PRICE_API', 'MAKE_PURCHASE'],
        prohibited: ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
        expiry: '2027-03-09T23:59:00Z',
        depth: 2,
        maxDepth: 1,
        constraints: { maxSpendCcd: 0 },
      },
      researchKeys,
    );
    expect(escalated.fingerprint).not.toBe(price.fingerprint);
    const result = await mcpCall(deps, 'check_attenuation', {
      parentPassport: research,
      childPassport: escalated,
    });
    expect(result.pass).toBe(false);
    expect(result.reason).toBe('PERMISSION_EXCEEDS_PARENT');
    expect(result.detail).toContain('MAKE_PURCHASE');
  });

  test('passes the real research to price delegation', async () => {
    const { deps } = buildMockDeps();
    const { research, price } = buildChain();
    const result = await mcpCall(deps, 'check_attenuation', {
      parentPassport: research,
      childPassport: price,
    });
    expect(result.pass).toBe(true);
  });
});

describe('revoke_delegation (MCP)', () => {
  test('refuses a revoker who is neither the granter nor the root principal', async () => {
    const { deps, anchorRevocationCalls } = buildMockDeps();
    const { research } = buildChain();
    const stranger = nacl.sign.keyPair();
    // Even a properly signed authorization from a stranger fails: the
    // revoker is not the granter or the root principal.
    const result = await mcpCall(deps, 'revoke_delegation', {
      passportFingerprint: research.fingerprint,
      reason: 'rogue subagent',
      revoker: '3SomebodyElse00000000000000000000000000000001',
      authorization: signAuth(research.fingerprint, 'rogue subagent', stranger),
    });
    expect(result.error).toBe('NOT_AUTHORISED');
    expect(anchorRevocationCalls).toHaveLength(0);
  });

  test('revokes on the root principal and lists the affected descendants', async () => {
    const { deps, anchorRevocationCalls } = buildMockDeps();
    const { research, price } = buildChain();
    const result = await mcpCall(deps, 'revoke_delegation', {
      passportFingerprint: research.fingerprint,
      reason: 'rogue subagent',
      revoker: ROOT_PRINCIPAL,
      authorization: signAuth(research.fingerprint, 'rogue subagent', human),
    });
    expect(result.transactionHash).toMatch(/^mock_tx_revoke_/);
    expect(anchorRevocationCalls).toHaveLength(1);
    expect(anchorRevocationCalls[0]?.passportFingerprint).toBe(research.fingerprint);
    const affected = result.affectedDescendants as { agentTokenId: string; reason: string }[];
    expect(affected.map((d) => d.agentTokenId)).toContain(price.agent.tokenId);
    expect(affected.every((d) => d.reason === 'REVOKED_ANCESTOR')).toBe(true);
  });

  test('a delegated granter may revoke the passport it granted', async () => {
    const { deps } = buildMockDeps();
    const { price } = buildChain();
    const result = await mcpCall(deps, 'revoke_delegation', {
      passportFingerprint: price.fingerprint,
      reason: 'no longer needed',
      revoker: RESEARCH.tokenId,
      authorization: signAuth(price.fingerprint, 'no longer needed', researchKeys),
    });
    expect(result.transactionHash).toMatch(/^mock_tx_revoke_/);
    expect(result.affectedDescendants).toEqual([]);
  });

  test('refuses a revocation whose authorization is signed by the wrong key', async () => {
    const { deps, anchorRevocationCalls } = buildMockDeps();
    const { research } = buildChain();
    const stranger = nacl.sign.keyPair();
    // Claims the root principal, signs with a stranger key: the key is
    // not on the root principal account, so the proof fails.
    const result = await mcpCall(deps, 'revoke_delegation', {
      passportFingerprint: research.fingerprint,
      reason: 'rogue subagent',
      revoker: ROOT_PRINCIPAL,
      authorization: signAuth(research.fingerprint, 'rogue subagent', stranger),
    });
    expect(result.error).toBe('INVALID_AUTHORIZATION');
    expect(anchorRevocationCalls).toHaveLength(0);
  });

  test('refuses a revocation whose authorization was signed for a different reason', async () => {
    const { deps, anchorRevocationCalls } = buildMockDeps();
    const { research } = buildChain();
    // Signed for 'typo fix', presented with reason 'rogue subagent':
    // the signature is bound to the reason, so it does not verify.
    const result = await mcpCall(deps, 'revoke_delegation', {
      passportFingerprint: research.fingerprint,
      reason: 'rogue subagent',
      revoker: ROOT_PRINCIPAL,
      authorization: signAuth(research.fingerprint, 'typo fix', human),
    });
    expect(result.error).toBe('INVALID_AUTHORIZATION');
    expect(anchorRevocationCalls).toHaveLength(0);
  });

  test('refuses a revocation whose authorization has expired', async () => {
    const { deps, anchorRevocationCalls } = buildMockDeps();
    const { research } = buildChain();
    const result = await mcpCall(deps, 'revoke_delegation', {
      passportFingerprint: research.fingerprint,
      reason: 'rogue subagent',
      revoker: ROOT_PRINCIPAL,
      authorization: signAuth(research.fingerprint, 'rogue subagent', human, {
        expiry: new Date(Date.now() - 1000).toISOString(),
      }),
    });
    expect(result.error).toBe('INVALID_AUTHORIZATION');
    expect(anchorRevocationCalls).toHaveLength(0);
  });

  test('refuses a replayed authorization nonce', async () => {
    const { deps, anchorRevocationCalls } = buildMockDeps();
    const { research } = buildChain();
    const authorization = signAuth(research.fingerprint, 'rogue subagent', human, {
      nonce: 'replay-me-once',
    });
    const first = await mcpCall(deps, 'revoke_delegation', {
      passportFingerprint: research.fingerprint,
      reason: 'rogue subagent',
      revoker: ROOT_PRINCIPAL,
      authorization,
    });
    expect(first.transactionHash).toMatch(/^mock_tx_revoke_/);
    const second = await mcpCall(deps, 'revoke_delegation', {
      passportFingerprint: research.fingerprint,
      reason: 'rogue subagent',
      revoker: ROOT_PRINCIPAL,
      authorization,
    });
    expect(second.error).toBe('REPLAYED_AUTHORIZATION');
    expect(anchorRevocationCalls).toHaveLength(1);
  });

  test('a bare revoker string with no authorization is rejected, not trusted', async () => {
    const { deps, anchorRevocationCalls } = buildMockDeps();
    const { research } = buildChain();
    // The MCP schema now requires the authorization object; the call
    // either fails schema validation or returns an error — either way
    // nothing is anchored on a bare revoker claim.
    let result: { transactionHash?: string } | undefined;
    let threw = false;
    try {
      result = await mcpCall(deps, 'revoke_delegation', {
        passportFingerprint: research.fingerprint,
        reason: 'rogue subagent',
        revoker: ROOT_PRINCIPAL,
      });
    } catch {
      threw = true;
    }
    expect(threw || result?.transactionHash === undefined).toBe(true);
    expect(anchorRevocationCalls).toHaveLength(0);
  });
});

describe('verify_authority root ownership (MCP)', () => {
  test('DENY ROOT_OWNER_MISMATCH when the registry owner is not the root principal', async () => {
    const { deps } = buildMockDeps('3DifferentOwner00000000000000000000000000000001');
    const result = await mcpCall(deps, 'verify_authority', { agent: PRICE, action: 'READ_DATA' });
    expect(result.decision).toBe('DENY');
    expect(result.reason).toBe('ROOT_OWNER_MISMATCH');
    expect(result.explanation).toContain('3DifferentOwner00000000000000000000000000000001');
  });

  test('ALLOW when the registry owner is the root principal', async () => {
    const { deps } = buildMockDeps();
    const result = await mcpCall(deps, 'verify_authority', { agent: PRICE, action: 'READ_DATA' });
    expect(result.decision).toBe('ALLOW');
  });
});

describe('simulate_revocation (MCP)', () => {
  test('lists every descendant of the revoked root passport', async () => {
    const { deps } = buildMockDeps();
    const { root } = buildChain();
    const result = await mcpCall(deps, 'simulate_revocation', { passportFingerprint: root.fingerprint });
    const tokenIds = (result.affectedDescendants as { agentTokenId: string }[]).map((d) => d.agentTokenId);
    expect(tokenIds).toContain(RESEARCH.tokenId);
    expect(tokenIds).toContain(PRICE.tokenId);
  });

  test('unknown fingerprint returns an error, not a crash', async () => {
    const { deps } = buildMockDeps();
    const result = await mcpCall(deps, 'simulate_revocation', { passportFingerprint: '0'.repeat(64) });
    expect(result.error).toBe('PASSPORT_NOT_FOUND');
  });
});

describe('REST mirror', () => {
  test('returns the same verify decisions as the MCP tools', async () => {
    const { deps } = buildMockDeps();
    const { url, close } = await startRestServer(deps);
    try {
      const allowed = await postJson(url, '/verify-authority', { agent: PRICE, action: 'READ_DATA' });
      expect(allowed.status).toBe(200);
      expect(allowed.json.decision).toBe('ALLOW');

      const denied = await postJson(url, '/verify-authority', { agent: PRICE, action: 'MAKE_PURCHASE' });
      expect(denied.status).toBe(200);
      expect(denied.json.decision).toBe('DENY');
      expect(denied.json.reason).toBe('ACTION_NOT_PERMITTED');

      const traced = await postJson(url, '/trace-authority', { agent: PRICE });
      expect(traced.status).toBe(200);
      expect(traced.json.chain).toHaveLength(3);

      const { research, price } = buildChain();
      const escalated = issue(
        {
          agent: PRICE,
          agentPublicKey: priceKeys.publicKey,
          parent: research,
          grantedBy: { kind: 'agent', tokenId: RESEARCH.tokenId },
          permitted: ['READ_DATA', 'QUERY_PRICE_API', 'MAKE_PURCHASE'],
          prohibited: ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
          expiry: '2027-03-09T23:59:00Z',
          depth: 2,
          maxDepth: 1,
          constraints: { maxSpendCcd: 0 },
        },
        researchKeys,
      );
      const attenuation = await postJson(url, '/check-attenuation', {
        parentPassport: research,
        childPassport: escalated,
      });
      expect(attenuation.status).toBe(200);
      expect(attenuation.json.pass).toBe(false);
      expect(attenuation.json.reason).toBe('PERMISSION_EXCEEDS_PARENT');

      const stranger = nacl.sign.keyPair();
      const wrongRevoker = await postJson(url, '/revoke-delegation', {
        passportFingerprint: research.fingerprint,
        reason: 'rogue subagent',
        revoker: '3SomebodyElse00000000000000000000000000000001',
        authorization: signAuth(research.fingerprint, 'rogue subagent', stranger),
      });
      expect(wrongRevoker.status).toBe(403);
      expect(wrongRevoker.json.error).toBe('NOT_AUTHORISED');

      const missingAuth = await postJson(url, '/revoke-delegation', {
        passportFingerprint: research.fingerprint,
        reason: 'rogue subagent',
        revoker: ROOT_PRINCIPAL,
      });
      expect(missingAuth.status).toBe(400);
      expect(missingAuth.json.error).toBe('INVALID_INPUT');

      const simulated = await postJson(url, '/simulate-revocation', {
        passportFingerprint: research.fingerprint,
      });
      expect(simulated.status).toBe(200);
      const tokenIds = (simulated.json.affectedDescendants as { agentTokenId: string }[]).map(
        (d) => d.agentTokenId,
      );
      expect(tokenIds).toContain(PRICE.tokenId);
    } finally {
      await close();
    }
  });

  test('bad input returns 400 with no stack trace', async () => {
    const { deps } = buildMockDeps();
    const { url, close } = await startRestServer(deps);
    try {
      const bad = await postJson(url, '/verify-authority', { action: 'READ_DATA' });
      expect(bad.status).toBe(400);
      expect(bad.json.error).toBe('INVALID_INPUT');
      expect(JSON.stringify(bad.json)).not.toContain(' at ');
    } finally {
      await close();
    }
  });
});
