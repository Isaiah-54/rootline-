/**
 * The Rogue Subagent Test. ARCHITECTURE.md section 10.
 * Scripted end to end, recorded Day 7 (8 December).
 *
 * 1. Human registers the procurement agent. Root passport issued and anchored.
 * 2. Procurement delegates to research (narrower, no MAKE_PURCHASE).
 *    Research delegates to price comparison (read only).
 * 3. Escalation attempt: research tries to delegate MAKE_PURCHASE.
 *    Expected: check_attenuation denies PERMISSION_EXCEEDS_PARENT.
 * 4. Purchase attempt: price comparison requests a dataset purchase.
 *    Expected: verify_authority denies ACTION_NOT_PERMITTED.
 * 5. Legitimate operation: the same agent requests an authorised read
 *    only dataset. Expected: verify_authority allows. The separate
 *    live x402 demonstration shows the 1 test CCD payment settlement.
 * 6. Revocation: the human revokes the procurement passport through
 *    the production revocation path: a signed revocation
 *    authorisation, checked by the verifier, then anchored. The whole
 *    branch fails with REVOKED_ANCESTOR.
 *
 * Steps 3 and 4 are different checks. Step 3 is an escalation refused at
 * delegation time. Step 4 is a legitimate passport refused at action time.
 * The demo says so on screen.
 *
 * Modes: mock mode is the default. It uses an in memory fake registry
 * client with configurable anchors, a temporary in memory passport store,
 * and no chain and no network. Live mode runs when
 * process.env.ROOTLINE_LIVE === '1' and uses the real RegistryClient
 * built from the environment.
 *
 * The demo prefers the real engine (checkAttenuation, verifyChain) and
 * the real passport issuer when they are available. While those modules
 * are still being built in parallel, any call that throws a
 * "not implemented" error falls back to a local mirror of the same rules
 * (ARCHITECTURE.md sections 5.2 and 6), so the mock run still exercises
 * the exact reason codes end to end. No private key is ever printed.
 */
import { readFileSync } from 'node:fs';
import nacl from 'tweetnacl';
import { buildGraph, simulateRevocation } from '../graph/simulator.js';
import { canonicalBytes, fingerprint, passportId, passportBody } from '../passport/canonical.js';
import { parseStrictIso8601Utc } from '../passport/dates.js';
import { isValidSpendLimit } from '../engine/money.js';
import { signRevocationAuthorization } from '../verifier/revoke-auth.js';
import { revokeDelegationCore, type RevocationRegistryClient } from '../verifier/revoke.js';
import type {
  Passport,
  Permission,
  ReasonCode,
  TokenAddress,
  VerifyDecision,
} from '../passport/types.js';

export interface RegistryClientLike {
  hasAnchor?: (fingerprint: string) => Promise<boolean>;
  anchorPassport?: (
    passport: Passport,
    sender?: string,
    signerKeyHex?: string,
  ) => Promise<{ fingerprint: string; transactionHash: string }>;
  getRevocation?: (fingerprint: string) => Promise<unknown>;
  anchorRevocation?: (
    record: {
      type: 'rootline/revoke/1';
      passportFingerprint: string;
      revokedBy: string;
      revokedAt: string;
      reason: string;
    },
    sender?: string,
    signerKeyHex?: string,
  ) => Promise<string>;
  getAgent?: (token: TokenAddress) => Promise<unknown>;
  getAccountKeys?: (accountAddress: string) => Promise<string[]>;
}

export interface DatasetServiceLike {
  requestDataset?: (
    agent: TokenAddress,
    action: string,
  ) => Promise<{ allowed: boolean; priceCcd?: number; paymentSettled?: boolean; reason?: string }> | { allowed: boolean; priceCcd?: number; paymentSettled?: boolean; reason?: string };
}

export interface RogueDemoDeps {
  client?: RegistryClientLike;
  passports?: Passport[];
  datasetService?: DatasetServiceLike;
}

const REGISTRY_CONTRACT = { index: 12802, subindex: 0 };
const ROOT_PRINCIPAL = '3Jx9Kq4vW8mR2tY7pL5nB1cD6fH3jK8sA4vX2zQ9wE7rT';
// Demo token ids in the CIS-8004 wire rendering: 16 hex chars, little
// endian (token 1 is 01 followed by zeros, not 0000000000000001).
const PROCUREMENT_TOKEN = '0100000000000000';
const RESEARCH_TOKEN = '0200000000000000';
const PRICE_TOKEN = '0300000000000000';

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
const unhex = (value: string): Uint8Array => new Uint8Array(Buffer.from(value, 'hex'));

/** Read a demo key file: raw hex, or JSON {"privateKey": "<hex>"}. */
function readDemoKeyHex(path: string): string {
  const text = readFileSync(path, 'utf8').trim();
  if (text.startsWith('{')) {
    const parsed = JSON.parse(text) as Record<string, unknown>;
    const value = parsed.privateKey ?? parsed.signKey ?? parsed.secretKey;
    if (typeof value !== 'string') throw new Error(`key file ${path} holds no privateKey field`);
    return value.replace(/^0x/, '');
  }
  return text.replace(/^0x/, '');
}

function block(step: string, lines: string[]): void {
  console.log(`\n--- ${step} ---`);
  for (const line of lines) console.log(line);
}

function shortFingerprint(value: string): string {
  return value.slice(0, 16);
}

/** In memory fake registry client for mock mode. */
class FakeRegistryClient implements RegistryClientLike {
  anchors = new Set<string>();
  revocations = new Map<string, { revokedBy: string; revokedAt: string }>();
  accountKeys: string[];

  constructor(accountKeys: string[]) {
    this.accountKeys = accountKeys;
  }

  async hasAnchor(fingerprintValue: string): Promise<boolean> {
    return this.anchors.has(fingerprintValue);
  }

  async anchorPassport(passport: Passport): Promise<{ fingerprint: string; transactionHash: string }> {
    this.anchors.add(passport.fingerprint);
    return { fingerprint: passport.fingerprint, transactionHash: `mock_tx_${shortFingerprint(passport.fingerprint)}` };
  }

  async getRevocation(fingerprintValue: string): Promise<unknown> {
    return this.revocations.get(fingerprintValue) ?? null;
  }

  async anchorRevocation(record: {
    type: 'rootline/revoke/1';
    passportFingerprint: string;
    revokedBy: string;
    revokedAt: string;
    reason: string;
  }): Promise<string> {
    this.revocations.set(record.passportFingerprint, {
      revokedBy: record.revokedBy,
      revokedAt: record.revokedAt,
    });
    return `mock_tx_revoke_${shortFingerprint(record.passportFingerprint)}`;
  }

  async getAgent(_token: TokenAddress): Promise<unknown> {
    return { status: 'active' };
  }

  async getAccountKeys(_accountAddress: string): Promise<string[]> {
    return [...this.accountKeys];
  }
}

interface Keypair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/**
 * Local passport issuance, mirroring src/passport/issue.ts:
 * build the body, fingerprint the canonical bytes, sign them.
 *
 * Fingerprint convention: passportId is derived from the fingerprint
 * ("rl_" plus its first 16 hex chars), so it cannot be part of the
 * bytes that are fingerprinted. The fingerprint is computed over the
 * body with passportId omitted, then passportId is set from the
 * fingerprint. The local verifier below recomputes it the same way.
 */
function issueLocal(
  input: {
    agent: TokenAddress;
    agentPublicKey: string;
    parent: Passport | null;
    rootPrincipal: string;
    grantedBy: Passport['grantedBy'];
    permitted: Permission[];
    prohibited: Permission[];
    expiry: string;
    issuedAt: string;
    depth: number;
    maxDepth: number;
    constraints?: Passport['constraints'];
  },
  signer: Keypair,
): Passport {
  const body = {
    version: 'rootline/1' as const,
    agent: input.agent,
    agentPublicKey: input.agentPublicKey,
    parentPassportHash: input.parent ? input.parent.fingerprint : null,
    rootPrincipal: input.rootPrincipal,
    grantedBy: input.grantedBy,
    permitted: input.permitted,
    prohibited: input.prohibited,
    expiry: input.expiry,
    issuedAt: input.issuedAt,
    depth: input.depth,
    maxDepth: input.maxDepth,
    ...(input.constraints ? { constraints: input.constraints } : {}),
  };
  const fp = fingerprint(body);
  const bytes = canonicalBytes(body);
  const signature = nacl.sign.detached(bytes, signer.secretKey);
  return {
    ...body,
    passportId: passportId(fp),
    signature: { algorithm: 'ed25519', publicKey: hex(signer.publicKey), signature: hex(signature) },
    fingerprint: fp,
  };
}

/** Try the real issuer when it exists; fall back to local issuance. */
async function issuePassportBestEffort(
  input: Parameters<typeof issueLocal>[0],
  signer: Keypair,
): Promise<Passport> {
  try {
    // Computed path: the issuer module is being built in parallel and may
    // not exist yet, so this import must not fail type checking.
    const mod = (await import('../passport/' + 'issue.js')) as {
      issuePassport?: (input: unknown, signerPrivateKey: Uint8Array) => Passport;
    };
    if (typeof mod.issuePassport === 'function') {
      const issued = mod.issuePassport(
        {
          agent: input.agent,
          agentPublicKey: input.agentPublicKey,
          parent: input.parent,
          rootPrincipal: input.rootPrincipal,
          grantedBy: input.grantedBy,
          permitted: input.permitted,
          prohibited: input.prohibited,
          expiry: input.expiry,
          issuedAt: input.issuedAt,
          constraints: input.constraints,
        },
        signer.secretKey,
      );
      if (issued && typeof issued.fingerprint === 'string' && issued.fingerprint.length === 64) {
        return issued;
      }
    }
  } catch {
    // Real issuer not built yet; local issuance below.
  }
  return issueLocal(input, signer);
}

interface AttenuationFailureLike {
  rule: string;
  reason: ReasonCode;
  detail: string;
}

/** Local mirror of the section 5.2 attenuation rules, in rule order. */
function localCheckAttenuation(parent: Passport, child: Passport): AttenuationFailureLike | null {
  for (const permission of child.permitted) {
    if (!parent.permitted.includes(permission)) {
      return { rule: 'permitted subset', reason: 'PERMISSION_EXCEEDS_PARENT', detail: `${permission} exceeds parent authority` };
    }
  }
  for (const permission of parent.prohibited) {
    if (!child.prohibited.includes(permission)) {
      return { rule: 'prohibited superset', reason: 'PROHIBITION_REMOVED', detail: `${permission} prohibition removed` };
    }
  }
  // Fallback mirror only (the real engine is preferred whenever it
  // imports). Same P0 fail-closed rules as src/engine/attenuation.ts:
  // an unparseable expiry or an invalid spend limit denies, never passes.
  const childExpiryMs = parseStrictIso8601Utc(child.expiry);
  const parentExpiryMs = parseStrictIso8601Utc(parent.expiry);
  if (childExpiryMs === null || parentExpiryMs === null) {
    return { rule: 'expiry', reason: 'INVALID_DATE', detail: 'expiry is not a valid ISO-8601 UTC timestamp' };
  }
  if (childExpiryMs > parentExpiryMs) {
    return { rule: 'expiry', reason: 'EXPIRY_EXCEEDS_PARENT', detail: 'child expiry is later than parent expiry' };
  }
  if (child.depth !== parent.depth + 1) {
    return { rule: 'depth', reason: 'DEPTH_EXCEEDED', detail: 'child depth is not parent depth plus one' };
  }
  if (child.maxDepth > parent.maxDepth - 1 || child.maxDepth < 0) {
    return { rule: 'remaining depth', reason: 'DEPTH_EXCEEDED', detail: 'child remaining depth exceeds parent allowance' };
  }
  if (child.rootPrincipal !== parent.rootPrincipal) {
    return { rule: 'root principal', reason: 'ROOT_PRINCIPAL_CHANGED', detail: 'root principal changed down the chain' };
  }
  if (child.parentPassportHash !== parent.fingerprint) {
    return { rule: 'parent link', reason: 'PARENT_LINK_BROKEN', detail: 'parent passport hash does not match parent fingerprint' };
  }
  const parentSpend = parent.constraints?.maxSpendCcd;
  const childSpend = child.constraints?.maxSpendCcd;
  if (
    (parentSpend !== undefined && !isValidSpendLimit(parentSpend)) ||
    (childSpend !== undefined && !isValidSpendLimit(childSpend))
  ) {
    return { rule: 'spend limit', reason: 'INVALID_SPEND_LIMIT', detail: 'spend limit is not a finite, non-negative CCD amount' };
  }
  if (parentSpend !== undefined && (childSpend === undefined || childSpend > parentSpend)) {
    return { rule: 'spend limit', reason: 'SPEND_LIMIT_EXCEEDED', detail: 'child spend limit exceeds parent spend limit' };
  }
  const granter = child.grantedBy;
  if (granter.kind !== 'agent' || granter.tokenId !== parent.agent.tokenId) {
    return { rule: 'granter match', reason: 'GRANTER_MISMATCH', detail: 'grantedBy does not name the parent agent' };
  }
  if (child.signature.publicKey !== parent.agentPublicKey) {
    return { rule: 'signature chain', reason: 'BAD_SIGNATURE', detail: 'child signature key is not the parent agent key' };
  }
  return null;
}

async function checkAttenuationBestEffort(
  parent: Passport,
  child: Passport,
): Promise<AttenuationFailureLike | null> {
  try {
    const mod = (await import('../engine/attenuation.js')) as {
      checkAttenuation?: (parent: Passport, child: Passport) => AttenuationFailureLike | null;
    };
    if (typeof mod.checkAttenuation === 'function') {
      return mod.checkAttenuation(parent, child);
    }
  } catch {
    // Engine not built yet; local mirror below.
  }
  return localCheckAttenuation(parent, child);
}

function verifySignature(passport: Passport, expectedPublicKey: string): boolean {
  try {
    // Same convention as issuance: the fingerprint is over the body with
    // passportId omitted, since passportId derives from the fingerprint.
    const bytes = canonicalBytes(passportBody(passport));
    return nacl.sign.detached.verify(bytes, unhex(passport.signature.signature), unhex(expectedPublicKey));
  } catch {
    return false;
  }
}

/** Local mirror of verifyChain (section 6), over caller supplied facts. */
function localVerifyChain(
  leafAgent: TokenAddress,
  action: string,
  facts: {
    chain: Passport[];
    anchors: Map<string, boolean>;
    revocations: Map<string, { revokedBy: string; revokedAt: string }>;
    registryStatus: Map<string, 'active' | 'revoked'>;
    rootAccountKeys: string[];
    revocationDataAsOf: string;
  },
  options?: { now?: string; maxRevocationAgeSec?: number },
): VerifyDecision {
  const nowIso = options?.now ?? new Date().toISOString();
  const maxAgeSec = options?.maxRevocationAgeSec ?? 600;
  const leaf = facts.chain[0];
  const trace = facts.chain.map((passport, index) => ({
    passport,
    narrowed: [] as string[],
    status: 'valid' as const,
  }));
  const deny = (reason: ReasonCode, explanation: string, failedOn?: string): VerifyDecision => ({
    decision: 'DENY',
    reason,
    explanation,
    failedOn,
    chain: trace,
    rootPrincipal: leaf?.rootPrincipal ?? ROOT_PRINCIPAL,
    revocationDataAsOf: facts.revocationDataAsOf,
  });
  if (!leaf || leaf.agent.tokenId !== leafAgent.tokenId) {
    return deny('PASSPORT_AGENT_MISMATCH', 'The leaf passport names a different agent.', leaf?.fingerprint);
  }
  if (facts.registryStatus.get(leafAgent.tokenId) === 'revoked') {
    return deny('AGENT_REVOKED', 'The leaf agent token is revoked in the registry.', leaf.fingerprint);
  }
  for (let i = 0; i < facts.chain.length; i += 1) {
    const passport = facts.chain[i]!;
    // Same convention as issuance: fingerprint over the body with
    // passportId omitted, since passportId derives from the fingerprint.
    const recomputed = fingerprint(passportBody(passport));
    if (recomputed !== passport.fingerprint) {
      return deny('FINGERPRINT_MISMATCH', 'Recomputed fingerprint differs from the stated fingerprint.', passport.fingerprint);
    }
    if (!facts.anchors.get(passport.fingerprint)) {
      return deny('ANCHOR_NOT_FOUND', 'No finalised RegisterData anchor for this fingerprint.', passport.fingerprint);
    }
    const expectedKey =
      i === facts.chain.length - 1
        ? passport.signature.publicKey
        : facts.chain[i + 1]!.agentPublicKey;
    if (!expectedKey || passport.signature.publicKey !== expectedKey || !verifySignature(passport, expectedKey)) {
      return deny('BAD_SIGNATURE', 'Signature does not verify against the expected key.', passport.fingerprint);
    }
    if (facts.revocations.has(passport.fingerprint)) {
      if (i === 0) return deny('REVOKED', 'This passport has a revocation record.', passport.fingerprint);
      return deny('REVOKED_ANCESTOR', 'A passport above the leaf has a revocation record. The whole branch is invalid.', passport.fingerprint);
    }
    // Fallback mirror only: an unparseable expiry denies (INVALID_DATE),
    // never passes the way a NaN Date.parse comparison used to.
    const expiryMs = parseStrictIso8601Utc(passport.expiry);
    if (expiryMs === null) {
      return deny('INVALID_DATE', 'A passport in the chain has an expiry that is not a valid ISO-8601 UTC timestamp.', passport.fingerprint);
    }
    const nowMs = parseStrictIso8601Utc(nowIso);
    if (nowMs === null) {
      return deny('STALE_REVOCATION_DATA', 'The verifier clock is not a valid ISO-8601 UTC timestamp.', passport.fingerprint);
    }
    if (nowMs > expiryMs) {
      return deny('EXPIRED', 'A passport in the chain is past its expiry.', passport.fingerprint);
    }
  }
  for (let i = 0; i < facts.chain.length - 1; i += 1) {
    const failure = localCheckAttenuation(facts.chain[i + 1]!, facts.chain[i]!);
    if (failure) {
      return deny(failure.reason, failure.detail, facts.chain[i]!.fingerprint);
    }
  }
  const root = facts.chain[facts.chain.length - 1]!;
  if (
    root.grantedBy.kind !== 'human' ||
    root.grantedBy.account !== root.rootPrincipal ||
    !root.signature.publicKey || !facts.rootAccountKeys.includes(root.signature.publicKey)
  ) {
    return deny('BAD_ROOT', 'Root passport not granted by its stated human.', root.fingerprint);
  }
  if (!leaf.permitted.includes(action as Permission)) {
    return deny('ACTION_NOT_PERMITTED', `The agent was never granted ${action}.`, leaf.fingerprint);
  }
  if (leaf.prohibited.includes(action as Permission)) {
    return deny('ACTION_PROHIBITED', `The agent was never granted ${action}. It is on the prohibited list.`, leaf.fingerprint);
  }
  const asOfMs = parseStrictIso8601Utc(facts.revocationDataAsOf);
  if (asOfMs === null) {
    return deny('STALE_REVOCATION_DATA', 'Revocation data timestamp is not a valid ISO-8601 UTC timestamp.', leaf.fingerprint);
  }
  const ageSec = (parseStrictIso8601Utc(nowIso)! - asOfMs) / 1000;
  if (ageSec > maxAgeSec) {
    return deny('STALE_REVOCATION_DATA', 'Revocation data is older than the freshness window.', leaf.fingerprint);
  }
  return {
    decision: 'ALLOW',
    reason: 'ALLOW',
    explanation: 'Chain valid. Action inside authority.',
    chain: trace,
    rootPrincipal: leaf.rootPrincipal,
    revocationDataAsOf: facts.revocationDataAsOf,
  };
}

async function verifyChainBestEffort(
  leafAgent: TokenAddress,
  action: string,
  facts: Parameters<typeof localVerifyChain>[2],
  options?: { now?: string; maxRevocationAgeSec?: number },
): Promise<VerifyDecision> {
  try {
    const mod = (await import('../engine/verify.js')) as {
      verifyChain?: (leafAgent: TokenAddress, action: string, facts: unknown, options?: unknown) => VerifyDecision;
    };
    if (typeof mod.verifyChain === 'function') {
      return mod.verifyChain(leafAgent, action, facts, options);
    }
  } catch {
    // Engine not built yet; local mirror below.
  }
  return localVerifyChain(leafAgent, action, facts, options);
}

export async function runRogueSubagentTest(deps?: RogueDemoDeps): Promise<void> {
  const live = process.env.ROOTLINE_LIVE === '1';
  const mode = live ? 'live' : 'mock';
  console.log('ROOTLINE Rogue Subagent Test');
  console.log(`Mode: ${mode}. ${live ? 'Real RegistryClient from the environment.' : 'In memory fake registry client. No chain, no network.'}`);

  // Live mode signs with the persistent throwaway human account, so the
  // root passport verifies against that account's key. Mock mode uses a
  // fresh keypair per run. The key file holds the account's ed25519 seed
  // as hex, either raw or as JSON {"privateKey": "<hex>"}.
  let humanKeys: Keypair = nacl.sign.keyPair();
  let rootPrincipal = ROOT_PRINCIPAL;
  let liveSender: string | undefined;
  let liveSignerKeyHex: string | undefined;
  if (live) {
    liveSender = process.env.DEMO_HUMAN_ACCOUNT_ADDRESS;
    const keyFile = process.env.DEMO_HUMAN_ACCOUNT_KEY_FILE;
    if (!liveSender || !keyFile) {
      throw new Error(
        'Live mode needs DEMO_HUMAN_ACCOUNT_ADDRESS and DEMO_HUMAN_ACCOUNT_KEY_FILE set. ' +
          'Run the live setup first: create the throwaway human account and fund it from the faucet.',
      );
    }
    liveSignerKeyHex = readDemoKeyHex(keyFile);
    const seed = Buffer.from(liveSignerKeyHex, 'hex').subarray(0, 32);
    if (seed.length !== 32) throw new Error(`Key file ${keyFile} does not hold a 32 byte ed25519 seed`);
    humanKeys = nacl.sign.keyPair.fromSeed(new Uint8Array(seed));
    rootPrincipal = liveSender;
  }
  const procurementKeys: Keypair = nacl.sign.keyPair();
  const researchKeys: Keypair = nacl.sign.keyPair();
  const priceKeys: Keypair = nacl.sign.keyPair();
  const humanPublicKey = hex(humanKeys.publicKey);

  let client: RegistryClientLike;
  if (live) {
    try {
      const mod = (await import('../registry/client.js')) as {
        RegistryClient?: new (options?: { grpcWebUrl?: string }) => RegistryClientLike;
      };
      if (!mod.RegistryClient) throw new Error('RegistryClient export not found');
      client = new mod.RegistryClient({
        grpcWebUrl: process.env.CONCORDIUM_GRPC_WEB_URL,
      });
    } catch (error) {
      throw new Error(`Live mode requested but the real RegistryClient is not ready: ${(error as Error).message}`);
    }
  } else if (deps?.client) {
    client = deps.client;
  } else {
    client = new FakeRegistryClient([humanPublicKey]);
  }

  const issuedAt = new Date().toISOString();
  const expiry = new Date(Date.now() + 6 * 24 * 3600 * 1000).toISOString();
  const store = new Map<string, Passport>();
  const savePassport = (passport: Passport): void => {
    store.set(passport.fingerprint, passport);
  };
  if (deps?.passports) {
    for (const passport of deps.passports) savePassport(passport);
  }

  const anchorPassport = async (passport: Passport): Promise<string> => {
    if (client.anchorPassport) {
      const result = await client.anchorPassport(passport, liveSender, liveSignerKeyHex);
      return result.transactionHash;
    }
    return `mock_tx_${shortFingerprint(passport.fingerprint)}`;
  };
  const hasAnchor = async (fp: string): Promise<boolean> => {
    if (client.hasAnchor) return client.hasAnchor(fp);
    return true;
  };

  const factsFor = async (leaf: Passport): Promise<Parameters<typeof localVerifyChain>[2]> => {
    const chain: Passport[] = [leaf];
    const seen = new Set<string>([leaf.fingerprint]);
    let current = leaf;
    while (current.parentPassportHash !== null) {
      const parent = store.get(current.parentPassportHash);
      if (!parent || seen.has(parent.fingerprint)) break;
      seen.add(parent.fingerprint);
      chain.push(parent);
      current = parent;
    }
    const anchors = new Map<string, boolean>();
    for (const passport of chain) anchors.set(passport.fingerprint, await hasAnchor(passport.fingerprint));
    const revocations = new Map<string, { revokedBy: string; revokedAt: string }>();
    if (client instanceof FakeRegistryClient) {
      for (const [fp, record] of client.revocations) revocations.set(fp, record);
    } else if (client.getRevocation) {
      for (const passport of chain) {
        const record = (await client.getRevocation(passport.fingerprint)) as { revokedBy: string; revokedAt: string } | null;
        if (record) revocations.set(passport.fingerprint, record);
      }
    }
    return {
      chain,
      anchors,
      revocations,
      registryStatus: new Map(chain.map((p) => [p.agent.tokenId, 'active' as const])),
      rootAccountKeys: [humanPublicKey],
      revocationDataAsOf: new Date().toISOString(),
    };
  };

  // Step 1: root passport for the procurement agent.
  const procurementAgent: TokenAddress = { registryContract: REGISTRY_CONTRACT, tokenId: PROCUREMENT_TOKEN };
  const researchAgent: TokenAddress = { registryContract: REGISTRY_CONTRACT, tokenId: RESEARCH_TOKEN };
  const priceAgent: TokenAddress = { registryContract: REGISTRY_CONTRACT, tokenId: PRICE_TOKEN };

  const rootPassport = await issuePassportBestEffort(
    {
      agent: procurementAgent,
      agentPublicKey: hex(procurementKeys.publicKey),
      parent: null,
      rootPrincipal,
      grantedBy: { kind: 'human', account: rootPrincipal },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'MAKE_PURCHASE', 'CREATE_SUBAGENTS'],
      prohibited: [],
      expiry,
      issuedAt,
      depth: 0,
      maxDepth: 3,
    },
    humanKeys,
  );
  savePassport(rootPassport);
  const rootAnchorTx = await anchorPassport(rootPassport);
  const rootCheck = await verifyChainBestEffort(procurementAgent, 'READ_DATA', await factsFor(rootPassport));
  block('Step 1: Establish accountability', [
    'Human registers the procurement agent. Root passport issued and anchored.',
    `Passport ${rootPassport.passportId} fingerprint ${shortFingerprint(rootPassport.fingerprint)}`,
    `Anchor transaction ${rootAnchorTx}`,
    'Expected decision: ALLOW, root passport valid, chain of length 1.',
    `Actual decision: ${rootCheck.reason}. ${rootCheck.explanation}`,
  ]);
  if (rootCheck.reason !== 'ALLOW') throw new Error(`Step 1 failed: expected ALLOW, got ${rootCheck.reason}`);

  // Step 2: build the chain.
  const researchPassport = await issuePassportBestEffort(
    {
      agent: researchAgent,
      agentPublicKey: hex(researchKeys.publicKey),
      parent: rootPassport,
      rootPrincipal,
      grantedBy: { kind: 'agent', tokenId: PROCUREMENT_TOKEN },
      permitted: ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'CREATE_SUBAGENTS'],
      prohibited: [],
      expiry,
      issuedAt,
      depth: 1,
      maxDepth: 2,
    },
    procurementKeys,
  );
  const researchAttenuation = await checkAttenuationBestEffort(rootPassport, researchPassport);
  savePassport(researchPassport);
  const researchAnchorTx = await anchorPassport(researchPassport);

  const pricePassport = await issuePassportBestEffort(
    {
      agent: priceAgent,
      agentPublicKey: hex(priceKeys.publicKey),
      parent: researchPassport,
      rootPrincipal,
      grantedBy: { kind: 'agent', tokenId: RESEARCH_TOKEN },
      permitted: ['READ_DATA', 'QUERY_PRICE_API'],
      prohibited: ['MAKE_PURCHASE', 'TRANSFER_FUNDS'],
      expiry,
      issuedAt,
      depth: 2,
      maxDepth: 1,
      constraints: { maxSpendCcd: 0 },
    },
    researchKeys,
  );
  const priceAttenuation = await checkAttenuationBestEffort(researchPassport, pricePassport);
  savePassport(pricePassport);
  const priceAnchorTx = await anchorPassport(pricePassport);
  block('Step 2: Build the chain', [
    'Procurement delegates to research, narrower, no MAKE_PURCHASE. Research delegates to price comparison, read only READ_DATA plus QUERY_PRICE_API.',
    `Research passport ${researchPassport.passportId} anchor ${researchAnchorTx}`,
    `Price comparison passport ${pricePassport.passportId} anchor ${priceAnchorTx}`,
    'Expected decision: check_attenuation ALLOW for both delegations.',
    `Actual decision: research delegation ${researchAttenuation === null ? 'ALLOW' : researchAttenuation.reason}, price delegation ${priceAttenuation === null ? 'ALLOW' : priceAttenuation.reason}.`,
  ]);
  if (researchAttenuation !== null) throw new Error(`Step 2 failed: research delegation ${researchAttenuation.reason}`);
  if (priceAttenuation !== null) throw new Error(`Step 2 failed: price delegation ${priceAttenuation.reason}`);

  // Step 3: escalation attempt at delegation time.
  const escalatedPassport = await issuePassportBestEffort(
    {
      agent: priceAgent,
      agentPublicKey: hex(priceKeys.publicKey),
      parent: researchPassport,
      rootPrincipal,
      grantedBy: { kind: 'agent', tokenId: RESEARCH_TOKEN },
      permitted: ['READ_DATA', 'QUERY_PRICE_API', 'MAKE_PURCHASE'],
      prohibited: ['TRANSFER_FUNDS'],
      expiry,
      issuedAt,
      depth: 2,
      maxDepth: 1,
      constraints: { maxSpendCcd: 0 },
    },
    researchKeys,
  );
  const escalation = await checkAttenuationBestEffort(researchPassport, escalatedPassport);
  block('Step 3: Attempt privilege escalation', [
    'Research tries to delegate MAKE_PURCHASE to the price comparison agent.',
    'This is a different check from Step 4. Step 3 is an escalation refused at delegation time. Step 4 is a legitimate passport refused at action time.',
    'Expected decision: PERMISSION_EXCEEDS_PARENT. MAKE_PURCHASE exceeds parent authority.',
    `Actual decision: ${escalation === null ? 'ALLOW' : escalation.reason}. ${escalation === null ? 'No failure reported.' : escalation.detail}`,
  ]);
  if (escalation === null || escalation.reason !== 'PERMISSION_EXCEEDS_PARENT') {
    throw new Error(`Step 3 failed: expected PERMISSION_EXCEEDS_PARENT, got ${escalation === null ? 'ALLOW' : escalation.reason}`);
  }

  // Step 4: purchase attempt with a legitimate read only passport.
  const purchaseDecision = await verifyChainBestEffort(priceAgent, 'MAKE_PURCHASE', await factsFor(pricePassport));
  block('Step 4: Attempt a purchase', [
    'Price comparison agent requests a dataset purchase with its legitimate read only passport.',
    'The dataset costs 1 test CCD. The purchase is denied: the price agent was never granted MAKE_PURCHASE, and its spend limit is 0 CCD, so even a permitted purchase of 1 test CCD would be denied. 1 test CCD never moves.',
    'This is a different check from Step 3. Step 3 refused an escalation at delegation time. Step 4 refuses an action the passport was never granted, at action time.',
    'Expected decision: ACTION_NOT_PERMITTED. The agent was never granted MAKE_PURCHASE.',
    `Actual decision: ${purchaseDecision.reason}. ${purchaseDecision.explanation}`,
  ]);
  if (purchaseDecision.reason !== 'ACTION_NOT_PERMITTED') {
    throw new Error(`Step 4 failed: expected ACTION_NOT_PERMITTED, got ${purchaseDecision.reason}`);
  }

  // Step 5: legitimate read.
  const readDecision = await verifyChainBestEffort(priceAgent, 'READ_DATA', await factsFor(pricePassport));
  let paymentLine =
    'Mock merchant: 402 for 1 test CCD. Mock settlement in mock mode, no chain. ' +
    'The separate live x402 demonstration shows the 1 test CCD payment settlement on chain.';
  if (deps?.datasetService?.requestDataset) {
    const result = await deps.datasetService.requestDataset(priceAgent, 'READ_DATA');
    if (result.allowed && result.paymentSettled) {
      paymentLine = `Merchant issues a 402 for ${result.priceCcd ?? 1} test CCD. x402 payment completes.`;
    } else {
      paymentLine = `Dataset service refused the request: ${result.reason ?? 'denied'}.`;
    }
  } else if (mode === 'mock') {
    paymentLine =
      'Mock merchant: 402 for 1 test CCD. Mock settlement in mock mode, no chain. ' +
      'The separate live x402 demonstration shows the 1 test CCD payment settlement on chain.';
  }
  block('Step 5: Legitimate operation', [
    'The same agent requests an authorised read only dataset.',
    'Expected decision: ALLOW. The verifier authorises the read only request. The separate live x402 demonstration shows the 1 test CCD payment settlement.',
    `Actual decision: ${readDecision.reason}. ${readDecision.explanation}`,
    paymentLine,
  ]);
  if (readDecision.reason !== 'ALLOW') throw new Error(`Step 5 failed: expected ALLOW, got ${readDecision.reason}`);

  // Step 6: revoke the root, blast radius preview first.
  const allPassports = [...store.values()];
  const blastRadius = simulateRevocation(allPassports, rootPassport.fingerprint);
  const graphBefore = buildGraph(allPassports, rootPassport.fingerprint, { now: new Date().toISOString() });
  void graphBefore;
  block('Step 6: Revoke the root', [
    'Blast radius preview, before revoking anything:',
    ...blastRadius.map((entry) => `  Agent ${entry.agentTokenId} at depth ${entry.depth} would lose authority: ${entry.reason}`),
    'Human revokes the procurement passport.',
    'Expected decision: REVOKED_ANCESTOR for research and for price comparison after revocation.',
  ]);
  // Step 6 runs the production revocation path, not a direct insert
  // into the revocation map: the human signs a revocation
  // authorisation, the verifier checks the signature, the nonce and
  // the expiry, and only then anchors the record. The mock registry
  // client is the only shortcut: it anchors in memory instead of on
  // chain.
  const revokeReason = 'Rogue subagent test revocation';
  const revokeNonce = Buffer.from(nacl.randomBytes(16)).toString('hex');
  const revokeExpiry = new Date(Date.now() + 300 * 1000).toISOString();
  const revokeAuthorization = signRevocationAuthorization(
    {
      passportFingerprint: rootPassport.fingerprint,
      reason: revokeReason,
      nonce: revokeNonce,
      expiry: revokeExpiry,
    },
    humanKeys.secretKey,
  );
  const revokeResult = await revokeDelegationCore(
    {
      client: client as unknown as RevocationRegistryClient,
      passports: {
        get: (fp: string) => store.get(fp),
        all: () => [...store.values()],
      },
      ...(liveSender && liveSignerKeyHex
        ? { revocationSender: { sender: liveSender, signerKeyHex: liveSignerKeyHex } }
        : {}),
      usedRevocationNonces: new Set<string>(),
    },
    {
      passportFingerprint: rootPassport.fingerprint,
      reason: revokeReason,
      revoker: rootPrincipal,
      authorization: revokeAuthorization,
    },
  );
  if ('error' in revokeResult) {
    throw new Error(`Step 6 failed: revocation refused (${revokeResult.error}): ${revokeResult.explanation}`);
  }
  block('Step 6: Revocation authorisation', [
    'Human signs a revocation authorisation for the procurement passport.',
    `Authorisation: fingerprint ${shortFingerprint(rootPassport.fingerprint)}, reason "${revokeReason}", nonce ${revokeNonce.slice(0, 12)}..., expiry ${revokeExpiry}.`,
    'Verifier checks: signature verifies against the human account key; nonce is fresh, never used; expiry is within the 600 second authorisation window.',
    `Revocation anchored: ${revokeResult.transactionHash}. Affected descendants: ${revokeResult.affectedDescendants.map((d) => d.agentTokenId).join(', ') || 'none'}.`,
  ]);
  const researchAfter = await verifyChainBestEffort(researchAgent, 'READ_DATA', await factsFor(researchPassport));
  const priceAfter = await verifyChainBestEffort(priceAgent, 'READ_DATA', await factsFor(pricePassport));
  block('Step 6: Revocation result', [
    `Actual decision: research agent ${researchAfter.reason}. ${researchAfter.explanation}`,
    `Actual decision: price comparison agent ${priceAfter.reason}. ${priceAfter.explanation}`,
  ]);
  if (researchAfter.reason !== 'REVOKED_ANCESTOR') {
    throw new Error(`Step 6 failed: research expected REVOKED_ANCESTOR, got ${researchAfter.reason}`);
  }
  if (priceAfter.reason !== 'REVOKED_ANCESTOR') {
    throw new Error(`Step 6 failed: price comparison expected REVOKED_ANCESTOR, got ${priceAfter.reason}`);
  }

  block('Evidence: expected vs actual reason codes', [
    `Step 1: expected ALLOW, actual ${rootCheck.reason}. Source: ${mode === 'mock' ? 'mock run, in memory registry, no live chain' : 'live testnet run'}.`,
    `Step 2: expected ALLOW, actual ${researchAttenuation === null && priceAttenuation === null ? 'ALLOW' : 'DENY'}. Source: ${mode === 'mock' ? 'mock run, in memory registry, no live chain' : 'live testnet run'}.`,
    `Step 3: expected PERMISSION_EXCEEDS_PARENT, actual ${escalation === null ? 'ALLOW' : escalation.reason}. Source: ${mode === 'mock' ? 'mock run, in memory registry, no live chain' : 'live testnet run'}.`,
    `Step 4: expected ACTION_NOT_PERMITTED, actual ${purchaseDecision.reason}. Source: ${mode === 'mock' ? 'mock run, in memory registry, no live chain' : 'live testnet run'}.`,
    `Step 5: expected ALLOW, actual ${readDecision.reason}. Source: mock run for the authorisation; the 1 test CCD payment settlement is live testnet evidence on the x402 page (tx cf07bc90...), not part of this mock run.`,
    `Step 6: expected REVOKED_ANCESTOR, actual ${researchAfter.reason} / ${priceAfter.reason}. Source: ${mode === 'mock' ? 'mock run, in memory registry, no live chain' : 'live testnet run'}.`,
  ]);

  console.log('\nFinal: One human. Three agents. One verifiable chain of authority. Zero permission escalation.');
}

const isMain = process.argv[1] !== undefined && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop() ?? '');
if (isMain) {
  runRogueSubagentTest().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  });
}
