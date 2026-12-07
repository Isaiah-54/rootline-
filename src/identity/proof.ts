/**
 * ROOTLINE identity proof flow: a ZK attribute proof against a
 * testnet identity, bound to the human root account.
 *
 * Pattern adopted from Deplace (KAMEVETRICS/deplace, Apache-2.0):
 * single-use challenge, statement built server-side, strict
 * pre-verification guards, in-process verifyPresentation, and
 * binding of the proven credential to the account's first on-chain
 * credential. The code here is ROOTLINE's own; the pattern is
 * Deplace's and is credited as such.
 *
 * Honest claim ceiling: testnet identities are issued without
 * real-world document verification. A verified presentation here
 * proves the holder controls the root account's identity credential
 * and that the revealed attribute matches its commitments. It does
 * not prove a real-world identity. The same flow on mainnet, where
 * identity providers verify documents, is the production path.
 *
 * The root credential was read live on 7 Dec 2026: account
 * 2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8, first
 * credential ipIdentity 3 (Digital Trust Solutions TestNet),
 * policy validTo 203112. Binding always re-reads the account live;
 * the constants below are the expected values a proof must match,
 * never a substitute for the live read.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import {
  AccountAddress,
  AttributeKeyString,
  ConcordiumGRPCClient,
  VerifiablePresentation,
  Web3StatementBuilder,
  getPublicData,
  parseYearMonth,
  verifyPresentation,
} from '@concordium/web-sdk';
import { GrpcWebFetchTransport } from '@protobuf-ts/grpcweb-transport';
import type { KvStore } from '../spend-ledger/store.js';

/** Human root principal account. */
export const IDENTITY_ROOT_ACCOUNT =
  '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';
/** Identity provider index of the root credential (Digital Trust Solutions TestNet). */
export const IDENTITY_ROOT_ISSUER = 3;
export const IDENTITY_ROOT_ISSUER_NAME = 'Digital Trust Solutions TestNet';
/** Credential id of the root account's first credential, read live 7 Dec 2026. */
export const IDENTITY_ROOT_CRED_ID =
  '8a94c3e8da85e430ec309ca031aff167bc96dc3358190a5ccaa4aa7fe57914f2f1b00b14d8407ea19205235ab904e529';
/** Policy validTo of the root credential (YYYYMM), read live 7 Dec 2026. */
export const IDENTITY_ROOT_VALID_TO = '203112';

/** Challenge lifetime: 5 minutes, matching the Deplace pattern. */
export const IDENTITY_CHALLENGE_TTL_SECONDS = 300;
/** Maximum open challenges for the root at once. */
export const IDENTITY_MAX_OPEN_CHALLENGES = 10;
/** Maximum verify attempts per hour for the root. */
export const IDENTITY_MAX_VERIFY_ATTEMPTS_PER_HOUR = 20;
/** Presentation size cap, applied before any parsing trust. */
export const IDENTITY_MAX_PRESENTATION_BYTES = 16 * 1024;
/** The one attribute the statement reveals. Never a document number. */
export const IDENTITY_REVEALED_ATTRIBUTE = 'firstName';

const CHALLENGE_PREFIX = 'identity:challenge:';
const ATTEMPT_PREFIX = 'identity:attempt:';
const RECORD_KEY = 'identity:proof:root';

/** The credential statement every challenge asks for. */
export function identityCredentialStatements(): unknown {
  const builder = new Web3StatementBuilder();
  builder.addForIdentityCredentials([IDENTITY_ROOT_ISSUER], (statement) => {
    statement.revealAttribute(AttributeKeyString.firstName);
  });
  return builder.getStatements();
}

export interface IdentityChallenge {
  challenge: string;
  account: string;
  agent: string | null;
  issuedAt: string;
  expiresAt: string;
  credentialStatements: unknown;
}

interface StoredChallenge {
  account: string;
  agent: string | null;
  issuedAt: string;
  expiresAt: string;
}

/** Metadata recorded after a proof verifies. Never the presentation itself. */
export interface IdentityProofRecord {
  account: string;
  agent: string | null;
  issuer: number;
  issuerName: string;
  credId: string;
  validTo: string;
  revealedAttribute: string;
  revealedValue: string | null;
  challengeHash: string;
  provedAt: string;
  claim: string;
}

export const IDENTITY_CLAIM =
  'ZK attribute proof against a testnet identity. The testnet credential was issued without real-world document verification, so this proves control of the root credential, not a real-world identity.';

export class IdentityProofError extends Error {
  readonly code: string;
  readonly status: number;
  constructor(code: string, message: string, status = 400) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

function challengeHash(challenge: string): string {
  return createHash('sha256').update(challenge, 'utf8').digest('hex');
}

/**
 * Issue a single-use challenge bound to the root account and,
 * optionally, an agent token id. Rate limited by open-challenge
 * count. Throws IdentityProofError when the limit is hit; store
 * failures propagate so callers fail closed.
 */
export async function issueIdentityChallenge(
  store: KvStore,
  agent: string | null,
  now: Date = new Date(),
): Promise<IdentityChallenge> {
  const open = await store.keys(`${CHALLENGE_PREFIX}*`);
  if (open.length >= IDENTITY_MAX_OPEN_CHALLENGES) {
    throw new IdentityProofError(
      'RATE_LIMITED',
      'Too many open identity challenges. Wait for one to expire and try again.',
      429,
    );
  }
  const challenge = randomBytes(32).toString('hex');
  const issuedAt = now.toISOString();
  const expiresAt = new Date(
    now.getTime() + IDENTITY_CHALLENGE_TTL_SECONDS * 1000,
  ).toISOString();
  const stored: StoredChallenge = {
    account: IDENTITY_ROOT_ACCOUNT,
    agent,
    issuedAt,
    expiresAt,
  };
  const created = await store.set(
    `${CHALLENGE_PREFIX}${challenge}`,
    JSON.stringify(stored),
    { exSeconds: IDENTITY_CHALLENGE_TTL_SECONDS, nx: true },
  );
  if (!created) {
    throw new IdentityProofError(
      'CHALLENGE_COLLISION',
      'Challenge issuance collided. Try again.',
      503,
    );
  }
  return {
    challenge,
    account: IDENTITY_ROOT_ACCOUNT,
    agent,
    issuedAt,
    expiresAt,
    credentialStatements: identityCredentialStatements(),
  };
}

/**
 * Consume a challenge exactly once. The key is deleted before any
 * verification work, so a replayed presentation can never reuse it,
 * whether the first attempt passed or failed. Returns null when the
 * challenge is unknown, already used, or expired.
 */
export async function consumeIdentityChallenge(
  store: KvStore,
  challenge: string,
  now: Date = new Date(),
): Promise<StoredChallenge | null> {
  if (!/^[0-9a-f]{64}$/.test(challenge)) return null;
  const key = `${CHALLENGE_PREFIX}${challenge}`;
  const raw = await store.get(key);
  if (raw === null) return null;
  const deleted = await store.del(key);
  if (deleted !== 1) return null;
  let stored: StoredChallenge;
  try {
    stored = JSON.parse(raw) as StoredChallenge;
  } catch {
    return null;
  }
  if (stored.account !== IDENTITY_ROOT_ACCOUNT) return null;
  if (new Date(stored.expiresAt).getTime() <= now.getTime()) return null;
  return stored;
}


/**
 * Stateless signed challenges: the fallback that keeps the proof
 * flow alive when the KV store is down (observed live 7 Dec 2026:
 * store env present, every store call throwing, wallet already
 * connected). The challenge itself stays 32 random bytes hex, so
 * the wallet request is unchanged. A token carries the binding
 * (challenge, agent, expiry) under an HMAC keyed from the verifier
 * signing key with domain separation. Verification checks the MAC
 * and expiry exactly as strictly as the store path checks
 * consumption. Replay tradeoff, stated plainly: within the
 * 5-minute TTL the same presentation could be resubmitted and
 * would re-verify the same proof. Mitigations: short TTL, the
 * recorded proof carries the challenge hash and a resubmission
 * matching the recorded hash is rejected whenever the store can
 * be read, and re-verifying an identical proof grants nothing
 * new. The store path remains primary whenever it works.
 */
const CHALLENGE_TOKEN_DOMAIN = 'rootline/identity-challenge/1';
const RECORD_SIGNATURE_DOMAIN = 'rootline/identity-proof-record/1';

/** Derive the challenge HMAC key from the verifier signing key env. Null when unset or malformed. */
export function identityChallengeKeyFromEnv(
  env: NodeJS.ProcessEnv,
): Buffer | null {
  const raw = env['ROOTLINE_VERIFIER_SIGNING_KEY'];
  if (typeof raw !== 'string' || !/^[0-9a-fA-F]{64,}$/.test(raw.trim())) return null;
  return createHash('sha256')
    .update(CHALLENGE_TOKEN_DOMAIN, 'utf8')
    .update(Buffer.from(raw.trim(), 'hex'))
    .digest();
}

function b64url(data: Buffer): string {
  return data.toString('base64url');
}

export interface SignedIdentityChallenge extends IdentityChallenge {
  challengeToken: string;
}

/** Issue a signed stateless challenge. No store involved. */
export function issueSignedIdentityChallenge(
  key: Buffer,
  agent: string | null,
  now: Date = new Date(),
): SignedIdentityChallenge {
  const challenge = randomBytes(32).toString('hex');
  const issuedAt = now.toISOString();
  const expiresAt = new Date(
    now.getTime() + IDENTITY_CHALLENGE_TTL_SECONDS * 1000,
  ).toISOString();
  const payload = b64url(
    Buffer.from(
      JSON.stringify({ challenge, account: IDENTITY_ROOT_ACCOUNT, agent, issuedAt, expiresAt }),
      'utf8',
    ),
  );
  const mac = b64url(
    createHmac('sha256', key).update(`${CHALLENGE_TOKEN_DOMAIN}.${payload}`, 'utf8').digest(),
  );
  return {
    challenge,
    account: IDENTITY_ROOT_ACCOUNT,
    agent,
    issuedAt,
    expiresAt,
    credentialStatements: identityCredentialStatements(),
    challengeToken: `${payload}.${mac}`,
  };
}

/** Verify a signed challenge token. Null on any mismatch, tamper, or expiry. */
export function verifySignedIdentityChallenge(
  key: Buffer,
  token: string,
  challenge: string,
  now: Date = new Date(),
): StoredChallenge | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, mac] = parts as [string, string];
  const expected = createHmac('sha256', key)
    .update(`${CHALLENGE_TOKEN_DOMAIN}.${payload}`, 'utf8')
    .digest();
  let given: Buffer;
  try {
    given = Buffer.from(mac, 'base64url');
  } catch {
    return null;
  }
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
  let data: StoredChallenge & { challenge?: unknown };
  try {
    data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as typeof data;
  } catch {
    return null;
  }
  if (data.challenge !== challenge) return null;
  if (data.account !== IDENTITY_ROOT_ACCOUNT) return null;
  if (typeof data.expiresAt !== 'string' || new Date(data.expiresAt).getTime() <= now.getTime()) {
    return null;
  }
  return {
    account: data.account,
    agent: typeof data.agent === 'string' ? data.agent : null,
    issuedAt: typeof data.issuedAt === 'string' ? data.issuedAt : '',
    expiresAt: data.expiresAt,
  };
}

/** HMAC signature over a proof record, so an unrecorded record is still verifiable later. */
export function signIdentityProofRecord(key: Buffer, record: IdentityProofRecord): string {
  return b64url(
    createHmac('sha256', key)
      .update(`${RECORD_SIGNATURE_DOMAIN}.${JSON.stringify(record)}`, 'utf8')
      .digest(),
  );
}

/** Count one verify attempt against the hourly cap. Throws when over. */
export async function recordIdentityVerifyAttempt(
  store: KvStore,
  now: Date = new Date(),
): Promise<void> {
  const attempts = await store.keys(`${ATTEMPT_PREFIX}*`);
  if (attempts.length >= IDENTITY_MAX_VERIFY_ATTEMPTS_PER_HOUR) {
    throw new IdentityProofError(
      'RATE_LIMITED',
      'Too many identity proof attempts this hour. Try again later.',
      429,
    );
  }
  const id = `${now.getTime()}-${randomBytes(8).toString('hex')}`;
  await store.set(`${ATTEMPT_PREFIX}${id}`, '1', { exSeconds: 3600, nx: true });
}

export interface ParsedPresentation {
  /** Serialised presentation, as the SDK verifier consumes it. */
  json: string;
  presentationContext: string;
  credId: string;
  issuer: number;
  revealedValue: string | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Deep equality for plain JSON values, key order insensitive. */
export function jsonDeepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((item, i) => jsonDeepEqual(item, b[i]));
  }
  if (isRecord(a) && isRecord(b)) {
    const aKeys = Object.keys(a).sort();
    const bKeys = Object.keys(b).sort();
    return (
      aKeys.length === bKeys.length &&
      aKeys.every((key, i) => key === bKeys[i] && jsonDeepEqual(a[key], b[key]))
    );
  }
  return false;
}

/**
 * Pre-verification guards, Deplace pattern. The SDK parser does not
 * throw on bogus input, so nothing here trusts the presentation
 * until every guard has passed: size cap, exactly one account
 * credential, account credential DID, issuer DID, no Web3 ID
 * commitments, context equals the challenge, and the statement
 * deep-equals the statement that was requested. Throws
 * IdentityProofError with a stable code on any failure.
 */
export function parseAndGuardPresentation(
  raw: unknown,
  expectedChallenge: string,
): ParsedPresentation {
  const json = typeof raw === 'string' ? raw : JSON.stringify(raw ?? '');
  if (Buffer.byteLength(json, 'utf8') > IDENTITY_MAX_PRESENTATION_BYTES) {
    throw new IdentityProofError(
      'PRESENTATION_TOO_LARGE',
      `Presentation exceeds the ${IDENTITY_MAX_PRESENTATION_BYTES / 1024}KB limit.`,
      413,
    );
  }
  let data: unknown;
  try {
    data = JSON.parse(json) as unknown;
  } catch {
    throw new IdentityProofError('PRESENTATION_MALFORMED', 'Presentation is not valid JSON.');
  }
  if (!isRecord(data)) {
    throw new IdentityProofError('PRESENTATION_MALFORMED', 'Presentation is not an object.');
  }
  if (data.presentationContext !== expectedChallenge) {
    throw new IdentityProofError(
      'CHALLENGE_MISMATCH',
      'Presentation context does not match the issued challenge.',
    );
  }
  const credentials = data.verifiableCredential;
  if (!Array.isArray(credentials) || credentials.length !== 1) {
    throw new IdentityProofError(
      'PRESENTATION_MALFORMED',
      'Presentation must carry exactly one credential proof.',
    );
  }
  const credential = credentials[0];
  if (!isRecord(credential) || !isRecord(credential.credentialSubject)) {
    throw new IdentityProofError('PRESENTATION_MALFORMED', 'Credential proof is malformed.');
  }
  const subject = credential.credentialSubject;
  const subjectId = subject.id;
  const credMatch =
    typeof subjectId === 'string'
      ? /^did:ccd:testnet:cred:([0-9a-f]{96})$/.exec(subjectId)
      : null;
  if (credMatch === null) {
    throw new IdentityProofError(
      'NOT_ACCOUNT_CREDENTIAL',
      'Credential proof is not a Concordium testnet account credential.',
    );
  }
  const issuerMatch =
    typeof credential.issuer === 'string'
      ? /^did:ccd:testnet:idp:([0-9]+)$/.exec(credential.issuer)
      : null;
  if (issuerMatch === null) {
    throw new IdentityProofError(
      'ISSUER_MALFORMED',
      'Credential issuer is not a Concordium testnet identity provider.',
    );
  }
  const issuer = Number(issuerMatch[1]);
  if (issuer !== IDENTITY_ROOT_ISSUER) {
    throw new IdentityProofError(
      'WRONG_ISSUER',
      `Credential issuer is identity provider ${issuer}; the root credential was issued by provider ${IDENTITY_ROOT_ISSUER}.`,
    );
  }
  const proof = subject.proof;
  if (!isRecord(proof)) {
    throw new IdentityProofError('PRESENTATION_MALFORMED', 'Credential proof body is missing.');
  }
  if ('commitments' in proof) {
    throw new IdentityProofError(
      'NOT_ACCOUNT_CREDENTIAL',
      'Web3 ID credential proofs are not accepted here; an account credential proof is required.',
    );
  }
  // The statement inside the presentation must be exactly the one
  // ROOTLINE requested: reveal firstName, issuer pinned to the root
  // credential provider. Anything else was not asked for.
  const expected = identityCredentialStatements() as Array<{
    statement: unknown;
  }>;
  if (!jsonDeepEqual(subject.statement, expected[0]?.statement)) {
    throw new IdentityProofError(
      'STATEMENT_MISMATCH',
      'Presentation statement does not match the requested statement.',
    );
  }
  let revealedValue: string | null = null;
  const proofValue = proof.proofValue;
  if (Array.isArray(proofValue)) {
    for (const entry of proofValue) {
      if (
        isRecord(entry) &&
        entry.type === 'RevealAttribute' &&
        typeof entry.attribute === 'string'
      ) {
        revealedValue = entry.attribute;
      }
    }
  }
  return {
    json,
    presentationContext: expectedChallenge,
    credId: credMatch[1]!,
    issuer,
    revealedValue,
  };
}

/** The root account's first credential, read live from the chain. */
export interface RootCredentialFact {
  account: string;
  credId: string;
  ipIdentity: number;
  validTo: string;
  createdAt: string;
  revealedAttributes: Record<string, string>;
  commitmentAttributes: string[];
}

/**
 * Chain surface the identity flow needs, injectable for tests. The
 * default implementation reads testnet over gRPC-web and verifies
 * the presentation in process with the SDK.
 */
export interface IdentityChainReader {
  getRootCredential(): Promise<RootCredentialFact>;
  /** Cryptographically verify the presentation. Throws on failure. */
  verifyPresentationCrypto(parsed: ParsedPresentation): Promise<void>;
}

const DEFAULT_GRPC_WEB_URL = 'https://grpc.testnet.concordium.com:20000';
const NODE_READ_TIMEOUT_MS = 15000;

async function withTimeout<T>(promise: Promise<T>, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(
      () => reject(new Error(`${label} timed out after ${NODE_READ_TIMEOUT_MS}ms`)),
      NODE_READ_TIMEOUT_MS,
    );
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/** Live chain reader: gRPC-web to the public testnet node, read only. */
export function createIdentityChainReader(
  grpcWebUrl: string = process.env.CONCORDIUM_GRPC_WEB_URL ?? DEFAULT_GRPC_WEB_URL,
): IdentityChainReader {
  let client: ConcordiumGRPCClient | null = null;
  const node = (): ConcordiumGRPCClient => {
    if (client === null) {
      client = new ConcordiumGRPCClient(
        new GrpcWebFetchTransport({ baseUrl: grpcWebUrl }),
      );
    }
    return client;
  };
  return {
    async getRootCredential(): Promise<RootCredentialFact> {
      const info = await withTimeout(
        node().getAccountInfo(AccountAddress.fromJSON(IDENTITY_ROOT_ACCOUNT)),
        'getAccountInfo',
      );
      const credential = info.accountCredentials[0];
      if (credential === undefined || credential.value.type !== 'normal') {
        throw new Error('root account first credential is not a normal identity credential');
      }
      const contents = credential.value.contents;
      return {
        account: IDENTITY_ROOT_ACCOUNT,
        credId: contents.credId,
        ipIdentity: contents.ipIdentity,
        validTo: contents.policy.validTo,
        createdAt: contents.policy.createdAt,
        revealedAttributes: { ...contents.policy.revealedAttributes } as Record<
          string,
          string
        >,
        commitmentAttributes: Object.keys(contents.commitments.cmmAttributes),
      };
    },
    async verifyPresentationCrypto(parsed: ParsedPresentation): Promise<void> {
      const presentation = VerifiablePresentation.fromString(parsed.json);
      const [globalContext, publicData] = await Promise.all([
        withTimeout(node().getCryptographicParameters(), 'getCryptographicParameters'),
        withTimeout(
          getPublicData(node(), 'Testnet', presentation),
          'getPublicData',
        ),
      ]);
      for (const entry of publicData) {
        const status: unknown = entry.status;
        // CIS4 CredentialStatus.Active is 0. Account credential
        // metadata may report the status in that enum form.
        if (status !== undefined && status !== 0 && status !== 'Active') {
          throw new Error(`credential status is not Active (${String(status)})`);
        }
      }
      verifyPresentation(
        presentation,
        globalContext,
        publicData.map((entry) => entry.inputs),
      );
    },
  };
}

/**
 * Bind a guarded presentation to the root credential read live:
 * proven credId equals the first credential, issuer equals its
 * ipIdentity, policy validTo unexpired. Throws IdentityProofError
 * on any mismatch.
 */
export function bindPresentationToRoot(
  parsed: ParsedPresentation,
  root: RootCredentialFact,
  now: Date = new Date(),
): void {
  if (root.account !== IDENTITY_ROOT_ACCOUNT) {
    throw new IdentityProofError('BINDING_MISMATCH', 'Live read did not return the root account.', 502);
  }
  if (parsed.credId !== root.credId) {
    throw new IdentityProofError(
      'BINDING_MISMATCH',
      'Proven credential is not the root account first credential.',
    );
  }
  if (parsed.issuer !== root.ipIdentity) {
    throw new IdentityProofError(
      'BINDING_MISMATCH',
      'Credential issuer does not match the root credential identity provider.',
    );
  }
  const validTo = parseYearMonth(root.validTo);
  if (validTo.getTime() <= now.getTime()) {
    throw new IdentityProofError('CREDENTIAL_EXPIRED', 'Root credential policy has expired.');
  }
}

/** Record proof metadata. The presentation itself is never stored. */
export async function recordIdentityProof(
  store: KvStore,
  record: IdentityProofRecord,
): Promise<void> {
  await store.set(RECORD_KEY, JSON.stringify(record));
}

/** Latest recorded proof metadata, or null when none exists yet. */
export async function readIdentityProofRecord(
  store: KvStore,
): Promise<IdentityProofRecord | null> {
  const raw = await store.get(RECORD_KEY);
  if (raw === null) return null;
  try {
    const data = JSON.parse(raw) as IdentityProofRecord;
    if (
      typeof data.account !== 'string' ||
      typeof data.credId !== 'string' ||
      typeof data.provedAt !== 'string'
    ) {
      return null;
    }
    return data;
  } catch {
    return null;
  }
}

export interface IdentityVerifyResult {
  record: IdentityProofRecord;
  root: RootCredentialFact;
  /** True only when the record was persisted to the store. */
  recorded: boolean;
  /** HMAC over the record when a challenge key is configured, else null. */
  recordSignature: string | null;
}

/**
 * Full verify path: rate limit (best effort when the store is
 * down), consume the challenge once or verify its signed token,
 * guard the presentation, bind it to the live root credential,
 * verify the cryptography, then record metadata only when the
 * store allows. A store outage never blocks verification of a
 * signed challenge, and never fakes a recording: `recorded`
 * reports exactly what happened. Every proof failure throws
 * IdentityProofError; nothing is recorded on failure.
 */
export async function verifyIdentityPresentation(
  store: KvStore | null,
  chain: IdentityChainReader,
  input: { challenge: string; presentation: unknown; challengeToken?: string },
  now: Date = new Date(),
  opts: { challengeKey?: Buffer | null } = {},
): Promise<IdentityVerifyResult> {
  if (store !== null) {
    try {
      await recordIdentityVerifyAttempt(store, now);
    } catch (error) {
      if (error instanceof IdentityProofError) throw error;
      // Store down: attempt counting is best effort on the signed
      // path. The challenge MAC and expiry still fail closed.
      if (!input.challengeToken) throw error;
    }
  }
  let stored: StoredChallenge | null = null;
  if (input.challengeToken && opts.challengeKey) {
    stored = verifySignedIdentityChallenge(
      opts.challengeKey,
      input.challengeToken,
      input.challenge,
      now,
    );
  }
  if (stored === null && store !== null) {
    try {
      stored = await consumeIdentityChallenge(store, input.challenge, now);
    } catch (error) {
      if (!input.challengeToken) throw error;
    }
  }
  if (stored === null) {
    throw new IdentityProofError(
      'CHALLENGE_INVALID',
      'Challenge is unknown, already used, or expired. Request a fresh challenge.',
    );
  }
  // Replay guard for the signed path: a presentation whose
  // challenge hash already matches the recorded proof is a
  // resubmission, rejected whenever the store can be read.
  if (store !== null) {
    try {
      const existing = await readIdentityProofRecord(store);
      if (existing !== null && existing.challengeHash === challengeHash(input.challenge)) {
        throw new IdentityProofError(
          'CHALLENGE_INVALID',
          'This proof was already recorded. Request a fresh challenge.',
        );
      }
    } catch (error) {
      if (error instanceof IdentityProofError) throw error;
    }
  }
  const parsed = parseAndGuardPresentation(input.presentation, input.challenge);
  const root = await chain.getRootCredential();
  bindPresentationToRoot(parsed, root, now);
  try {
    await chain.verifyPresentationCrypto(parsed);
  } catch (error) {
    throw new IdentityProofError(
      'PROOF_INVALID',
      `Presentation did not verify: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  const record: IdentityProofRecord = {
    account: IDENTITY_ROOT_ACCOUNT,
    agent: stored.agent,
    issuer: parsed.issuer,
    issuerName: IDENTITY_ROOT_ISSUER_NAME,
    credId: parsed.credId,
    validTo: root.validTo,
    revealedAttribute: IDENTITY_REVEALED_ATTRIBUTE,
    revealedValue: parsed.revealedValue,
    challengeHash: challengeHash(input.challenge),
    provedAt: now.toISOString(),
    claim: IDENTITY_CLAIM,
  };
  let recorded = false;
  if (store !== null) {
    try {
      await recordIdentityProof(store, record);
      recorded = true;
    } catch {
      recorded = false;
    }
  }
  return {
    record,
    root,
    recorded,
    recordSignature: opts.challengeKey
      ? signIdentityProofRecord(opts.challengeKey, record)
      : null,
  };
}
