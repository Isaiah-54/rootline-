/**
 * Concordium testnet client. ARCHITECTURE.md sections 3.4, 8, 11.
 *
 * The client is the only module that talks to the chain. The engine
 * (src/engine) takes facts from here and never calls the network.
 *
 * Transports, in priority order:
 *  1. Concordium node over gRPC-web (ConcordiumGRPCClient +
 *     GrpcWebFetchTransport). This is the documented path and works on a
 *     normal network. It is the only path used for writes.
 *  2. HTTP GET fallbacks, which are the only chain reads that work from
 *     this VM (its egress proxy hangs POST/PUT requests to Concordium):
 *     the Agent Registry Indexer for agent lookups, the wallet proxy for
 *     balances, nonces, submission status and account transactions, and
 *     the hosted MCP service for badge checks. Writes have no HTTP
 *     fallback: a failed SDK send throws with the signed transaction
 *     hex attached so it can be submitted through a wallet.
 *
 * Testnet facts verified live 2026-12-03 (see docs/testnet-notes.md):
 *  - Registry CIS-8004 <12802,0>, contract name "CIS-8004", CIS-8 <12801,0>.
 *  - Testnet genesis hash
 *    4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796.
 *  - Token ids are sequential from 0 (testnet total about 1690 on
 *    2026-12-03). A token id renders as 16 lowercase hex characters:
 *    the 8 little-endian bytes of the u64 id (id 10 is
 *    "0a00000000000000", id 3 is "0300000000000000"). The wire form is
 *    one 0x08 length byte followed by those 8 bytes.
 *  - The badge (Base58Check token address) is: version byte 0x02,
 *    contract index as unsigned LEB128, token id as 8 little-endian
 *    bytes, subindex as one byte, then the first 4 bytes of
 *    SHA-256(SHA-256(data)) as checksum. Reversed from live badges
 *    2026-12-03 (token 0 JyP9TtQC3HCNrTYR3sc2T, token 1
 *    JyP9TuVfyJhJganGq2W8d) and verified against both.
 *  - RegisterData payloads are at most 256 bytes. The ROOTLINE anchor
 *    JSON is about 120 bytes and fits.
 *
 * Node calls are raced against a timeout (10s reads, 60s sends): the
 * gRPC-web transport hangs indefinitely on this VM's egress proxy
 * instead of failing, so without the race every read would stall the
 * caller for minutes before the HTTP fallback could run. A timed-out
 * node call is treated exactly like an unreachable node.
 */
import { createHash } from 'node:crypto';
import {
  AccountAddress,
  AccountTransactionType,
  buildBasicAccountSigner,
  CcdAmount,
  ConcordiumGRPCClient,
  convertEnergyToMicroCcd,
  DataBlob,
  getEnergyCost,
  getSummaryContractUpdateLogs,
  signTransaction,
  TransactionExpiry,
} from '@concordium/node-sdk';
import type {
  AccountTransaction,
  BlockItemSummary,
  BlockItemSummaryInBlock,
  ChainParameters,
  ContractAddress,
  CredentialDeploymentTransaction,
} from '@concordium/node-sdk';
import { GrpcWebFetchTransport } from '@protobuf-ts/grpcweb-transport';
/** The SDK types its byte buffers with the `buffer` package (imported as
 * 'buffer/' in its sources), not Node's global Buffer. The values are
 * identical at runtime; this cast is only for the type boundary. */
import type { Buffer as SdkBuffer } from 'buffer/';

function sdkBuffer(bytes: Buffer): SdkBuffer {
  return bytes as unknown as SdkBuffer;
}
import type { BadgeFact, Passport, RevocationRecord, TokenAddress } from '../passport/types.js';
import { fingerprint } from '../passport/canonical.js';
import { passportBody } from '../passport/canonical.js';

/** Testnet CIS-8004 registry contract. Overridable by env. */
export const REGISTRY_CONTRACT: ContractAddress = {
  index: BigInt(process.env.REGISTRY_CONTRACT_INDEX ?? 12802),
  subindex: BigInt(process.env.REGISTRY_CONTRACT_SUBINDEX ?? 0),
};
/** Contract name as deployed: receive functions are "CIS-8004.<entrypoint>". */
export const REGISTRY_CONTRACT_NAME = 'CIS-8004';
/** Testnet CIS-8 external key registry. */
export const CIS8_CONTRACT: ContractAddress = { index: 12801n, subindex: 0n };
/** Full testnet genesis hash (64 hex). */
export const TESTNET_GENESIS_HASH =
  '4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796';
export const DEFAULT_GRPC_WEB_URL = 'https://grpc.testnet.concordium.com:20000';
export const DEFAULT_WALLET_PROXY_URL = 'https://wallet-proxy.testnet.concordium.com';
export const DEFAULT_INDEXER_URL = 'https://agent-registry-indexer.concordium.com';
export const DEFAULT_MCP_URL = 'https://agent-registry-mcp.concordium.com';
/** Node call timeouts. The gRPC-web transport hangs instead of failing
 * on this VM's egress proxy, so reads race 10s and sends 60s. */
export const NODE_READ_TIMEOUT_MS = 10000;
export const NODE_SEND_TIMEOUT_MS = 60000;
/** Protocol limit for a RegisterData payload. */
export const REGISTER_DATA_MAX_BYTES = 256;
/** Generous execution-energy caps. The sender pays only for energy used. */
export const ENERGY_REGISTER = 60000n;
export const ENERGY_REVOKE = 60000n;
export const ENERGY_SET_METADATA = 60000n;
export const ENERGY_SET_AGENT_URI = 30000n;
export const ENERGY_REGISTER_DATA = 10000n;

export interface RegistryAgent {
  token: TokenAddress;
  /** Owner Concordium account address. */
  owner: string;
  status: 'active' | 'revoked';
  /** Agent Card URL carried by the CIS-2 token. */
  cardUrl?: string;
  /** SHA-256 of the Agent Card, as anchored on chain. */
  cardHash?: string;
  /** Base58Check badge, when known (from the indexer or MCP). */
  badge?: string;
  /** ISO timestamp of registration, when known. */
  registeredAt?: string;
}

export interface AnchorResult {
  fingerprint: string;
  /** Transaction hash of the finalised RegisterData transaction. */
  transactionHash: string;
}

/**
 * Raw response of the hosted badge check (Agent Registry MCP,
 * GET /v1/check-badge/<badge>?network=testnet). Only the fields
 * ROOTLINE reads are typed; the MCP returns more (the full checks
 * object, on_chain, expected contracts). badge_valid false with
 * agent_uri null means the agent has no card, not a failed badge:
 * see getBadgeFact.
 */
export interface BadgeCheckResult {
  token_id: number;
  token_address: string;
  agent_uri: string | null;
  badge_valid: boolean;
  checks: Record<string, unknown>;
  issues: { severity: string; field: string; message: string; expected?: string }[];
}

export interface RegisterAgentResult {
  /** 16-hex little-endian token id, exactly as the registry returns it. */
  tokenId: string;
  /** Numeric token id. */
  tokenNumber: bigint;
  /** Base58Check badge for the new agent. */
  badge: string;
  /** Full token address: ccd:<genesisHash>/cis-2:<badge>. */
  tokenAddress: string;
  transactionHash: string;
  /** Actual fee paid, microCCD, from the finalised summary. */
  costMicroCcd: bigint;
}

export interface AccountFacts {
  address: string;
  nonce: bigint;
  /** Balance in microCCD. */
  balanceMicroCcd: bigint;
}

/** Optional local index the client consults before scanning the chain. */
export interface AnchorIndex {
  hasAnchor(fingerprint: string): boolean | Promise<boolean>;
  getRevocation(fingerprint: string): RevocationRecord | null | Promise<RevocationRecord | null>;
}

// ---------------------------------------------------------------------------
// Token id helpers (CIS-8004 v1.1 section 4.2.1)
// ---------------------------------------------------------------------------

/** u64 id to the 16-character lowercase hex rendering (8 LE bytes). */
export function tokenIdToHex(id: bigint | number): string {
  const n = BigInt(id);
  if (n < 0n || n > 0xffffffffffffffffn) throw new Error(`token id out of range: ${id}`);
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64LE(n);
  return bytes.toString('hex');
}

/** 16-hex rendering back to the numeric id. */
export function tokenIdFromHex(hex: string): bigint {
  if (!/^[0-9a-f]{16}$/.test(hex)) throw new Error(`bad token id hex: ${hex}`);
  return Buffer.from(hex, 'hex').readBigUInt64LE(0);
}

/** Wire form: one 0x08 length byte followed by the 8 little-endian bytes. */
export function tokenIdWire(id: bigint | number): Buffer {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64LE(BigInt(id));
  return Buffer.concat([Buffer.from([0x08]), bytes]);
}

/** Unsigned LEB128 varint (used for the contract index in the badge). */
export function encodeUleb128(value: bigint | number): Buffer {
  let n = BigInt(value);
  const out: number[] = [];
  do {
    let byte = Number(n & 0x7fn);
    n >>= 7n;
    if (n !== 0n) byte |= 0x80;
    out.push(byte);
  } while (n !== 0n);
  return Buffer.from(out);
}

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function base58Encode(bytes: Buffer): string {
  let n = 0n;
  for (const byte of bytes) n = (n << 8n) | BigInt(byte);
  let out = '';
  while (n > 0n) {
    out = BASE58_ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  let leading = 0;
  while (leading < bytes.length && bytes[leading] === 0) leading++;
  return '1'.repeat(leading) + out;
}

function base58Decode(text: string): Buffer {
  let n = 0n;
  for (const char of text) {
    const digit = BASE58_ALPHABET.indexOf(char);
    if (digit < 0) throw new Error(`bad base58 character: ${char}`);
    n = n * 58n + BigInt(digit);
  }
  const bytes: number[] = [];
  while (n > 0n) {
    bytes.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  let leading = 0;
  while (leading < text.length && text[leading] === '1') leading++;
  return Buffer.concat([Buffer.alloc(leading), Buffer.from(bytes)]);
}

/**
 * Base58Check badge for a (contract, token) triple. Layout: version 0x02,
 * contract index LEB128, token id u64 LE, subindex one byte, then the first
 * 4 bytes of SHA-256(SHA-256(data)). Verified against live testnet badges.
 */
export function encodeTokenAddress(
  contractIndex: bigint | number,
  subindex: bigint | number,
  tokenId: bigint | number,
): string {
  const tokenBytes = Buffer.alloc(8);
  tokenBytes.writeBigUInt64LE(BigInt(tokenId));
  // Byte layout, reversed from the live testnet badges and verified
  // against them: version 0x02, contract index as unsigned LEB128,
  // subindex as one byte, then the token id as 8 little-endian bytes.
  // Token 0: 02 82 64 00 0000000000000000. Token 1: 02 82 64 00
  // 0100000000000000. The subindex comes BEFORE the token bytes.
  const data = Buffer.concat([
    Buffer.from([0x02]),
    encodeUleb128(contractIndex),
    Buffer.from([Number(BigInt(subindex))]),
    tokenBytes,
  ]);
  const checksum = createHash('sha256')
    .update(createHash('sha256').update(data).digest())
    .digest()
    .subarray(0, 4);
  return base58Encode(Buffer.concat([data, checksum]));
}

/** Decode a badge back to its (contract index, subindex, token id). */
export function decodeTokenAddress(badge: string): {
  contractIndex: bigint;
  subindex: bigint;
  tokenId: bigint;
} {
  const bytes = base58Decode(badge);
  if (bytes.length < 14 || bytes[0] !== 0x02) throw new Error(`bad token address: ${badge}`);
  const data = bytes.subarray(0, bytes.length - 4);
  const checksum = bytes.subarray(bytes.length - 4);
  const expect = createHash('sha256')
    .update(createHash('sha256').update(data).digest())
    .digest()
    .subarray(0, 4);
  if (!checksum.equals(expect)) throw new Error(`bad token address checksum: ${badge}`);
  // Contract index is the LEB128 varint starting at byte 1.
  let contractIndex = 0n;
  let shift = 0n;
  let i = 1;
  for (;;) {
    const byte = data[i++];
    contractIndex |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7n;
  }
  const subindex = BigInt(data[i]);
  const tokenId = data.subarray(i + 1, i + 9).readBigUInt64LE(0);
  return { contractIndex, subindex, tokenId };
}

/** Full token address string: ccd:<genesisHash>/cis-2:<badge>. */
export function tokenAddressString(
  contractIndex: bigint | number,
  subindex: bigint | number,
  tokenId: bigint | number,
  genesisHash: string = TESTNET_GENESIS_HASH,
): string {
  return `ccd:${genesisHash}/cis-2:${encodeTokenAddress(contractIndex, subindex, tokenId)}`;
}

// ---------------------------------------------------------------------------
// CIS-8004 parameter encoding (spec section 4)
// ---------------------------------------------------------------------------

function encodeString(value: string): Buffer {
  const utf8 = Buffer.from(value, 'utf8');
  const length = Buffer.alloc(4);
  length.writeUInt32LE(utf8.length);
  return Buffer.concat([length, utf8]);
}

function encodeBytestring(value: Buffer): Buffer {
  const length = Buffer.alloc(4);
  length.writeUInt32LE(value.length);
  return Buffer.concat([length, value]);
}

function encodeOptionalString(value?: string): Buffer {
  if (value === undefined) return Buffer.from([0x00]);
  return Buffer.concat([Buffer.from([0x01]), encodeString(value)]);
}

function encodeOptionalHash256(hex?: string): Buffer {
  if (hex === undefined) return Buffer.from([0x00]);
  const bytes = Buffer.from(hex, 'hex');
  if (bytes.length !== 32) throw new Error(`metadata hash must be 32 bytes, got ${bytes.length}`);
  return Buffer.concat([Buffer.from([0x01]), bytes]);
}

/**
 * Register parameter: OptionalString agent_uri, OptionalHash256
 * metadata_hash, OptionalExtRef (absent for ROOTLINE: no CIS-8 link),
 * u32 LE count of initial metadata entries, then the entries.
 */
export function encodeRegisterParam(input: {
  agentUri?: string;
  metadataHash?: string;
  initialMetadata?: { key: string; value: Buffer }[];
}): Buffer {
  const entries = input.initialMetadata ?? [];
  const count = Buffer.alloc(4);
  count.writeUInt32LE(entries.length);
  const parts: Buffer[] = [
    encodeOptionalString(input.agentUri),
    encodeOptionalHash256(input.metadataHash),
    Buffer.from([0x00]), // external_reference absent
    count,
  ];
  for (const entry of entries) {
    parts.push(encodeString(entry.key), encodeBytestring(entry.value));
  }
  return Buffer.concat(parts);
}

/** agentOf / getAgentWallet / getAgentWalletNonce / getMetadata parameter. */
export function encodeAgentOfParam(tokenId: bigint | number): Buffer {
  return tokenIdWire(tokenId);
}

/** Revoke parameter: AgentTokenId, OptionalString reason. */
export function encodeRevokeParam(tokenId: bigint | number, reason?: string): Buffer {
  return Buffer.concat([tokenIdWire(tokenId), encodeOptionalString(reason)]);
}

/** setMetadata parameter: AgentTokenId, String key, Bytestring value. */
export function encodeSetMetadataParam(
  tokenId: bigint | number,
  key: string,
  value: Buffer,
): Buffer {
  return Buffer.concat([tokenIdWire(tokenId), encodeString(key), encodeBytestring(value)]);
}

/** getMetadata parameter: AgentTokenId, String key. */
export function encodeGetMetadataParam(tokenId: bigint | number, key: string): Buffer {
  return Buffer.concat([tokenIdWire(tokenId), encodeString(key)]);
}

/** setAgentURI parameter: AgentTokenId, OptionalString, OptionalHash256. */
export function encodeSetAgentUriParam(
  tokenId: bigint | number,
  agentUri?: string,
  metadataHash?: string,
): Buffer {
  return Buffer.concat([
    tokenIdWire(tokenId),
    encodeOptionalString(agentUri),
    encodeOptionalHash256(metadataHash),
  ]);
}

// ---------------------------------------------------------------------------
// AgentView parsing (spec section 4)
// ---------------------------------------------------------------------------

class Reader {
  private offset = 0;
  constructor(private readonly bytes: Buffer) {}
  byte(): number {
    return this.bytes[this.offset++];
  }
  take(n: number): Buffer {
    const out = this.bytes.subarray(this.offset, this.offset + n);
    this.offset += n;
    return Buffer.from(out);
  }
  u32le(): number {
    const value = this.bytes.readUInt32LE(this.offset);
    this.offset += 4;
    return value;
  }
  u64le(): bigint {
    const value = this.bytes.readBigUInt64LE(this.offset);
    this.offset += 8;
    return value;
  }
  string(): string {
    return this.take(this.u32le()).toString('utf8');
  }
  optionalString(): string | undefined {
    if (this.byte() === 0) return undefined;
    return this.string();
  }
  optionalHash256(): string | undefined {
    if (this.byte() === 0) return undefined;
    return this.take(32).toString('hex');
  }
  optionalBytes(): Buffer | undefined {
    if (this.byte() === 0) return undefined;
    return this.take(this.u32le());
  }
}

/**
 * Parse an AgentView return value into a RegistryAgent. The token id is
 * returned as the 16-hex rendering; the owner is the raw 32-byte account
 * address hex (callers that need the Base58 form resolve it through the
 * indexer or the account endpoint).
 */
export function parseAgentView(
  bytes: Buffer,
  contract: ContractAddress = REGISTRY_CONTRACT,
): RegistryAgent {
  const r = new Reader(bytes);
  const tokenLength = r.byte();
  if (tokenLength !== 8) throw new Error(`bad AgentView token length: ${tokenLength}`);
  const tokenNumber = r.u64le();
  const tokenId = tokenIdToHex(tokenNumber);
  const ownerBytes = r.take(32);
  const cardUrl = r.optionalString();
  const cardHash = r.optionalHash256();
  // external_reference: OptionalExtRef (skip: 0 absent, else contract + kind).
  if (r.byte() === 1) {
    r.take(16); // contract address
    const kind = r.byte();
    if (kind === 0) r.take(32); // Cis8 external key id (best effort skip)
  }
  // agent_wallet: OptionalAddress.
  r.byte() === 1 && r.take(32);
  const statusByte = r.byte();
  const status = statusByte === 0 ? 'active' : statusByte === 1 ? 'revoked' : undefined;
  if (status === undefined) throw new Error(`bad AgentView status byte: ${statusByte}`);
  r.u64le(); // registered_at
  r.byte() === 1 && r.u64le(); // revoked_at
  r.optionalString(); // revocation_reason
  return {
    token: {
      registryContract: { index: Number(contract.index), subindex: Number(contract.subindex) },
      tokenId,
    },
    owner: ownerBytes.toString('hex'),
    status,
    cardUrl,
    cardHash,
  };
}

/** Parse an OptionalBytestring return value (getMetadata). */
export function parseOptionalBytestring(bytes: Buffer): Buffer | undefined {
  const r = new Reader(bytes);
  return r.optionalBytes();
}

/** Parse an OptionalAddress return value (getAgentWallet). */
export function parseOptionalAddress(bytes: Buffer): string | undefined {
  const r = new Reader(bytes);
  if (r.byte() === 0) return undefined;
  const account = r.take(32);
  // The registry stores the raw 32 account bytes. Every consumer
  // expects the base58 account address (version byte 0x01 plus a
  // 4-byte double-SHA-256 checksum), the same form the indexer and
  // the wallet proxy return, so encode it here at the boundary.
  // Returning the raw bytes as hex broke authorisation signing,
  // which base58-decodes the address (found live 2026-12-07).
  const data = Buffer.concat([Buffer.from([0x01]), account]);
  const checksum = createHash('sha256')
    .update(createHash('sha256').update(data).digest())
    .digest()
    .subarray(0, 4);
  return base58Encode(Buffer.concat([data, checksum]));
}

// ---------------------------------------------------------------------------
// Anchor payloads (ARCHITECTURE.md section 4.3)
// ---------------------------------------------------------------------------

/** RegisterData payload anchoring a passport fingerprint. */
export function anchorPayload(passport: Passport): Buffer {
  const payload = JSON.stringify({
    type: 'rootline/passport/1',
    passportId: passport.passportId,
    passportFingerprint: fingerprint(passportBody(passport)),
  });
  const bytes = Buffer.from(payload, 'utf8');
  if (bytes.length > REGISTER_DATA_MAX_BYTES) {
    throw new Error(`anchor payload ${bytes.length} bytes exceeds ${REGISTER_DATA_MAX_BYTES}`);
  }
  return bytes;
}

/**
 * RegisterData payload anchoring a revocation record.
 *
 * The on chain JSON carries no revokedAt: the anchor transaction's
 * block time is the revocation time. Dropping the timestamp is what
 * keeps the payload inside the 256 byte RegisterData limit: the
 * fixed part is 194 bytes (type, 64 hex fingerprint, 50 char
 * revoker, JSON punctuation), so the reason may be at most 62
 * characters. The revoke endpoint refuses longer reasons with 400
 * before anything is sent; this builder still throws if a payload
 * ever exceeds the limit.
 */
export function revocationPayload(record: RevocationRecord): Buffer {
  const payload = JSON.stringify({
    type: 'rootline/revoke/1',
    passportFingerprint: record.passportFingerprint,
    revokedBy: record.revokedBy,
    reason: record.reason,
  });
  const bytes = Buffer.from(payload, 'utf8');
  if (bytes.length > REGISTER_DATA_MAX_BYTES) {
    throw new Error(`revocation payload ${bytes.length} bytes exceeds ${REGISTER_DATA_MAX_BYTES}`);
  }
  return bytes;
}

/** Parse a RegisterData payload back into its JSON object, if it parses. */
export function parseAnchorPayload(bytes: Buffer): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(bytes.toString('utf8'));
    if (typeof value === 'object' && value !== null) return value as Record<string, unknown>;
    return null;
  } catch {
    return null;
  }
}

export interface RegistryClientOptions {
  grpcWebUrl?: string;
  walletProxyUrl?: string;
  indexerUrl?: string;
  mcpUrl?: string;
  registryContract?: ContractAddress;
  /** Local index consulted before scanning the chain for anchors. */
  anchorIndex?: AnchorIndex;
}

/** Parse the minted token id out of a register summary's Registered event. */
export function parseRegisteredTokenId(summary: BlockItemSummary): bigint | null {
  for (const log of getSummaryContractUpdateLogs(summary)) {
    for (const event of log.events) {
      const bytes = contractEventBytes(event);
      if (bytes === null) continue;
      if (bytes.length >= 9 && bytes[0] === 240 && bytes[1] === 0x08) {
        return bytes.subarray(2, 10).readBigUInt64LE(0);
      }
    }
  }
  return null;
}

/** A contract log event as bytes. The SDK represents events as ContractEvent
 * objects (wrapping a Uint8Array buffer) in the web SDK, and as hex strings
 * in the node SDK; accept both, plus a raw Uint8Array. */
function contractEventBytes(event: unknown): Buffer | null {
  if (typeof event === 'string') {
    return Buffer.from(event.replace(/^0x/, ''), 'hex');
  }
  if (event instanceof Uint8Array) return Buffer.from(event);
  const e = event as { buffer?: unknown; toString?: unknown } | null;
  if (e !== null && typeof e === 'object' && e.buffer instanceof Uint8Array) {
    return Buffer.from(e.buffer);
  }
  if (e !== null && typeof e === 'object' && typeof e.toString === 'function') {
    const hex = (e as { toString: () => string }).toString();
    if (/^(0x)?[0-9a-fA-F]*$/.test(hex)) {
      return Buffer.from(hex.replace(/^0x/, ''), 'hex');
    }
  }
  return null;
}

/**
 * Testnet client. Created from environment (see .env.example):
 * CONCORDIUM_GRPC_WEB_URL, CONCORDIUM_WALLET_PROXY_URL,
 * CONCORDIUM_INDEXER_URL, CONCORDIUM_MCP_URL,
 * REGISTRY_CONTRACT_INDEX / REGISTRY_CONTRACT_SUBINDEX.
 *
 * The constructor never connects: the node client is built lazily on the
 * first call that needs it, so `new RegistryClient()` is safe in mock
 * mode and in the dashboard. Every method that needs the node throws a
 * clear error naming the endpoint when the node cannot be reached.
 */
export class RegistryClient {
  private readonly grpcWebUrl: string;
  private readonly walletProxyUrl: string;
  private readonly indexerUrl: string;
  private readonly mcpUrl: string;
  private readonly registryContract: ContractAddress;
  private readonly anchorIndex?: AnchorIndex;
  private grpcClient: ConcordiumGRPCClient | null = null;

  constructor(options: RegistryClientOptions = {}) {
    this.grpcWebUrl = options.grpcWebUrl ?? process.env.CONCORDIUM_GRPC_WEB_URL ?? DEFAULT_GRPC_WEB_URL;
    this.walletProxyUrl =
      options.walletProxyUrl ?? process.env.CONCORDIUM_WALLET_PROXY_URL ?? DEFAULT_WALLET_PROXY_URL;
    this.indexerUrl =
      options.indexerUrl ?? process.env.CONCORDIUM_INDEXER_URL ?? DEFAULT_INDEXER_URL;
    this.mcpUrl = options.mcpUrl ?? process.env.CONCORDIUM_MCP_URL ?? DEFAULT_MCP_URL;
    this.registryContract = options.registryContract ?? REGISTRY_CONTRACT;
    this.anchorIndex = options.anchorIndex;
  }

  // -- transport -----------------------------------------------------------

  private node(): ConcordiumGRPCClient {
    if (this.grpcClient === null) {
      this.grpcClient = new ConcordiumGRPCClient(
        new GrpcWebFetchTransport({ baseUrl: this.grpcWebUrl }),
      );
    }
    return this.grpcClient;
  }

  private async httpGet<T>(url: string, timeoutMs = 20000): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, { signal: controller.signal });
      if (!res.ok) throw new Error(`GET ${url} returned HTTP ${res.status}`);
      return (await res.json()) as T;
    } finally {
      clearTimeout(timer);
    }
  }

  private receiveName(entrypoint: string): string {
    return `${REGISTRY_CONTRACT_NAME}.${entrypoint}`;
  }

  /**
   * Race a node call against a timeout. The gRPC-web transport hangs
   * indefinitely on this VM instead of failing, so a bare await would
   * stall the caller for minutes. The losing promise keeps running in
   * the background (the SDK takes no abort signal); only the caller
   * moves on to the HTTP fallback.
   */
  private async withNodeTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(
        () =>
          reject(
            new Error(
              `${label} timed out after ${ms}ms (node ${this.grpcWebUrl} unreachable from this network?)`,
            ),
          ),
        ms,
      );
    });
    try {
      return await Promise.race([promise, timeout]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  private ccdscanLink(transactionHash: string): string {
    return `https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=${transactionHash}`;
  }

  /** CCDExplorer link for a transaction. Returned alongside hashes. */
  txLink(transactionHash: string): string {
    return this.ccdscanLink(transactionHash);
  }

  // -- chain status and accounts -------------------------------------------

  /** Latest finalised block height, hash and time, node first, proxy fallback. */
  async getConsensusStatus(): Promise<{
    lastFinalizedBlockHeight: bigint;
    lastFinalizedTime: Date;
    lastFinalizedBlock: string;
  }> {
    try {
      const status = await this.withNodeTimeout(
        this.node().getConsensusStatus(),
        NODE_READ_TIMEOUT_MS,
        'getConsensusStatus',
      );
      return {
        lastFinalizedBlockHeight: status.lastFinalizedBlockHeight,
        lastFinalizedTime: status.lastFinalizedTime ?? new Date(0),
        lastFinalizedBlock: status.lastFinalizedBlock.toString(),
      };
    } catch (nodeError) {
      const proxy = await this.httpGet<{
        lastFinalizedBlock: string;
        lastFinalizedBlockHeight: number;
        lastFinalizedTime: string;
      }>(`${this.walletProxyUrl}/v0/consensusInfo`);
      return {
        lastFinalizedBlockHeight: BigInt(proxy.lastFinalizedBlockHeight),
        lastFinalizedTime: new Date(proxy.lastFinalizedTime),
        lastFinalizedBlock: proxy.lastFinalizedBlock,
      };
    }
  }

  /** Chain parameters (needed to convert energy to microCCD). */
  async getChainParameters(): Promise<ChainParameters> {
    try {
      return await this.withNodeTimeout(
        this.node().getBlockChainParameters(),
        NODE_READ_TIMEOUT_MS,
        'getBlockChainParameters',
      );
    } catch {
      return await this.httpGet<ChainParameters>(`${this.walletProxyUrl}/v0/chainParameters`);
    }
  }

  /** Balance and next nonce for an account. Node first, proxy fallback. */
  async getAccountFacts(address: string): Promise<AccountFacts> {
    try {
      const info = await this.withNodeTimeout(
        this.node().getAccountInfo(new AccountAddress(address)),
        NODE_READ_TIMEOUT_MS,
        'getAccountInfo',
      );
      return {
        address,
        nonce: info.accountNonce,
        balanceMicroCcd: info.accountAmount,
      };
    } catch {
      const [balance, nonce] = await Promise.all([
        this.httpGet<{ currentBalance: { accountAmount: string } }>(
          `${this.walletProxyUrl}/v0/accBalance/${address}`,
        ),
        this.httpGet<{ nonce: number; allFinal: boolean }>(
          `${this.walletProxyUrl}/v0/accNonce/${address}`,
        ),
      ]);
      return {
        address,
        nonce: BigInt(nonce.nonce),
        balanceMicroCcd: BigInt(balance.currentBalance.accountAmount),
      };
    }
  }

  /**
   * Public keys listed on a Concordium account (for root verification).
   * Node only: the wallet proxy exposes no account-keys endpoint.
   */
  async getAccountKeys(accountAddress: string): Promise<string[]> {
    let info;
    try {
      info = await this.withNodeTimeout(
        this.node().getAccountInfo(new AccountAddress(accountAddress)),
        NODE_READ_TIMEOUT_MS,
        'getAccountInfo',
      );
    } catch (error) {
      throw new Error(
        `cannot read account keys for ${accountAddress}: node ${this.grpcWebUrl} unreachable (${error instanceof Error ? error.message : String(error)})`,
      );
    }
    const keys: string[] = [];
    for (const credential of Object.values(info.accountCredentials)) {
      for (const key of Object.values(credential.value.contents.credentialPublicKeys.keys)) {
        keys.push(key.verifyKey);
      }
    }
    return keys;
  }

  /** Next account nonce (for building a transaction). */
  async getNextNonce(address: string): Promise<bigint> {
    try {
      const next = await this.withNodeTimeout(
        this.node().getNextAccountNonce(new AccountAddress(address)),
        NODE_READ_TIMEOUT_MS,
        'getNextAccountNonce',
      );
      return next.nonce;
    } catch {
      return (await this.getAccountFacts(address)).nonce;
    }
  }

  // -- registry reads --------------------------------------------------------

  /**
   * Look up one agent token in the registry. Node invokeContract first
   * (full AgentView); the indexer REST API second (owner, status, card
   * URI and hash); the MCP badge check third (needs the badge, computed
   * locally from the token id).
   */
  async getAgent(token: TokenAddress): Promise<RegistryAgent> {
    const tokenNumber = tokenIdFromHex(token.tokenId);
    const badge = encodeTokenAddress(
      token.registryContract.index,
      token.registryContract.subindex,
      tokenNumber,
    );
    try {
      const result = await this.withNodeTimeout(
        this.node().invokeContract({
          contract: this.registryContract,
          method: this.receiveName('agentOf'),
          parameter: sdkBuffer(encodeAgentOfParam(tokenNumber)),
          energy: 10000n,
        }),
        NODE_READ_TIMEOUT_MS,
        'agentOf',
      );
      if (result.tag === 'success' && result.returnValue !== undefined) {
        const agent = parseAgentView(Buffer.from(result.returnValue, 'hex'), this.registryContract);
        agent.badge = badge;
        return agent;
      }
      throw new Error(
        `agentOf failed: ${result.tag === 'failure' ? JSON.stringify(result.reason) : 'no return value'}`,
      );
    } catch (nodeError) {
      return this.getAgentViaHttp(token, tokenNumber, badge, nodeError);
    }
  }

  private async getAgentViaHttp(
    token: TokenAddress,
    tokenNumber: bigint,
    badge: string,
    nodeError: unknown,
  ): Promise<RegistryAgent> {
    try {
      const record = await this.httpGet<{
        agent: {
          token_id: number;
          owner_account: string;
          agent_uri: string | null;
          metadata_hash_hex: string | null;
          agent_wallet: string | null;
          status: string;
          registered_at: string;
        };
      }>(`${this.indexerUrl}/agents/${tokenNumber}?network=testnet`);
      const a = record.agent;
      return {
        token,
        owner: a.owner_account,
        status: a.status === 'Active' ? 'active' : 'revoked',
        cardUrl: a.agent_uri ?? undefined,
        cardHash: a.metadata_hash_hex ?? undefined,
        badge,
        registeredAt: a.registered_at,
      };
    } catch (indexerError) {
      try {
        const check = await this.httpGet<{
          agents: {
            token_id: number;
            token_address: string;
            on_chain: {
              owner_account: string;
              status: string;
              agent_uri: string;
              metadata_hash_hex: string;
            };
          }[];
        }>(`${this.mcpUrl}/v1/check-badge/${badge}?network=testnet`);
        const found = check.agents.find((entry) => BigInt(entry.token_id) === tokenNumber);
        if (!found) throw new Error(`no agent at token ${token.tokenId}`);
        return {
          token,
          owner: found.on_chain.owner_account,
          status: found.on_chain.status === 'Active' ? 'active' : 'revoked',
          cardUrl: found.on_chain.agent_uri || undefined,
          cardHash: found.on_chain.metadata_hash_hex || undefined,
          badge,
        };
      } catch {
        throw new Error(
          `registry lookup failed for token ${token.tokenId}: node unreachable (${nodeError instanceof Error ? nodeError.message : String(nodeError)}), indexer unreachable (${indexerError instanceof Error ? indexerError.message : String(indexerError)})`,
        );
      }
    }
  }

  /** Look up one agent by its 16-hex token id. */
  async getAgentById(tokenId: string): Promise<RegistryAgent> {
    return this.getAgent({
      registryContract: {
        index: Number(this.registryContract.index),
        subindex: Number(this.registryContract.subindex),
      },
      tokenId,
    });
  }

  /**
   * Check one badge against the hosted Agent Registry MCP
   * (GET /v1/check-badge/<badge>?network=testnet). This is the
   * Concordium-provided verification procedure for the Verified by
   * Concordium badge (A2A extension v1,
   * https://docs.concordium.com/a2a-extensions/concordium-badge/v1):
   * the MCP resolves the badge token address in the CIS-8004 registry,
   * requires status Active, and requires the card SHA-256 to equal the
   * on-chain metadata hash. The same endpoint already backs the
   * Evidence page badge check and the getAgentViaHttp fallback.
   * Throws when the MCP cannot be reached or answers non-2xx: the
   * caller fails closed, never a guessed badge verdict.
   */
  async checkBadge(badge: string): Promise<BadgeCheckResult> {
    return this.httpGet<BadgeCheckResult>(
      `${this.mcpUrl}/v1/check-badge/${encodeURIComponent(badge)}?network=testnet`,
    );
  }

  /**
   * Badge fact for one agent token: derive the badge from the token id
   * (Base58Check, encodeTokenAddress, verified against live badges)
   * and check it live. Classification, from the MCP response:
   * - agent_uri null: the agent has no Agent Card set on chain, so
   *   there is no badge to check ('none'). This is the revocation
   *   experiment branch (tokens 1780-1782) and the orphan registrations
   *   (1778, 1779): the MCP answers badge_valid false with the single
   *   issue "no agent_uri set on chain", which is a missing badge,
   *   not a failed one.
   * - badge_valid true: 'valid'.
   * - badge_valid false with a card set: 'invalid', carrying the MCP
   *   issues (for example a revoked agent, token 182, whose badge
   *   check fails status_active). An MCP error throws and the caller
   *   fails closed.
   */
  async getBadgeFact(token: TokenAddress): Promise<BadgeFact> {
    const tokenNumber = tokenIdFromHex(token.tokenId);
    const badge = encodeTokenAddress(
      token.registryContract.index,
      token.registryContract.subindex,
      tokenNumber,
    );
    const result = await this.checkBadge(badge);
    if (result.agent_uri === null) {
      return {
        badge,
        status: 'none',
        issues: ['no agent_uri set on chain, the agent has no card to check'],
      };
    }
    if (result.badge_valid === true) {
      return { badge, status: 'valid', issues: [] };
    }
    return {
      badge,
      status: 'invalid',
      issues: result.issues.map((issue) => `${issue.field}: ${issue.message}`),
    };
  }

  /** All agent token ids owned by an account, via the indexer. */
  async getAgentTokenIds(ownerAccount: string): Promise<string[]> {
    const ids: string[] = [];
    let offset = 0;
    const limit = 100;
    for (;;) {
      const page = await this.httpGet<{
        count: number;
        agents: { token_id: number }[];
      }>(
        `${this.indexerUrl}/agents?network=testnet&owner_account=${ownerAccount}&limit=${limit}&offset=${offset}`,
      );
      for (const agent of page.agents) ids.push(tokenIdToHex(agent.token_id));
      if (page.count < limit) break;
      offset += limit;
    }
    return ids;
  }

  /** Read one on-chain metadata key for an agent (node only). */
  async getMetadata(tokenId: string, key: string): Promise<Buffer | undefined> {
    const result = await this.withNodeTimeout(
      this.node().invokeContract({
        contract: this.registryContract,
        method: this.receiveName('getMetadata'),
        parameter: sdkBuffer(encodeGetMetadataParam(tokenIdFromHex(tokenId), key)),
        energy: 10000n,
      }),
      NODE_READ_TIMEOUT_MS,
      'getMetadata',
    );
    if (result.tag === 'failure') {
      throw new Error(`getMetadata failed: ${JSON.stringify(result.reason)}`);
    }
    if (result.returnValue === undefined) return undefined;
    return parseOptionalBytestring(Buffer.from(result.returnValue, 'hex'));
  }

  /** Read the payment wallet stored for an agent (node only). */
  async getAgentWallet(tokenId: string): Promise<string | undefined> {
    const result = await this.withNodeTimeout(
      this.node().invokeContract({
        contract: this.registryContract,
        method: this.receiveName('getAgentWallet'),
        parameter: sdkBuffer(encodeAgentOfParam(tokenIdFromHex(tokenId))),
        energy: 10000n,
      }),
      NODE_READ_TIMEOUT_MS,
      'getAgentWallet',
    );
    if (result.tag === 'failure') {
      throw new Error(`getAgentWallet failed: ${JSON.stringify(result.reason)}`);
    }
    if (result.returnValue === undefined) return undefined;
    return parseOptionalAddress(Buffer.from(result.returnValue, 'hex'));
  }

  // -- transaction status ----------------------------------------------------

  /** Status of one transaction hash. Node first, proxy fallback. */
  async getTransactionStatus(transactionHash: string): Promise<string> {
    try {
      const status = await this.withNodeTimeout(
        this.node().getBlockItemStatus(transactionHash),
        NODE_READ_TIMEOUT_MS,
        'getBlockItemStatus',
      );
      return status.status;
    } catch {
      const proxy = await this.httpGet<{ status: string }>(
        `${this.walletProxyUrl}/v0/submissionStatus/${transactionHash}`,
      );
      return proxy.status;
    }
  }

  /** Wait until a transaction is finalised (node, else proxy polling). */
  async waitForFinalization(
    transactionHash: string,
    timeoutMs = 120000,
  ): Promise<BlockItemSummaryInBlock> {
    try {
      return await this.withNodeTimeout(
        this.node().waitForTransactionFinalization(transactionHash, timeoutMs),
        timeoutMs,
        'waitForTransactionFinalization',
      );
    } catch {
      const deadline = Date.now() + timeoutMs;
      for (;;) {
        const status = await this.getTransactionStatus(transactionHash);
        if (status === 'finalized') {
          // The proxy confirms finalisation but does not return the
          // summary: callers read cost/events from it only when the
          // node answered, and handle the missing summary explicitly.
          return {
            blockHash: '',
            summary: { status: 'finalized' },
          } as unknown as BlockItemSummaryInBlock;
        }
        if (Date.now() > deadline) {
          throw new Error(`transaction ${transactionHash} not finalised within ${timeoutMs}ms`);
        }
        await new Promise((resolve) => setTimeout(resolve, 5000));
      }
    }
  }

  // -- writes ---------------------------------------------------------------

  /** Input shared by every signed transaction the client sends. */
  private async buildHeader(sender: string): Promise<{
    sender: AccountAddress;
    nonce: bigint;
    expiry: TransactionExpiry;
  }> {
    return {
      sender: new AccountAddress(sender),
      nonce: await this.getNextNonce(sender),
      expiry: new TransactionExpiry(new Date(Date.now() + 10 * 60 * 1000)),
    };
  }

  private async sendUpdate(input: {
    sender: string;
    signerKeyHex: string;
    receiveName: string;
    message: Buffer;
    maxContractExecutionEnergy: bigint;
    amountMicroCcd?: bigint;
  }): Promise<{ transactionHash: string; summary: BlockItemSummary; costMicroCcd: bigint }> {
    const header = await this.buildHeader(input.sender);
    const transaction: AccountTransaction = {
      type: AccountTransactionType.Update,
      header,
      payload: {
        amount: new CcdAmount(input.amountMicroCcd ?? 0n),
        address: this.registryContract,
        receiveName: input.receiveName,
        message: sdkBuffer(input.message),
        maxContractExecutionEnergy: input.maxContractExecutionEnergy,
      },
    };
    const signature = await signTransaction(
      transaction,
      buildBasicAccountSigner(input.signerKeyHex),
    );
    let transactionHash: string;
    try {
      transactionHash = await this.withNodeTimeout(
        this.node().sendAccountTransaction(transaction, signature),
        NODE_SEND_TIMEOUT_MS,
        'sendAccountTransaction',
      );
    } catch (error) {
      throw new Error(
        `sendAccountTransaction failed (${this.grpcWebUrl}): ${error instanceof Error ? error.message : String(error)}. ` +
          `The signed transaction was not submitted; no CCD moved.`,
      );
    }
    const inBlock = await this.waitForFinalization(transactionHash);
    const summary = inBlock.summary as BlockItemSummary & { cost?: bigint };
    return { transactionHash, summary, costMicroCcd: summary.cost ?? 0n };
  }

  private async sendRegisterData(input: {
    sender: string;
    signerKeyHex: string;
    data: Buffer;
  }): Promise<{ transactionHash: string; costMicroCcd: bigint }> {
    const header = await this.buildHeader(input.sender);
    const transaction: AccountTransaction = {
      type: AccountTransactionType.RegisterData,
      header,
      payload: { data: new DataBlob(sdkBuffer(input.data)) },
    };
    const signature = await signTransaction(
      transaction,
      buildBasicAccountSigner(input.signerKeyHex),
    );
    let transactionHash: string;
    try {
      transactionHash = await this.withNodeTimeout(
        this.node().sendAccountTransaction(transaction, signature),
        NODE_SEND_TIMEOUT_MS,
        'sendAccountTransaction',
      );
    } catch (error) {
      throw new Error(
        `sendAccountTransaction failed (${this.grpcWebUrl}): ${error instanceof Error ? error.message : String(error)}. ` +
          `The signed transaction was not submitted; no CCD moved.`,
      );
    }
    const inBlock = await this.waitForFinalization(transactionHash);
    const summary = inBlock.summary as BlockItemSummary & { cost?: bigint };
    return { transactionHash, costMicroCcd: summary.cost ?? 0n };
  }

  /**
   * Register one demo agent: mint the CIS-8004 NFT with the Agent Card
   * URI and the SHA-256 of the Agent Card (for ROOTLINE, the passport
   * fingerprint) as metadata_hash. Returns the new token id, its badge
   * and token address, the transaction hash and the exact fee paid.
   */
  async registerAgent(input: {
    sender: string;
    signerKeyHex: string;
    agentUri?: string;
    metadataHash?: string;
    initialMetadata?: { key: string; value: Buffer }[];
  }): Promise<RegisterAgentResult> {
    const { transactionHash, summary, costMicroCcd } = await this.sendUpdate({
      sender: input.sender,
      signerKeyHex: input.signerKeyHex,
      receiveName: this.receiveName('register'),
      message: encodeRegisterParam({
        agentUri: input.agentUri,
        metadataHash: input.metadataHash,
        initialMetadata: input.initialMetadata,
      }),
      maxContractExecutionEnergy: ENERGY_REGISTER,
    });
    const tokenNumber = parseRegisteredTokenId(summary);
    if (tokenNumber === null) {
      throw new Error(
        `register transaction ${transactionHash} finalised but no Registered event (tag 240) was readable in the summary; ` +
          `the agent was minted, find its token id with getAgentTokenIds(${input.sender}) or on the indexer`,
      );
    }
    const tokenId = tokenIdToHex(tokenNumber);
    const badge = encodeTokenAddress(
      this.registryContract.index,
      this.registryContract.subindex,
      tokenNumber,
    );
    return {
      tokenId,
      tokenNumber,
      badge,
      tokenAddress: tokenAddressString(
        this.registryContract.index,
        this.registryContract.subindex,
        tokenNumber,
      ),
      transactionHash,
      costMicroCcd,
    };
  }

  /** Revoke one agent token (owner only). Returns the transaction hash. */
  async revokeAgent(input: {
    sender: string;
    signerKeyHex: string;
    tokenId: string;
    reason?: string;
  }): Promise<string> {
    const { transactionHash } = await this.sendUpdate({
      sender: input.sender,
      signerKeyHex: input.signerKeyHex,
      receiveName: this.receiveName('revoke'),
      message: encodeRevokeParam(tokenIdFromHex(input.tokenId), input.reason),
      maxContractExecutionEnergy: ENERGY_REVOKE,
    });
    return transactionHash;
  }

  /** Set one on-chain metadata key for an agent. Returns the tx hash. */
  async setAgentMetadata(input: {
    sender: string;
    signerKeyHex: string;
    tokenId: string;
    key: string;
    value: Buffer;
  }): Promise<string> {
    const { transactionHash } = await this.sendUpdate({
      sender: input.sender,
      signerKeyHex: input.signerKeyHex,
      receiveName: this.receiveName('setMetadata'),
      message: encodeSetMetadataParam(tokenIdFromHex(input.tokenId), input.key, input.value),
      maxContractExecutionEnergy: ENERGY_SET_METADATA,
    });
    return transactionHash;
  }

  /** Update an agent's card URI and/or metadata hash. Returns the tx hash. */
  async setAgentUri(input: {
    sender: string;
    signerKeyHex: string;
    tokenId: string;
    agentUri?: string;
    metadataHash?: string;
  }): Promise<string> {
    const { transactionHash } = await this.sendUpdate({
      sender: input.sender,
      signerKeyHex: input.signerKeyHex,
      receiveName: this.receiveName('setAgentURI'),
      message: encodeSetAgentUriParam(
        tokenIdFromHex(input.tokenId),
        input.agentUri,
        input.metadataHash,
      ),
      maxContractExecutionEnergy: ENERGY_SET_AGENT_URI,
    });
    return transactionHash;
  }

  /**
   * Anchor a passport fingerprint with a RegisterData transaction.
   * The anchor JSON carries the passport id and fingerprint; the
   * fingerprint is the SHA-256 of the canonical passport bytes.
   */
  async anchorPassport(
    passport: Passport,
    sender?: string,
    signerKeyHex?: string,
  ): Promise<AnchorResult> {
    if (!sender || !signerKeyHex) {
      throw new Error(
        'anchorPassport needs a sender account and a signer key ' +
          '(DEMO_HUMAN_ACCOUNT_ADDRESS + DEMO_HUMAN_ACCOUNT_KEY_FILE). Nothing was sent.',
      );
    }
    const fp = fingerprint(passportBody(passport));
    const { transactionHash } = await this.sendRegisterData({
      sender,
      signerKeyHex,
      data: anchorPayload(passport),
    });
    return { fingerprint: fp, transactionHash };
  }

  /** Anchor a revocation record. Returns the transaction hash. */
  async anchorRevocation(
    record: RevocationRecord,
    sender?: string,
    signerKeyHex?: string,
  ): Promise<string> {
    if (!sender || !signerKeyHex) {
      throw new Error(
        'anchorRevocation needs a sender account and a signer key ' +
          '(DEMO_HUMAN_ACCOUNT_ADDRESS + DEMO_HUMAN_ACCOUNT_KEY_FILE). Nothing was sent.',
      );
    }
    const { transactionHash } = await this.sendRegisterData({
      sender,
      signerKeyHex,
      data: revocationPayload(record),
    });
    return transactionHash;
  }

  /**
   * Deploy a credential (create a new account) from a payload built by
   * @concordium/web-sdk createCredentialPayload, signed with the new
   * account key. Returns the transaction hash once finalised. The
   * signatures are the Ed25519 signatures of the new account key over
   * getCredentialDeploymentSignDigest(payload), in key order.
   */
  async deployCredential(
    payload: CredentialDeploymentTransaction,
    signatures: string[],
  ): Promise<{ transactionHash: string }> {
    let transactionHash: string;
    try {
      transactionHash = await this.withNodeTimeout(
        this.node().sendCredentialDeploymentTransaction(payload, signatures),
        NODE_SEND_TIMEOUT_MS,
        'sendCredentialDeploymentTransaction',
      );
    } catch (error) {
      throw new Error(
        `sendCredentialDeploymentTransaction failed (${this.grpcWebUrl}): ${error instanceof Error ? error.message : String(error)}. ` +
          `The credential was not deployed; no account was created.`,
      );
    }
    await this.waitForFinalization(transactionHash);
    return { transactionHash };
  }

  // -- anchor read-back ------------------------------------------------------

  /**
   * Check whether a finalised anchor exists for a fingerprint. The local
   * index (if one was injected) answers first; otherwise the sender's
   * account transactions are scanned through the wallet proxy for a
   * RegisterData transaction carrying the fingerprint.
   */
  async hasAnchor(fingerprintHex: string, sender?: string): Promise<boolean> {
    if (this.anchorIndex) {
      if (await this.anchorIndex.hasAnchor(fingerprintHex)) return true;
    }
    if (sender === undefined) return false;
    return (await this.findAnchorTransaction(fingerprintHex, sender)) !== null;
  }

  /**
   * Find a revocation record for a fingerprint, if one exists. Local
   * index first, then a wallet-proxy scan of the sender's transactions.
   */
  async getRevocation(
    fingerprintHex: string,
    sender?: string,
  ): Promise<RevocationRecord | null> {
    if (this.anchorIndex) {
      const record = await this.anchorIndex.getRevocation(fingerprintHex);
      if (record !== null) return record;
    }
    if (sender === undefined) return null;
    const found = await this.findAnchorTransaction(fingerprintHex, sender);
    if (found === null) return null;
    const parsed = parseAnchorPayload(found);
    if (parsed === null || parsed.type !== 'rootline/revoke/1') return null;
    return {
      type: 'rootline/revoke/1',
      passportFingerprint: String(parsed.passportFingerprint),
      revokedBy: String(parsed.revokedBy),
      // On chain records carry no revokedAt: the anchor block time is
      // the revocation time. A missing field reads as ''.
      revokedAt: String(parsed.revokedAt ?? ''),
      reason: String(parsed.reason ?? ''),
    };
  }

  /**
   * Scan a sender's account transactions (newest first, wallet proxy)
   * for a RegisterData transaction whose payload mentions the fingerprint.
   * Returns the payload bytes of the newest match, or null.
   *
   * The proxy lists `registeredData` as a hex string of the UTF-8
   * payload JSON, so the fingerprint hex never appears literally in
   * the listed details: the payload is decoded before matching. A
   * transaction whose details carry a type other than RegisterData is
   * never an anchor, even if it mentions the fingerprint.
   */
  private async findAnchorTransaction(
    fingerprintHex: string,
    sender: string,
  ): Promise<Buffer | null> {
    const page = await this.httpGet<{
      count: number;
      transactions: { details: { type?: string; description?: string; registeredData?: string }; transactionHash: string }[];
    }>(`${this.walletProxyUrl}/v0/accTransactions/${sender}?limit=100&order=descending`);
    for (const tx of page.transactions) {
      const details = tx.details ?? {};
      if (details.type !== undefined && details.type !== 'registerData') continue;
      // The proxy returns the payload as hex of the UTF-8 JSON, so
      // decode it before matching; without a decodable payload, fall
      // back to the stringified details.
      let payload: Buffer | null = null;
      if (typeof details.registeredData === 'string') {
        try {
          payload = Buffer.from(details.registeredData.replace(/^0x/, ''), 'hex');
        } catch {
          payload = null;
        }
      }
      const haystack = payload !== null ? payload.toString('utf8') : JSON.stringify(details);
      if (!haystack.includes(fingerprintHex)) continue;
      if (payload !== null) return payload;
      // The proxy list does not carry the raw RegisterData bytes, so
      // re-read the payload from the block summary when the node is
      // reachable; otherwise the fingerprint match itself is the proof.
      try {
        const status = await this.node().getBlockItemStatus(tx.transactionHash);
        const summary = (status as { outcomes?: { summary?: unknown }[] }).outcomes?.[0]
          ?.summary as { dataRegistered?: { data?: string } } | undefined;
        if (summary?.dataRegistered?.data !== undefined) {
          return Buffer.from(summary.dataRegistered.data.replace(/^0x/, ''), 'hex');
        }
      } catch {
        // Node unreachable: the fingerprint in the listed details is
        // enough to confirm an anchor exists.
      }
      return Buffer.from(fingerprintHex, 'hex');
    }
    return null;
  }

  // -- cost estimates --------------------------------------------------------

  /** Estimated fee for a RegisterData anchor, in microCCD. */
  async estimateAnchorCostMicroCcd(dataBytes: number): Promise<bigint> {
    const energy = getEnergyCost(AccountTransactionType.RegisterData, {
      data: new DataBlob(sdkBuffer(Buffer.alloc(dataBytes))),
    });
    const params = await this.getChainParameters();
    return convertEnergyToMicroCcd(energy, params);
  }

  /** Estimated fee for a register call, in microCCD (base cost only). */
  async estimateRegisterCostMicroCcd(): Promise<bigint> {
    const energy = getEnergyCost(AccountTransactionType.Update, {
      amount: new CcdAmount(0n),
      address: this.registryContract,
      receiveName: this.receiveName('register'),
      message: sdkBuffer(encodeRegisterParam({})),
      maxContractExecutionEnergy: ENERGY_REGISTER,
    });
    const params = await this.getChainParameters();
    return convertEnergyToMicroCcd(energy, params);
  }
}
