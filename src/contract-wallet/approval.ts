/**
 * Signed spending authorisations: the bridge between the off-chain
 * ROOTLINE verifier and the on-chain contract wallet.
 *
 * Flow: agent requests a purchase -> the verifier checks the passport
 * chain (delegation, attenuation, badge, and CURRENT revocation data
 * under the finalized-block snapshot freshness rule) -> the verifier
 * SIGNS an authorisation -> the contract verifies the signature and
 * enforces its own spending limits -> the payment settles only after
 * both checks.
 *
 * Every authorisation binds ALL of: the Concordium network (genesis
 * block hash) and the contract address (prevents cross-network and
 * cross-contract replay), the wallet identifier, the agent identifier,
 * the permitted action, the exact amount and the recipient, a unique
 * nonce, the expiry timestamp, and the order/resource identifier where
 * applicable (the dataset id for a merchant purchase). The contract
 * verifies the signature against its stored trusted issuer public key
 * and pays ONLY the authorised recipient: recipient binding is in the
 * signed payload. A standing recipient allowlist is NOT implemented:
 * the merchant payee varies per dataset, and an allowlist would need
 * owner management per merchant; the signed recipient binding plus the
 * contract's budget caps are the demo's protection, and the allowlist
 * stays a mainnet option.
 *
 * Replay protection: every authorisation carries a unique 32-byte
 * nonce. The contract records the nonce as consumed on-chain at reserve
 * time; a replayed authorisation is rejected.
 *
 * Short expiry: the contract checks expiry against block time. The
 * verifier issues authorisations with a short window (minutes, not
 * hours), which bounds the window in which a revocation landing between
 * issuance and execution could be missed. The contract's own on-chain
 * revoked flag is a second line: the owner sets it, and it blocks
 * settlement even for an already-signed authorisation.
 *
 * Defence in depth: the contract enforces its OWN spending limits
 * independently. The verifier can never override the budget: an
 * authorisation above the remaining budget, above the per-transaction
 * maximum, or above the daily limit is rejected by the contract, and a
 * valid verifier signature never overrides the contract's spending
 * limits. The signature proves the verifier approved the request, not
 * that the chain is independently valid.
 *
 * Residual trust, stated plainly (also in docs/submission-pack.md and
 * README.md): the contract does not independently verify the underlying
 * agent passport chain or revocation records. It trusts cryptographically
 * signed authorisations issued by the ROOTLINE verifier. If the
 * verifier's signing key is compromised, an attacker may issue
 * fraudulent authorisations and spend available funds within the
 * contract's enforced limits and recipient restrictions. The spending
 * limits reduce potential losses but do not eliminate this
 * trusted-issuer risk.
 *
 * Key custody: the verifier signing key lives server-side only (a
 * Vercel env var, like the facilitator key). Never in the repo, never
 * in the frontend, never in a log. Key rotation is a two-step owner
 * operation on the contract (propose, then confirm after a delay), and
 * the emergency pause covers the gap while a rotation is delayed. The
 * rotation procedure is documented in docs/key-rotation.md. The old key
 * stops being trusted once replaced.
 *
 * Layout (248 bytes, big-endian):
 *   0..8    agent registry contract index (12802 on testnet)
 *   8..16   agent registry contract subindex (0)
 *   16..24  agent token id
 *   24..56  agent account (wallet) address bytes
 *   56..88  SHA-256 of the action string (e.g. MAKE_PURCHASE)
 *   88..96  amount, microCCD
 *   96..128 recipient (payee) account address bytes
 *   128..136 expiry, unix seconds
 *   136..168 nonce (32 bytes)
 *   168..200 network id: genesis block hash (32 bytes)
 *   200..208 wallet contract index (the spend-wallet contract itself)
 *   208..216 wallet contract subindex
 *   216..248 SHA-256 of the resource/order identifier (dataset id for
 *             a merchant purchase; empty string when none)
 */
import { createHash, randomBytes } from 'node:crypto';
import nacl from 'tweetnacl';

export const AUTHORISATION_BYTES_LENGTH = 248;
/** Maximum authorisation lifetime the verifier issues, in seconds: 5 minutes. */
export const AUTHORISATION_MAX_TTL_SECONDS = 300;
/** The verifier's signing key env var (server-side only). */
export const VERIFIER_SIGNING_KEY_ENV = 'ROOTLINE_VERIFIER_SIGNING_KEY';
/**
 * Concordium testnet genesis block hash, read from the wallet proxy
 * /v0/consensusInfo on 2026-12-05. This is the network id bound into
 * every authorisation: an authorisation signed for testnet cannot be
 * replayed on mainnet, or on any other network.
 */
export const TESTNET_GENESIS_HASH =
  '4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796';

export interface SpendAuthorisation {
  agentContractIndex: number;
  agentContractSubindex: number;
  agentTokenId: bigint;
  /** Concordium account address of the agent's wallet (base58). */
  agentAccount: string;
  /** Action the authorisation covers, e.g. MAKE_PURCHASE. */
  action: string;
  amountMicroCcd: bigint;
  /** Concordium account address of the payee (base58). */
  recipient: string;
  expiryUnixSeconds: bigint;
  /** Hex nonce, 32 bytes. */
  nonce: string;
  /** Hex genesis block hash of the network, 32 bytes. */
  networkId: string;
  /** Index of the spend-wallet contract this authorisation is for. */
  walletContractIndex: number;
  /** Subindex of the spend-wallet contract this authorisation is for. */
  walletContractSubindex: number;
  /** Order/resource identifier where applicable (dataset id for a merchant purchase); '' when none. */
  resourceId: string;
}

/** SHA-256 of an action string, as a 32-byte buffer. The contract recomputes this from the action it is given. */
export function actionHash(action: string): Buffer {
  return createHash('sha256').update(action, 'utf8').digest();
}

/** SHA-256 of a resource/order identifier, as a 32-byte buffer. */
export function resourceHash(resourceId: string): Buffer {
  return createHash('sha256').update(resourceId, 'utf8').digest();
}

const BASE58_ALPHABET =
  '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/**
 * Decode a Concordium account address to its 32 payload bytes,
 * validating the checksum (first 4 bytes of the DOUBLE SHA-256 of the
 * preceding bytes, Bitcoin-style base58check). Returns null when the
 * address is malformed. Same shape as the decoding in
 * src/engine/verify.ts: the base58 form is 36 bytes, or 37 with a
 * one-byte version prefix.
 */
export function accountAddressBytes(address: string): Buffer | null {
  if (typeof address !== 'string' || address.length === 0) return null;
  let n = 0n;
  for (const char of address) {
    const digit = BASE58_ALPHABET.indexOf(char);
    if (digit < 0) return null;
    n = n * 58n + BigInt(digit);
  }
  const bytes: number[] = [];
  while (n > 0n) {
    bytes.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  let leading = 0;
  while (leading < address.length && address[leading] === '1') leading++;
  const decoded = Buffer.from([...new Array(leading).fill(0), ...bytes]);
  if (decoded.length !== 36 && decoded.length !== 37) return null;
  const payload = decoded.length === 37 ? decoded.subarray(1, 33) : decoded.subarray(0, 32);
  const checksum = decoded.subarray(decoded.length - 4);
  const expected = createHash('sha256')
    .update(createHash('sha256').update(decoded.subarray(0, decoded.length - 4)).digest())
    .digest()
    .subarray(0, 4);
  if (!checksum.equals(expected)) return null;
  return Buffer.from(payload);
}

function writeU64(out: Buffer, offset: number, value: bigint): void {
  out.writeBigUInt64BE(value, offset);
}

/** The exact bytes the verifier signs and the contract verifies. Throws when a field is malformed. */
export function authorisationBytes(a: SpendAuthorisation): Buffer {
  const agentAccount = accountAddressBytes(a.agentAccount);
  if (agentAccount === null) throw new Error('malformed agent account address');
  const recipient = accountAddressBytes(a.recipient);
  if (recipient === null) throw new Error('malformed recipient account address');
  const nonce = Buffer.from(a.nonce, 'hex');
  if (nonce.length !== 32) throw new Error('nonce must be 32 bytes');
  const networkId = Buffer.from(a.networkId, 'hex');
  if (networkId.length !== 32) throw new Error('network id must be 32 bytes');
  if (a.amountMicroCcd < 0n) throw new Error('amount must be non-negative');
  const out = Buffer.alloc(AUTHORISATION_BYTES_LENGTH);
  writeU64(out, 0, BigInt(a.agentContractIndex));
  writeU64(out, 8, BigInt(a.agentContractSubindex));
  writeU64(out, 16, a.agentTokenId);
  agentAccount.copy(out, 24);
  actionHash(a.action).copy(out, 56);
  writeU64(out, 88, a.amountMicroCcd);
  recipient.copy(out, 96);
  writeU64(out, 128, a.expiryUnixSeconds);
  nonce.copy(out, 136);
  networkId.copy(out, 168);
  writeU64(out, 200, BigInt(a.walletContractIndex));
  writeU64(out, 208, BigInt(a.walletContractSubindex));
  resourceHash(a.resourceId).copy(out, 216);
  return out;
}

/** Create a fresh authorisation for a verified request. Expiry defaults to 5 minutes from now. */
export function createAuthorisation(
  input: Omit<SpendAuthorisation, 'nonce' | 'expiryUnixSeconds'> & {
    nonce?: string;
    expiryUnixSeconds?: bigint;
  },
): SpendAuthorisation {
  const nowSeconds = BigInt(Math.floor(Date.now() / 1000));
  return {
    ...input,
    nonce: input.nonce ?? randomBytes(32).toString('hex'),
    expiryUnixSeconds:
      input.expiryUnixSeconds ?? nowSeconds + BigInt(AUTHORISATION_MAX_TTL_SECONDS),
  };
}

/** Sign an authorisation with the verifier's Ed25519 secret key (hex, 64 bytes). Returns the hex signature. */
export function signAuthorisation(a: SpendAuthorisation, secretKeyHex: string): string {
  const secretKey = Buffer.from(secretKeyHex, 'hex');
  if (secretKey.length !== 64) throw new Error('verifier signing key must be 64 bytes');
  const signature = nacl.sign.detached(authorisationBytes(a), new Uint8Array(secretKey));
  return Buffer.from(signature).toString('hex');
}

/** Verify an authorisation's signature against the verifier's Ed25519 public key (hex, 32 bytes). */
export function verifyAuthorisation(
  a: SpendAuthorisation,
  publicKeyHex: string,
  signatureHex: string,
): boolean {
  const publicKey = Buffer.from(publicKeyHex, 'hex');
  const signature = Buffer.from(signatureHex, 'hex');
  if (publicKey.length !== 32 || signature.length !== 64) return false;
  try {
    return nacl.sign.detached.verify(
      authorisationBytes(a),
      new Uint8Array(signature),
      new Uint8Array(publicKey),
    );
  } catch {
    return false;
  }
}

/** Derive the Ed25519 public key (hex) from a secret key (hex, 64 bytes). Used to publish the verifier key to the contract. */
export function publicKeyFromSecretKey(secretKeyHex: string): string {
  const secretKey = Buffer.from(secretKeyHex, 'hex');
  if (secretKey.length !== 64) throw new Error('verifier signing key must be 64 bytes');
  const keyPair = nacl.sign.keyPair.fromSecretKey(new Uint8Array(secretKey));
  return Buffer.from(keyPair.publicKey).toString('hex');
}
