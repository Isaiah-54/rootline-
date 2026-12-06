/**
 * Shared request limits for the public endpoints
 * (api/verify-authority.ts, api/merchant-pay.ts, api/contract-approve.ts,
 * api/contract-purchase.ts).
 *
 * Why: the public verifier reads registry, anchor, revocation and badge
 * facts for every passport in the chain before the engine decides, so
 * an unbounded request is an unbounded fan-out of network reads. The
 * limits bound that fan-out without authentication: the endpoints stay
 * open for any merchant or service to call.
 *
 * - Maximum passport chain length 4: the maximum delegation depth is 3,
 *   so a chain is at most the root plus three children. Live chains are
 *   1 to 3 hops; a 4-passport chain is the deepest legal one.
 * - Maximum request-body size 256KB: a 4-passport chain with signatures
 *   is a few kilobytes; 256KB is far above any legitimate request and
 *   far below an abusive one. Enforced as a 413 before schema parsing.
 * - Maximum action-name length 64 characters: action names are short
 *   tokens such as MAKE_PURCHASE; anything longer is not an action.
 *
 * Rate limiting is deliberately NOT here: it needs a durable store
 * shared across serverless instances and is a mainnet hardening item
 * (docs/submission-pack.md section 6). These caps are the testnet
 * protection that needs no store.
 */
export const MAX_PASSPORT_CHAIN_LENGTH = 4;
export const MAX_REQUEST_BODY_BYTES = 256 * 1024;
export const MAX_ACTION_LENGTH = 64;

/** Serialised size of a request body in bytes. Unserialisable input counts as oversized: fail closed. */
export function requestBodySizeBytes(body: unknown): number {
  try {
    return Buffer.byteLength(JSON.stringify(body ?? ''), 'utf8');
  } catch {
    return Number.MAX_SAFE_INTEGER;
  }
}

/** True when the request body exceeds the size limit. */
export function requestBodyTooLarge(body: unknown): boolean {
  return requestBodySizeBytes(body) > MAX_REQUEST_BODY_BYTES;
}
