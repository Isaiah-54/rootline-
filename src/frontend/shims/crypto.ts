/**
 * Browser shim for node:crypto, used only when bundling the ROOTLINE
 * engine for the frontend. It provides createHash for SHA-256, backed by
 * @noble/hashes (synchronous, pure JS). This is a platform primitive,
 * not passport logic: the canonicalisation and fingerprinting in
 * src/passport/canonical.ts are untouched and run exactly as on Node.
 */
import { sha256 } from '@noble/hashes/sha256';

interface HashLike {
  update(data: Uint8Array | string): HashLike;
  digest(encoding: 'hex'): string;
}

export function createHash(algorithm: string): HashLike {
  if (algorithm !== 'sha256') {
    throw new Error(`unsupported hash algorithm: ${algorithm}`);
  }
  const chunks: Uint8Array[] = [];
  const hash: HashLike = {
    update(data: Uint8Array | string): HashLike {
      if (typeof data === 'string') {
        chunks.push(new TextEncoder().encode(data));
      } else {
        chunks.push(data);
      }
      return hash;
    },
    digest(encoding: 'hex'): string {
      if (encoding !== 'hex') {
        throw new Error(`unsupported digest encoding: ${encoding}`);
      }
      const total = chunks.reduce((n, c) => n + c.length, 0);
      const combined = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        combined.set(chunk, offset);
        offset += chunk.length;
      }
      const out = sha256(combined);
      let hex = '';
      for (let i = 0; i < out.length; i += 1) {
        hex += out[i].toString(16).padStart(2, '0');
      }
      return hex;
    },
  };
  return hash;
}
