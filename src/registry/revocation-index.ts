/**
 * Revocation index. ARCHITECTURE.md sections 8 and 11.
 * One JSON file under a directory, holding fingerprint -> revocation
 * record plus transaction hash, and the timestamp the data was last
 * refreshed. No network. The index is a lookup cache, not the trust root:
 * it is rebuildable from the chain for records the service issued, and
 * the verifier re-validates each anchor and enforces the freshness
 * window on revocationDataAsOf.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { RevocationRecord } from '../passport/types.js';

export interface StoredRevocation {
  record: RevocationRecord;
  transactionHash: string;
}

interface RevocationIndexFile {
  refreshedAt?: string;
  records: Record<string, StoredRevocation>;
}

export class RevocationIndex {
  private readonly file: string;
  private data: RevocationIndexFile;

  /** Directory holding revocations.json. Default ./state. */
  constructor(dir = './state') {
    this.file = join(dir, 'revocations.json');
    this.data = { records: {} };
    try {
      if (existsSync(this.file)) {
        const parsed = JSON.parse(readFileSync(this.file, 'utf8')) as RevocationIndexFile;
        if (parsed && typeof parsed === 'object' && parsed.records && typeof parsed.records === 'object') {
          this.data = { refreshedAt: parsed.refreshedAt, records: parsed.records };
        }
      }
    } catch {
      // A missing or corrupt index starts empty; revocations are
      // rebuildable from the chain.
    }
  }

  private persist(): void {
    mkdirSync(dirname(this.file), { recursive: true });
    writeFileSync(this.file, `${JSON.stringify(this.data, null, 2)}\n`, 'utf8');
  }

  /** Record a revocation (permanent in v1; there is no un-revoke). */
  record(record: RevocationRecord, transactionHash: string): void {
    this.data.records[record.passportFingerprint] = { record, transactionHash };
    this.persist();
  }

  /** Fetch a revocation by passport fingerprint, or undefined. */
  get(fingerprint: string): StoredRevocation | undefined {
    return this.data.records[fingerprint];
  }

  /** Every recorded revocation. */
  all(): StoredRevocation[] {
    return Object.values(this.data.records);
  }

  /** ISO 8601 UTC timestamp the revocation data was last refreshed, if set. */
  getRefreshedAt(): string | undefined {
    return this.data.refreshedAt;
  }

  /** Record the timestamp the revocation data was last refreshed. */
  setRefreshedAt(iso: string): void {
    this.data.refreshedAt = iso;
    this.persist();
  }
}
