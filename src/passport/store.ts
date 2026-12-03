/**
 * Passport store. ARCHITECTURE.md section 11.
 * Local JSON files under a directory, one file per passport, keyed by
 * fingerprint. No network. The store is not a trust root: it is
 * rebuildable from the passports themselves.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Passport } from './types.js';

export class PassportStore {
  private readonly dir: string;

  /** Directory holding one JSON file per passport. Default ./state/passports. */
  constructor(dir = './state/passports') {
    this.dir = dir;
  }

  /** Save (or overwrite) a passport, keyed by its fingerprint. */
  save(passport: Passport): void {
    mkdirSync(this.dir, { recursive: true });
    writeFileSync(
      join(this.dir, `${passport.fingerprint}.json`),
      `${JSON.stringify(passport, null, 2)}\n`,
      'utf8',
    );
  }

  /** Fetch a passport by fingerprint, or undefined when not stored. */
  get(fingerprint: string): Passport | undefined {
    const file = join(this.dir, `${fingerprint}.json`);
    if (!existsSync(file)) return undefined;
    try {
      return JSON.parse(readFileSync(file, 'utf8')) as Passport;
    } catch {
      return undefined;
    }
  }

  /**
   * Fetch a passport issued to an agent token id, or undefined. When an
   * agent holds more than one stored passport, the first in fingerprint
   * order is returned.
   */
  getByAgent(tokenId: string): Passport | undefined {
    return this.all().find((p) => p.agent.tokenId === tokenId);
  }

  /** Every stored passport, in fingerprint order. */
  all(): Passport[] {
    let files: string[];
    try {
      files = readdirSync(this.dir);
    } catch {
      return [];
    }
    const passports: Passport[] = [];
    for (const file of files.filter((f) => f.endsWith('.json')).sort()) {
      try {
        passports.push(JSON.parse(readFileSync(join(this.dir, file), 'utf8')) as Passport);
      } catch {
        // Skip a corrupt file rather than failing the whole listing.
      }
    }
    return passports;
  }
}
