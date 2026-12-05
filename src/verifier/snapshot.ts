/**
 * Finalized-block snapshot for revocation freshness (item 3).
 *
 * The review #5 finding: the public verifier set revocationDataAsOf
 * from its own clock and passed the same clock as `now`, so the
 * engine's 600s freshness window could never fire on that path — the
 * check validated its own timestamp. The fix: take a finalized
 * Concordium block BEFORE the fact reads and use the block's time as
 * the data's as-of timestamp. The reads can only be fresher than the
 * snapshot claims, and the freshness window then measures chain time
 * against the verifier clock, which is meaningful: a stale or
 * unreachable chain produces a stale snapshot and the check fires.
 * The snapshot travels in the decision (VerifyDecision.
 * revocationSnapshot) so anyone can check the freshness claim
 * independently: the block hash is on chain at a CCDScan link.
 */
import type { RevocationSnapshot } from '../passport/types.js';

/** The chain-reading surface the snapshot needs from a registry client. */
export interface ConsensusStatusSource {
  getConsensusStatus(): Promise<{
    lastFinalizedBlockHeight: bigint;
    lastFinalizedTime: Date;
    lastFinalizedBlock: string;
  }>;
}

const BLOCK_HASH_RE = /^[0-9a-f]{64}$/;

/**
 * Fetch the current finalized block and return it as a revocation
 * snapshot. Throws on any input that cannot be trusted as a snapshot
 * (unreachable chain, missing hash, unparseable or epoch block time,
 * negative height): the caller fails closed, never a guessed
 * decision. The client's `new Date(0)` sentinel for "no time
 * available" is rejected here, not passed on as an ancient snapshot.
 */
export async function fetchRevocationSnapshot(
  client: ConsensusStatusSource,
): Promise<RevocationSnapshot> {
  const status = await client.getConsensusStatus();
  const height = status.lastFinalizedBlockHeight;
  if (typeof height !== 'bigint' || height < 0n) {
    throw new Error(
      '[rootline-snapshot] consensus status has no valid finalized block height; failing closed.',
    );
  }
  const timeValue =
    status.lastFinalizedTime instanceof Date
      ? status.lastFinalizedTime
      : new Date(status.lastFinalizedTime as unknown as string);
  if (!(timeValue instanceof Date) || Number.isNaN(timeValue.getTime()) || timeValue.getTime() <= 0) {
    throw new Error(
      '[rootline-snapshot] consensus status has no valid finalized block time; failing closed.',
    );
  }
  const hash =
    typeof status.lastFinalizedBlock === 'string'
      ? status.lastFinalizedBlock.toLowerCase()
      : '';
  if (!BLOCK_HASH_RE.test(hash)) {
    throw new Error(
      '[rootline-snapshot] consensus status has no valid finalized block hash; failing closed.',
    );
  }
  return {
    blockHeight: height.toString(),
    blockHash: hash,
    blockTime: timeValue.toISOString(),
  };
}
