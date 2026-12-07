/**
 * GET /api/identity-status — the root identity credential read
 * live from testnet, plus the latest recorded identity proof
 * metadata when one exists.
 *
 * Read only: no challenge is issued, nothing is verified, no
 * on-chain write, no CCD spent. The evidence page and the identity
 * page read this so the credential facts and the proof record are
 * never presented from a stale snapshot. A chain read failure
 * answers 502 with the reason, never a guessed credential.
 *
 * Honest claim ceiling: a ZK attribute proof against a testnet
 * identity. The testnet credential was issued without real-world
 * document verification.
 */
import {
  IDENTITY_CLAIM,
  IDENTITY_ROOT_ACCOUNT,
  IDENTITY_ROOT_ISSUER,
  IDENTITY_ROOT_ISSUER_NAME,
  createIdentityChainReader,
  readIdentityProofRecord,
  type IdentityChainReader,
} from '../src/identity/proof.js';
import {
  spendLedgerStoreFromEnv,
  type KvStore,
} from '../src/spend-ledger/store.js';
import type { IdentityRequest, IdentityResponse } from './identity-challenge.js';

export interface IdentityStatusDeps {
  store?: KvStore | null;
  chain?: IdentityChainReader;
  env?: NodeJS.ProcessEnv;
}

export function createIdentityStatusHandler(deps: IdentityStatusDeps = {}) {
  return async (req: IdentityRequest, res: IdentityResponse): Promise<void> => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'content-type');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    if (req.method !== 'GET') {
      res.status(405).json({ error: 'METHOD_NOT_ALLOWED', explanation: 'Use GET for identity status.' });
      return;
    }
    const chain = deps.chain ?? createIdentityChainReader();
    let root;
    try {
      root = await chain.getRootCredential();
    } catch (error) {
      console.error(
        `[rootline-identity-status] chain read failed: ${error instanceof Error ? error.message : String(error)}`,
      );
      res.status(502).json({
        error: 'CHAIN_UNAVAILABLE',
        explanation: 'The root credential could not be read live from testnet just now. No credential state is claimed.',
      });
      return;
    }
    const store = deps.store ?? spendLedgerStoreFromEnv(deps.env ?? process.env);
    let proofRecord = null;
    let recordStoreConfigured = store !== null;
    if (store !== null) {
      try {
        proofRecord = await readIdentityProofRecord(store);
      } catch (error) {
        console.error(
          `[rootline-identity-status] record read failed: ${error instanceof Error ? error.message : String(error)}`,
        );
        recordStoreConfigured = false;
        proofRecord = null;
      }
    }
    res.status(200).json({
      service: 'rootline-identity-status',
      status: 'ok',
      network: 'concordium-testnet',
      account: IDENTITY_ROOT_ACCOUNT,
      rootCredential: {
        account: root.account,
        credId: root.credId,
        ipIdentity: root.ipIdentity,
        issuerName:
          root.ipIdentity === IDENTITY_ROOT_ISSUER ? IDENTITY_ROOT_ISSUER_NAME : null,
        validTo: root.validTo,
        createdAt: root.createdAt,
        revealedAttributes: root.revealedAttributes,
        commitmentAttributes: root.commitmentAttributes,
      },
      proofRecord,
      recordStoreConfigured,
      proofFlow: 'POST /api/identity-challenge, prove in the Concordium Wallet for Testnet, then POST /api/identity-verify.',
      claim: IDENTITY_CLAIM,
    });
  };
}

export default createIdentityStatusHandler();
