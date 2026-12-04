// Build a THROWAWAY test chain for the "Verify the saved chain" browser test.
// Uses the repo's own issuePassport + verifyChain. Nothing here touches the
// real chain, real keys, or Isaiah's saved state. Outputs /tmp/test-chain.json:
// { runState, fingerprints, rootPublicKey, expected }.
import nacl from 'tweetnacl';
import { writeFileSync } from 'node:fs';
import { issuePassport } from '../src/passport/issue.js';
import { verifyChain } from '../src/engine/verify.js';

const ROOT_ACCOUNT = '2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8';
const EXPIRY = '2027-12-09T23:59:00Z';
const ISSUED_AT = '2026-12-04T10:00:00.000Z';
const TOKEN_IDS = ['a706000000000000', 'a806000000000000', 'a906000000000000'];
const TOKEN_NUMBERS = [1703, 1704, 1705];
const ROLES = ['procurement', 'research', 'price comparison'];
const PERMITTED = [
  ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'MAKE_PURCHASE', 'CREATE_SUBAGENTS'],
  ['READ_DATA', 'SEARCH_WEB', 'QUERY_PRICE_API', 'CREATE_SUBAGENTS'],
  ['READ_DATA', 'QUERY_PRICE_API'],
];
const PROHIBITED = [[], [], ['MAKE_PURCHASE', 'TRANSFER_FUNDS']];

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}
function seedBytes(n: number): Uint8Array {
  const s = new Uint8Array(32);
  for (let i = 0; i < 32; i++) s[i] = (n * 37 + i * 11 + 3) % 256;
  return s;
}

const rootSeed = seedBytes(99);
const rootKp = nacl.sign.keyPair.fromSeed(rootSeed);
const agentSeeds = [seedBytes(1), seedBytes(2), seedBytes(3)];
const agentKps = agentSeeds.map((s) => nacl.sign.keyPair.fromSeed(s));
// Agent private keys for signing child passports: the 64-byte secretKey.
const agentSecretKeys = agentKps.map((kp) => kp.secretKey);

const passports = [];
let parent = null;
for (let i = 0; i < 3; i++) {
  const signerKey = i === 0 ? rootKp.secretKey : agentSecretKeys[i - 1];
  const p = issuePassport(
    {
      agent: { registryContract: { index: 12802, subindex: 0 }, tokenId: TOKEN_IDS[i] },
      agentPublicKey: hex(agentKps[i].publicKey),
      parent,
      rootPrincipal: ROOT_ACCOUNT,
      grantedBy:
        i === 0
          ? { kind: 'human', account: ROOT_ACCOUNT }
          : { kind: 'agent', tokenId: TOKEN_IDS[i - 1] },
      permitted: PERMITTED[i] as never,
      prohibited: PROHIBITED[i] as never,
      expiry: EXPIRY,
      issuedAt: ISSUED_AT,
      ...(i === 2 ? { constraints: { maxSpendCcd: 0 } } : {}),
    },
    signerKey,
  );
  passports.push(p);
  parent = p;
}

// Sanity: run the real engine against this chain in Node first.
const facts = {
  chain: [passports[2], passports[1], passports[0]],
  anchors: new Map(passports.map((p) => [p.fingerprint, true])),
  revocations: new Map(),
  registryStatus: new Map(passports.map((p) => [p.agent.tokenId, 'active' as const])),
  rootAccountKeys: [hex(rootKp.publicKey)],
  revocationDataAsOf: new Date().toISOString(),
  rootAgentOwner: ROOT_ACCOUNT,
};
const leaf = { registryContract: { index: 12802, subindex: 0 }, tokenId: TOKEN_IDS[2] };
const read = verifyChain(leaf, 'READ_DATA', facts);
const buy = verifyChain(leaf, 'MAKE_PURCHASE', facts);
console.log('NODE engine check: READ_DATA =', read.decision, '| MAKE_PURCHASE =', buy.decision, buy.reason);
if (read.decision !== 'ALLOW' || buy.decision !== 'DENY' || buy.reason !== 'ACTION_NOT_PERMITTED') {
  console.error('Test chain does NOT give the expected engine results; aborting browser test.');
  process.exit(1);
}

// Build the dApp run state exactly as index.html saves it.
const { passportBody } = await import('../src/passport/canonical.js');
const runState = {
  version: 1,
  account: ROOT_ACCOUNT,
  createdAt: ISSUED_AT,
  seeds: agentSeeds.map((s) => hex(s)),
  agents: passports.map((p, i) => ({
    role: ROLES[i],
    tokenNumber: TOKEN_NUMBERS[i],
    tokenId: TOKEN_IDS[i],
    registerTx: '00'.repeat(32),
    body: passportBody(p),
    fingerprint: p.fingerprint,
    passportId: p.passportId,
    signature: p.signature,
    txs: { role: '11'.repeat(32), fingerprint: '22'.repeat(32) },
  })),
};

writeFileSync(
  '/tmp/test-chain.json',
  JSON.stringify(
    {
      runState,
      fingerprints: passports.map((p) => p.fingerprint),
      rootPublicKey: hex(rootKp.publicKey),
      tokenIds: TOKEN_IDS,
    },
    null,
    2,
  ),
);
console.log('wrote /tmp/test-chain.json');
console.log('fingerprints:', passports.map((p) => p.fingerprint).join(' '));
console.log('rootPublicKey:', hex(rootKp.publicKey));

// --- Real-shape variants -------------------------------------------------
// The shape the seed signer run actually leaves in Isaiah's browser: the
// root passport was signed by the wallet in an earlier run, and a wallet
// signature records publicKey null (the page cannot read the wallet key).
// The throwaway chain above always has a publicKey, which is why the
// original browser test never caught the null crash. These two variants
// replicate the real saved state exactly (same fingerprints, same bodies,
// only the root signature differs):
//  - real-shape: the root signature is genuine (made by the root key over
//    the raw canonical bytes), publicKey null. The button must fill the
//    key from the account credential and show VALID / ALLOW / DENY
//    ACTION_NOT_PERMITTED.
//  - prefix: the root signature was made over prefixed bytes (as a wallet
//    that prepends bytes before signing would), publicKey null. The button
//    must show INVALID and the engine must DENY BAD_ROOT — never throw.
import { canonicalBytes } from '../src/passport/canonical.js';

function runStateWithRootSignature(rootSignature: {
  algorithm: 'ed25519';
  publicKey: string | null;
  signature: string;
}) {
  const state = JSON.parse(JSON.stringify(runState)) as typeof runState;
  // The dApp's saved state genuinely records publicKey null for a wallet
  // signature; the run-state JSON type is wider than PassportSignature.
  (state.agents[0] as unknown as { signature: typeof rootSignature }).signature = rootSignature;
  return state;
}

const realShapeSignature: { algorithm: 'ed25519'; publicKey: string | null; signature: string } = {
  algorithm: 'ed25519',
  publicKey: null,
  signature: passports[0]!.signature.signature,
};
writeFileSync(
  '/tmp/test-chain-real-shape.json',
  JSON.stringify(
    {
      runState: runStateWithRootSignature(realShapeSignature),
      fingerprints: passports.map((p) => p.fingerprint),
      rootPublicKey: hex(rootKp.publicKey),
      tokenIds: TOKEN_IDS,
    },
    null,
    2,
  ),
);
console.log('wrote /tmp/test-chain-real-shape.json (root publicKey null, genuine signature)');

const prefixedBytes = Buffer.concat([
  Buffer.from('Concordium signed message:\n'),
  Buffer.from(canonicalBytes(passportBody(passports[0]!))),
]);
const prefixSignature: { algorithm: 'ed25519'; publicKey: string | null; signature: string } = {
  algorithm: 'ed25519',
  publicKey: null,
  signature: Buffer.from(nacl.sign.detached(new Uint8Array(prefixedBytes), rootKp.secretKey)).toString('hex'),
};
writeFileSync(
  '/tmp/test-chain-prefix.json',
  JSON.stringify(
    {
      runState: runStateWithRootSignature(prefixSignature),
      fingerprints: passports.map((p) => p.fingerprint),
      rootPublicKey: hex(rootKp.publicKey),
      tokenIds: TOKEN_IDS,
    },
    null,
    2,
  ),
);
console.log('wrote /tmp/test-chain-prefix.json (root publicKey null, prefixed signature)');
