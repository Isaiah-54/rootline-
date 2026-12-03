# ROOTLINE wallet-signing diagnosis (2026-12-03 ~12:30 WAT)

## Where things stand

- Wallet identity verified in-app 2026-12-03 ~12:19 WAT. Account created in the
  wallet app and funded via the in-app faucet.
- Human root account (VERIFIED on-chain 2026-12-03 ~12:21 WAT):
  `2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8`, index 20184,
  20,000 CCD, nonce 1. Funding tx
  `0aa600e08039cfc513fcba38a58a6fab78b8f9dd69e84df593c695843f1588b8`
  (block 51618766, faucet account
  `3v1JUB1R1JLFtcKvHqD9QFqe2NXeBF53tp69FLPHYipTjNgLrV`).
  Record: `state/wallet-human-account.json`.
- The signing key lives in the Concordium Wallet app. It never goes in chat
  (Isaiah offered the mnemonic/private key ~12:22 WAT; declined per standing
  rule). Stages 1 (account creation) and 2 (faucet) of
  `scripts/register-demo-agents.ts` are DONE. Only stage 3 remains.

## Why the pre-built id-service link 500d (Option A diagnosis)

No defect found in our request construction. Verified 2026-12-03:

- `createIdentityRequest` (web-sdk 12.1.0) is a thin wrapper over wasm
  `createIdRequestV1` (`@concordium/rust-bindings` 4.1.0, nested under
  web-sdk) — the same Rust code lineage the wallets use.
- Inputs are the live wallet-proxy `/v1/ip_info` (IP 0 "Test IDP
  (Personal)", ARs 1-3, threshold 2) and `/v0/global`. The live metadata
  `issuanceStart` is exactly the hardcoded URL
  `https://id-service.testnet.concordium.com/api/v1/identity`.
- The URL `state` parameter decodes to exactly `state/identity-request.json`.
- Rebuilding a request from live data + the existing seed reproduces the
  same `idCredPub` (`a79ed8e9...`) and identical structure; only the
  randomized commitments/proofs differ.
- The request JSON is structurally complete (all 7 value fields, AR keys
  1/2/3, 2 sharing coefficients for threshold 2).

Most likely cause: the id-service backend flapped ~11:45-12:00 WAT (form
served, issuance failing, then even the GET failing), and was working again
by 12:19 when the wallet flow succeeded. The status page (100% uptime, no
notices) is a shallow check. Caveats: the SDK exposes no local verify
function for identity requests, so the ZK proofs could not be verified
locally; and which provider Isaiah picked in the wallet was not
independently confirmed (he was told to pick Test IDP (Personal)).

The link path is therefore probably viable on retry, but it is now the
FALLBACK: it would need Isaiah to redo the identity flow and would create
a second, script-owned human account.

## Recommended path: WalletConnect signing (Option B)

The wallet account is the human root. Stage 3 needs 12 chain transactions,
all signed + submitted by the wallet on Isaiah's phone:

- 3x `registerAgent` (AccountTransactionType.Update, CIS-8004 register)
- 6x `setAgentMetadata` (Update: `rootline-role` + `rootline-passport-fingerprint`)
- 3x `anchorPassport` (AccountTransactionType.RegisterData)

Plus 1 message signature: the root passport is signed by the human account
key, so the script must ask the wallet to sign the canonical passport body
bytes (`sign_message`, binary message) instead of signing locally with
`humanKeys`. Verify the returned signature locally against the account's
on-chain credential public key before issuing the passport.

### Mechanism (verified against @concordium/wallet-connectors source)

- Library: `@concordium/wallet-connectors` (source:
  Concordium/concordium-node-sdk-js, packages/wallet-connectors).
- Public project ID, no WalletConnect Cloud signup needed:
  `CONCORDIUM_WALLET_CONNECT_PROJECT_ID = '76324905a70fe5c388bab46d3e0564dc'`.
- Namespace `ccd`, chain `ccd:testnet`, methods include
  `sign_and_send_transaction` and `sign_message`.
- `signAndSendTransaction(account, type, payload)` sends JSON-RPC
  `sign_and_send_transaction` to the phone; the WALLET signs and submits
  and returns `{hash}`. The script never needs chain-write access.
- `serializePayloadParameters` passes Update and RegisterData through
  generically (Update serializes the message from typed params + schema).
- Pairing: use `@walletconnect/sign-client` directly (the library's
  `connect()` is coupled to a browser modal). `client.connect()` returns
  `{uri, approval}`; print the `wc:` URI / QR code, Isaiah scans it with
  the Concordium Wallet app (QR icon, top right) and approves the session.
  Then each transaction / message prompts one approval on his phone:
  13 approvals total (12 transactions + 1 message signature).
- Agent keypairs stay local (nacl) — only the human account signing moves
  to the wallet.

### Runtime verification points (check when building)

- Mobile wallet acceptance of `register_data` via WalletConnect: the
  connector passes it through, but the wallet's acceptance is unverified.
  If rejected, the `rootline-passport-fingerprint` metadata entries (Update)
  still link the fingerprints; only the RegisterData anchor would be missing.
  Outcome 2026-12-03: rejected. The wallet cannot send registerData over
  WalletConnect. The procurement anchor was sent afterwards by the
  facilitator account and is on chain; the research and price comparison
  anchors are pending because their fingerprints live only in the live run
  browser tab on the phone.
- Binary `sign_message` must return a raw Ed25519 signature over the exact
  bytes (Android wallet supports binary messages; the iOS caveat in the
  source does not apply). Verify locally against the on-chain account key;
  if it does not verify, fall back to Option A.

### Where the script runs

NOT from this VM. Verified 2026-12-03: wss to `relay.walletconnect.com`
times out both direct (Node WebSocket, 15s) and via the egress proxy
(`ws` + proxy agent, 15s); plain HTTPS GET to the relay returns 400, so
the host is reachable but the websocket upgrade never completes. Same
hang pattern as the VM's POST/PUT failures. The WalletConnect script must
run from a normal network (same open item as the original live run). That
machine needs only wss to the relay + HTTPS GETs to Concordium services;
the phone submits all transactions.

### Isaiah's phone steps for the WalletConnect run

1. Concordium Wallet app on Testnet, funded account
   `2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8` present.
2. Scan the pairing URI/QR the script prints; approve the session.
3. Approve each prompt as the script runs (13 total).
4. No key material leaves the phone; nothing to paste anywhere.

### Implementation sketch

New script (e.g. `scripts/register-demo-agents-wallet.ts`, or a `--wallet`
mode on the existing one):

- Read sender address from `state/wallet-human-account.json`; skip stages
  1-2 (account exists, funded).
- `SignClient.init({ projectId: CONCORDIUM_WALLET_CONNECT_PROJECT_ID,
  metadata })`, `client.connect({ requiredNamespaces: { ccd: {
  chains: ['ccd:testnet'], methods: ['sign_and_send_transaction',
  'sign_message'], events: ['accounts_changed', 'chain_changed'] } } })`.
- Print `uri`; await `approval()`; confirm connected account matches the
  wallet account.
- Refactor `issuePassport` to accept an async signer for the root passport:
  build canonical body -> `sign_message` (binary) -> verify signature
  against the account's on-chain verification key -> attach.
- Replace the two `RegistryClient` send sites (`signTransaction` +
  `buildBasicAccountSigner` + `sendAccountTransaction`) with
  `signAndSendTransaction` calls carrying the same payloads; keep the
  existing payload builders (`registerAgent`, `setAgentMetadata`,
  `anchorPassport` parameter construction).
- Await each hash, verify finalization via GET reads (wallet proxy /
  indexer), write `state/demo-agents.json` + `state/passports/` as today.
- Deps to add: `@concordium/wallet-connectors` (or
  `@walletconnect/sign-client` directly) + a QR renderer for the terminal.
