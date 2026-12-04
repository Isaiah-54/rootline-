# ROOTLINE testnet notes (verified live 2026-12-03)

Everything here was verified from this VM unless marked otherwise.
The live run (identity, account, faucet, registration, anchors) is one
command each once chain writes work; see the blockers at the bottom.

## Contracts (testnet)

| Item | Value |
|---|---|
| CIS-8004 Agent Registry | `<12802,0>`, contract name `CIS-8004` |
| CIS-8 External Key Registry | `<12801,0>` |
| Testnet genesis hash | `4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796` |
| Mainnet registry (reference) | `<10082,0>`, module `ba03e95330de2ad70cb8551d132bc7afe291b22068172a44e3a00dc09b63855f` |

Receive functions are `CIS-8004.<entrypoint>`: register, agentOf,
agentByExternalReference, revoke, setAgentURI, setMetadata, getMetadata,
getAgentWallet, getAgentWalletNonce, setExternalReference, setAgentWallet,
plus the CIS-2 set (transfer, balanceOf, operatorOf, updateOperator,
tokenMetadata) and CIS-0 supports.

## Token ids

- Assigned sequentially from 0. Testnet total about 1690 on 2026-12-03.
- Rendered as 16 lowercase hex characters: the 8 little-endian bytes of
  the u64 id. Id 10 is `0a00000000000000`, id 3 is `0300000000000000`.
- Wire form: one `0x08` length byte followed by those 8 bytes.
- Badge (Base58Check token address): version byte `0x02`, contract index
  as unsigned LEB128, token id as 8 little-endian bytes, subindex as one
  byte, then the first 4 bytes of SHA-256(SHA-256(data)). Reversed from
  live badges and verified against two (token 0
  `JyP9TtQC3HCNrTYR3sc2T`, token 1 `JyP9TuVfyJhJganGq2W8d`).
- Full token address: `ccd:<genesisHash>/cis-2:<badge>`.

## Register parameter (wire)

`OptionalString agent_uri`, `OptionalHash256 metadata_hash`,
`OptionalExtRef` (absent for ROOTLINE), u32 LE count of initial metadata
entries, then the entries. Optional fields are one `0x00` byte when
absent, `0x01` plus the value when present. Strings and bytestrings are
u32 LE length plus bytes. On success the contract mints the NFT to the
sender, emits Registered (tag 240, carrying the token id) and
AgentWalletSet with the new wallet set to the sender.

The hosted MCP proves the encoding: a `build-set-agent-uri` GET for
token 0 returned `parameter_hex`
`080000000000000000011d00000068747470733a2f2f6578616d706c652e636f6d2f636172642e6a736f6e01e1299b4e1de23375342f4d2de6d19858d5d02217b4a87a526aa06deb539fc1fc`
with `receive_name` `CIS-8004.setAgentURI` and `suggested_energy` 30000.

## AgentView (agentOf return)

`AgentTokenId` (9 bytes), owner account (32 bytes), `OptionalString`
agent URI, `OptionalHash256` metadata hash, `OptionalExtRef`,
`OptionalAddress` agent wallet, status byte (0 Active, 1 Revoked),
`Timestamp` registered at (8 bytes LE), `OptionalTimestamp` revoked at,
`OptionalString` revocation reason.

## Live HTTP reads (all GET, all work from this VM)

- Indexer `https://agent-registry-indexer.concordium.com`:
  `GET /agents?network=testnet&status=Active&limit=N`,
  `GET /agents/:id?network=testnet` (one agent plus `metadata: {}`),
  `GET /agents/:id/history`, `GET /events/recent?...`,
  `GET /cis8/keys?...`, `GET /status`, `GET /healthz`.
  List items carry `token_id` (number), `owner_account`,
  `agent_uri`, `metadata_hash_hex`, `agent_wallet`, `status`,
  `registered_at`, `last_event_block`.
- Wallet proxy `https://wallet-proxy.testnet.concordium.com`:
  `GET /v0/health`, `/v0/consensusInfo`, `/v0/genesisHash`,
  `/v0/chainParameters`, `/v0/global`, `/v0/ip_info`, `/v1/ip_info`,
  `/v0/accBalance/<address>`, `/v0/accNonce/<address>`,
  `/v0/submissionStatus/<hash>`,
  `/v0/accTransactions/<address>?limit=N&order=descending`,
  `/v0/CIS2Tokens`, `/v0/CIS2TokenMetadata`.
- Hosted MCP `https://agent-registry-mcp.concordium.com`:
  `GET /v1/check-badge/<badge or account>?network=testnet`,
  `GET /v1/badge-check/<id>` (alias),
  `GET /v1/verify-agent-card/<badge>`,
  `GET /v1/build-set-agent-uri/<badge>?metadata_hash_hex=&agent_uri=&sender=`,
  `GET /v1/get-badge-JSON/<badge>`, `GET /openapi.json`, `GET /healthz`.
  Note: badge checks default to mainnet; pass `?network=testnet`.
- CCDScan testnet: `https://testnet.ccdscan.io` returns 200. Transaction links use the query format `https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=<hash>`; the `/transactions/<hash>` path 404s. Use the query format for every transaction link.

## RegisterData anchors (live, 2026-12-04)

The fingerprint metadata entry and the RegisterData anchor are different
proofs. All three agents have both. The anchor record is in
`app/live-state.json` (`anchors` array) and in
`docs/anchor-results-20261203.json` (procurement) and
`docs/anchor-results-20261204.json` (research and price comparison); the
dashboard renders it from the live state snapshot.

- Procurement (token 1703), passport `rl_14d9c8dee5a14670`: anchor DONE
  and finalised. Transaction
  `e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67`, block
  `e0229410e6825ab171bd3d44b90fe3f9e276688fe947eda307c91356a40812b4`, fee
  5.222906 CCD, sender facilitator
  `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, payload
  `{"type":"rootline/passport/1","passportId":"rl_14d9c8dee5a14670","passportFingerprint":"14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64"}`.
  CCDScan:
  https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67
- Research (1704), passport `rl_ed39512499a283a6`: anchor DONE and
  finalised. Transaction
  `f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6`, block
  `7eeef25f7f142364bf920946ed9e1756ae08d18b310e22711205db96be164b5f`, fee
  5.1639 CCD, sender facilitator
  `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, payload
  `{"type":"rootline/passport/1","passportId":"rl_ed39512499a283a6","passportFingerprint":"ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622"}`.
  CCDScan:
  https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6
- Price comparison (1705), passport `rl_0f157c3faa5f21c0`: anchor DONE
  and finalised. Transaction
  `d8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de`, block
  `f493456bcb13e32bfa2752b3cdc3d573db0643e881bd6aa9662bd1a78215126a`, fee
  5.1639 CCD, sender facilitator
  `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, payload
  `{"type":"rootline/passport/1","passportId":"rl_0f157c3faa5f21c0","passportFingerprint":"0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b"}`.
  CCDScan:
  https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=d8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de
- The research and price comparison metadata links were completed by the
  seed signer run on 2026-12-04 ~11:57 WAT, in the live run browser tab
  on the phone, and the anchors were sent from the facilitator account
  on Isaiah's approval right after. Role metadata: research
  `1c335c118a745532c70ef3deca9b4aab1a6242fde997a384edbb583179dd6fcd`,
  price comparison
  `eb1596080eb4fda1048f443be38a5bb6b4bb85907ca5f91586b22ecdb8ab8ee1`.
  Fingerprint metadata: research
  `177e6ee53da97c4b2e142767e570a267f31462da67c521e19ecc950a9e3fd06a`,
  price comparison
  `9c8b6ae256ddad722f73c8977dc2d0f2b7399e9cfba4ec775519a090b8792cc0`.
- Provenance: all three anchors were sent by the facilitator
  account, not by the human root wallet, because the wallet cannot send
  the registerData transaction type over WalletConnect. Each anchor
  proves its fingerprint is on chain in a finalised transaction. It
  does not prove the human root sent it. The passport signature,
  verified against the human account keys, is what ties the passport to
  the human root. See `ARCHITECTURE.md` section 3.5 for the issuer
  versus submitter distinction.
- Balances after the live merchant payment (2026-12-04): facilitator 68.190618 CCD, payer 97 CCD, human 19,477.735367 CCD. x402 payment settled, transaction
  `cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910`. Live merchant payment settled, transaction
  `66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558`, 1 test CCD from the payer to the human wallet, facilitator sponsored 5.375053 CCD gas. The public verifier end to end decision was observed live on a phone on 2026-12-04: READ_DATA ALLOW and MAKE_PURCHASE DENY ACTION_NOT_PERMITTED for token 1705, reading the registry live.

## Writes (code complete, not yet run live from this VM)

- Node: `grpc.testnet.concordium.com:20000`, gRPCv2 and gRPC-web.
  SDK: `@concordium/node-sdk@9.4.0` (9.5.3 is BROKEN on npm: its
  published tarball lacks `lib/util.js` and `lib/clientV2.js`).
  Client: `ConcordiumGRPCClient` over `GrpcWebFetchTransport`.
  Sign locally with `buildBasicAccountSigner(hexKey)` plus
  `signTransaction`; submit with `sendAccountTransaction`.
- RegisterData: payload at most 256 bytes. The ROOTLINE anchor JSON is
  about 120 bytes. Read back through the finalised summary
  (`dataRegistered` event) or the wallet proxy account transactions.
- Faucet: `PUT https://wallet-proxy.testnet.concordium.com/v0/testnetGTUDrop/<account-address>`,
  one drop per account. The wallet "Request CCD" flow gives 20,000 CCD,
  once per account, only for accounts with no incoming transactions.
- Identity: testnet IP is "Test IDP (Personal)" (id 0). Issuance URL
  (from the wallet proxy `ip_info` metadata):
  `https://id-service.testnet.concordium.com/api/v1/identity`
  (recovery `.../api/v1/recover`). The request is built by
  `scripts/create-identity-request.ts` and saved in
  `state/identity-request.json`; the issuance URL is in
  `state/identity-issuance-url.txt`.

## VM network reality (2026-12-03)

GET requests to Concordium services work. POST and PUT requests hang
(grpc-web POST, MCP POST, faucet PUT, wallet proxy submitCredential
POST all timed out at 10 to 20 seconds; the egress proxy establishes
the CONNECT but no response body arrives). Native gRPC fails three
ways (proxy socket hang up, direct TLS wrong version number, direct
insecure protocol error). Node fetch to the node hangs while curl GET
to the same URL works; Node fetch to the wallet proxy works. Net
effect: reads through HTTP GET work; no chain write is possible from
this VM until POST/PUT works or the work runs from a normal network.

## Blockers for the live run

Resolved 2026-12-03 and 2026-12-04: all four below are done. Identity issued, faucet claimed, account created, and the three agents registered with metadata and anchors, through the dApp seed signer path after the WalletConnect relay stayed down. Kept here as the record of what blocked the run.

1. Identity issuance: the id-service GET hangs from the VM and its
   approval prompt timed out. The request is ready to submit the
   moment the path works.
2. Faucet claim: PUT hangs from the VM.
3. Account creation, registration, anchors: all need a working POST
   path (node gRPC-web or wallet proxy submit) or a normal network.
4. Headless signing itself is NOT disproven: signing is local SDK
   work; only submission needs the network.

## Full build run (2026-12-03, one-day build)

Everything in the four components is implemented, integrated, and green:

- `npx tsc --noEmit`: 0 errors, whole repo.
- `npx vitest run`: 123 passed, 0 failed, 10 files, including 4 live HTTP
  tests against testnet (token 0 read, token list, balance/nonce,
  consensus status). The live tests pass through the HTTP GET fallbacks
  because every node call is raced with a 10s timeout (60s for sends).
- The Rogue Subagent Test runs end to end against the saved live chain
  when the browser holds one, and in mock mode only when it does not,
  with the expected decision at every step (Step 3
  PERMISSION_EXCEEDS_PARENT, Step 4 ACTION_NOT_PERMITTED, Step 5 ALLOW
  with the verifier authorising the read only request and the separate
  live x402 demonstration showing the 1 test CCD payment settlement,
  Step 6 REVOKED_ANCESTOR for both descendants).
- Evening 2026-12-04: the same live bridge now covers the Attack Lab,
  the Verification page and the Authority graph. Each runs against the
  saved live chain when the browser holds one (LIVE, real passport IDs),
  the demo chain only when it does not (MOCK, labelled), and fails
  closed with the failure shown when a saved chain does not verify. The
  live delegation flow is built in the dApp (panel plus a new
  `api/anchor.ts` facilitator endpoint); no live delegation has been
  issued on chain yet, and the anchor endpoint is unproven live until
  one real anchor finalises through it.
- The dashboard serves its pages and the verifier REST routes are mounted
  on it (smoke tested live: POST /verify-authority returns DENY
  UNKNOWN_AGENT for an unknown agent).

Corrections found and fixed during integration (see ARCHITECTURE.md
section 12.2a for the full list):

- Badge byte order: the subindex byte comes BEFORE the 8 little-endian
  token id bytes. Token 0: `02 82 64 00 0000000000000000`. Token 1:
  `02 82 64 00 0100000000000000`. The old order produced a wrong badge
  for token 1 and decoded the live token 1 badge to id 256.
- Fingerprint convention (a): fingerprint AND signature are both taken
  over the canonical body with passportId omitted. One build agent had
  implemented the competing convention and its issuer and verifier
  disagreed; the test fixtures carried the same error.
- Register with nothing set is 7 bytes (three absent optionals + u32
  zero count), not 6.
- The verifier revocation call now passes the signer through when
  configured and lets the real client throw a clear error when absent.

Live run script: `scripts/register-demo-agents.ts`, three stages
(account, faucet, agents). Stage 1 builds a credential deployment with
`createCredentialPayload` (seed based), derives the account key and
credential id with `ConcordiumHdWallet`, signs the deployment digest,
and submits it with `RegistryClient.deployCredential`. Stage 3 registers
the three demo agents, issues their passports, links each fingerprint
with a `rootline-passport-fingerprint` metadata entry, anchors each
fingerprint with RegisterData, and saves the passports to
`state/passports/`. The precise next input for stage 1 is the identity
object: submit the form at the URL in
`state/identity-issuance-url.txt` in a browser and save the returned
identity object JSON to `state/identity-object.json`, then run
`npx tsx scripts/register-demo-agents.ts`. The token id is only known
after registration, so the fingerprint cannot be the register
metadata_hash; registration happens first with no hash, and the
fingerprint is linked afterwards (metadata entry + RegisterData anchor).
