# ROOTLINE

ROOTLINE is the authority graph for AI agents on Concordium. The chain starts from a verified human. That human proved their identity in the Concordium Wallet app, then registered an agent on the CIS 8004 registry. Every delegation descends from that verified human, and the verifier checks the chain back to that human root before it allows any action. A child agent can never receive more authority than its parent holds, and revoking an ancestor invalidates every descendant at the next verification.

## Why this is different

Attenuation is not new. UCANs, macaroons, and Biscuit tokens already shrink authority as it passes down a chain. ROOTLINE does not claim the attenuation math. The novelty is the root.

The root of every chain is a verified human identity on Concordium, not a keypair a script generated. The human verified in the Concordium Wallet app, owns a registered CIS 8004 agent (contract 12802 on testnet, tokens 1703, 1704, 1705), and signs the root passport with the human account key. Every delegation below that root names the same human principal, and the verifier walks the chain leaf to root and checks the root against the human account keys before it allows anything. A merchant that calls the verifier is not asking "does this agent hold a token". It is asking "does this action trace back to a verified human who authorised it". That is what no UCAN, macaroon, or Biscuit deployment on Concordium does today, because none of them is rooted in a verified human identity, resolved through the CIS 8004 registry, anchored with RegisterData, and checkable through one MCP call.

## Status

Hackathon: Concordium Trusted Agents, Encode Club. Submissions close 9 December 2026, 23:59 UTC. Testnet only. Entry is free and testnet identity is a mock identity, so there is no KYC step in the build.

Live on testnet now: three demo agents registered on the Agent Registry (contract 12802), tokens 1703, 1704, 1705, owned by the human wallet account. All three have their role and passport fingerprint linked as on chain metadata, and all three fingerprints are anchored with RegisterData transactions sent by the facilitator account: procurement (token 1703) `e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67`, block `e0229410e6825ab171bd3d44b90fe3f9e276688fe947eda307c91356a40812b4`, fee 5.222906 CCD; research (token 1704) `f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6`, block `7eeef25f7f142364bf920946ed9e1756ae08d18b310e22711205db96be164b5f`, fee 5.1639 CCD; price comparison (token 1705) `d8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de`, block `f493456bcb13e32bfa2752b3cdc3d573db0643e881bd6aa9662bd1a78215126a`, fee 5.1639 CCD. The root passport is signed. The x402 payment of 1 test CCD is settled on chain. The fingerprint metadata entry and the RegisterData anchor are different proofs and are never conflated in this repo: all three agents have both. An anchor proves the fingerprint is on chain in a finalised transaction. It does not prove the human root sent it: the human wallet cannot send the registerData transaction type over WalletConnect, so the facilitator account sent all three anchors. The passport signature, verified against the human account keys, is what ties the passport to the human root, not the anchor sender. The metadata links and anchors were completed through a seed signer in the live run page, a testnet demo path: the WalletConnect relay does not answer and the Browser Wallet extension is desktop only, so the wallet app live run cannot complete on a phone through those paths. The seed stays in the browser only, never saved, never sent, and the seed signer is testnet only, not the production path. The mock demo runs end to end with no chain and no network. The graph, delegation, verification, and Rogue Subagent Test in the product frontend run on a demo chain built in the browser with fresh keys, using the real engine, and are labelled mock on every page.

## How the protocol works

1. **Authority Passport.** One signed credential per delegation. It names the agent, its parent, the human root principal, what the agent may and may not do, when the authority expires, and how deep delegation may go. The full passport stays off chain. Only its fingerprint is anchored on chain with a RegisterData transaction. The passport format is defined in `ARCHITECTURE.md` section 3 and the types live in `src/passport/types.ts`.
2. **Attenuation.** A child permission set must fit inside its parent. A prohibited action is never delegable. Expiry cannot outlive the parent. Depth cannot exceed the parent limit. The root principal never changes down a chain. The rules are defined in `ARCHITECTURE.md` section 5 and implemented in `src/engine/attenuation.ts`.
3. **Verification.** The verifier walks the chain from leaf to root, recomputes every fingerprint, checks every anchor, verifies every signature against the key above it, checks revocation and expiry at every hop, checks attenuation at every hop, checks the root against the human account keys, and only then checks the requested action. A decision is never a bare yes or no. It carries the reason code, the passport it failed on, and a human readable explanation. The algorithm is defined in `ARCHITECTURE.md` section 6 and implemented in `src/engine/verify.ts`.
4. **Revocation.** Two layers. Layer one is registry revocation of the agent token. Layer two is a passport revocation record anchored with a RegisterData transaction. Revoking a passport invalidates every descendant, because the verifier walks the chain and fails the first revoked ancestor with `REVOKED_ANCESTOR`. Revocation is permanent in v1. There is no unrevoke. The rules are defined in `ARCHITECTURE.md` section 8.
5. **Authority Graph.** The graph is derived from the passport store, not stored separately. Nodes are passports and edges run parent to child by parent passport hash. The blast radius simulator is a pure function over the same graph: give it a passport fingerprint and it returns every descendant that would lose authority if that passport were revoked. See `src/graph/simulator.ts`.
6. **Universal Authority Verifier.** An MCP server any merchant or service can call before serving an agent or accepting an x402 payment. It never holds keys and never issues passports. See `src/verifier/mcp.ts`.

## The demo: the Rogue Subagent Test

A human registers a procurement agent. Procurement delegates to a research agent. Research delegates to a price comparison agent with read only authority. The price comparison agent tries to buy a dataset and is refused, with the exact reason on screen. The same agent then requests an authorised read only dataset and is allowed; the separate live x402 demonstration shows the 1 test CCD payment settlement, while the mock run labels its own settlement as mock, no chain. Finally the human revokes the procurement agent through the signed revocation path and the whole branch is invalidated. One human. Three agents. One verifiable chain of authority. Zero permission escalation.

Steps 3 and 4 are different checks and the demo says so on screen. Step 3 is an escalation refused at delegation time, with reason `PERMISSION_EXCEEDS_PARENT`. Step 4 is a legitimate passport refused at action time, with reason `ACTION_NOT_PERMITTED`. Confusing the two would misrepresent the system.

The full mapping is in `ARCHITECTURE.md` section 10 and the script outline is in `docs/demo-script.md`.

## Product frontend

The product UI lives in `app/` and is served from GitHub Pages at https://isaiah-54.github.io/rootline-/app/. It is separate from the live run demo page (`index.html`). It is a multi page site: every section has its own page, all sharing one header (ROOTLINE brand and navigation, current page highlighted) and one footer, and one stylesheet (`app/styles.css`) and bundle (`app/bundle.js`). The pages are generated by `scripts/build-frontend-pages.ts` from the partials in `src/frontend/pages/`. The six pages:

1. **Dashboard** (`app/index.html`). Live testnet state: the human root account, the three registered agents (tokens 1703, 1704, 1705) with their status and metadata, balances, and the RegisterData anchor status. Reads the indexer and wallet proxy live, with a build time snapshot (`app/live-state.json`) as fallback.
2. **Authority graph** (`app/graph.html`). The delegation chain as a visual tree, built with the real `buildGraph`. Click a node to preview its blast radius with the real `simulateRevocation`. Nothing is revoked.
3. **Delegation** (`app/delegation.html`). Issue a child passport from a parent with the real `issuePassport`. The attenuation rules run live in the browser, so an escalation is refused on screen with its exact reason code, for example `PERMISSION_EXCEEDS_PARENT`.
4. **Verification** (`app/verification.html`). Pick an agent and an action and run the real `verifyChain`. Shows the verdict, the reason code, the explanation, and the chain trace. Toggles cover a revoked root (`REVOKED_ANCESTOR`) and stale revocation data (`STALE_REVOCATION_DATA`).
5. **x402** (`app/x402.html`). The live facilitator status and the settled 1 CCD dataset payment, read from the wallet proxy. No payment is faked.
6. **Rogue Subagent Test** (`app/rogue-test.html`). The full demo runs end to end in the browser with the real engine, on a fresh chain with fresh keys.

The demo chain is shared across the six pages in one browser tab through `sessionStorage`, so a passport issued on the Delegation page shows in the authority graph and in verification when the user navigates there. The keys are throwaway demo keys.

The graph, delegation, verification and Rogue Test run on a demo chain built in the browser with fresh keys and in memory anchors. The page says so everywhere and never presents that mock chain as live. Build it with `npm run build:frontend`, which regenerates the live state snapshot and bundles `src/frontend/app.ts` into `app/bundle.js` with esbuild. Verify it in a real browser with `node scripts/verify-frontend-browser.mjs`.

## Honesty box: what ROOTLINE proves and what it does not prove

What it proves: delegated authority. Who authorised this agent, for what, until when, and whether any part of the chain has been revoked. It checks whether an action falls inside that authority, and it refuses on stale revocation data rather than allowing on old good news.

What it does not prove:

1. It does not stop a compromised parent agent key. If an attacker holds the parent agent private key, they can issue valid delegations. Key custody for agent keys is the deployer responsibility. In the demo the keys are local testnet files. In production they belong in the agent framework secret store.
2. It does not stop a compromised human account key. The root of trust is the human Concordium account. If it is stolen, the attacker can issue a new root passport. Concordium account security is outside this project.
3. It does not stop an agent that stays inside its authority and still does harm. Authority is not behaviour. A read only agent can still read and republish data it was allowed to read. That is a policy question for the human who wrote the passport, not something the verifier can detect.
4. It does not stop a merchant that does not check. Enforcement is opt in per service. A rogue agent can pay a merchant that never calls `verify_authority`. The product is the verifiable credential, not protocol enforcement.
5. It does not find revocations issued outside the service in v1. Revocations are issued through the ROOTLINE service, which anchors them and records them in the local revocation index. Discovering arbitrary RegisterData revocations by scanning the chain is out of scope for v1.
6. It does not prove the human root sent the anchor. The three RegisterData anchors were sent by the facilitator account because the human wallet cannot send the registerData transaction type over WalletConnect. Each anchor proves its fingerprint is on chain in a finalised transaction. It does not prove the human root submitted it. What ties the passport to the human root is the passport signature, verified against the human account keys in the verification algorithm, not the account that paid the anchor fee. See `ARCHITECTURE.md` section 3.5 for the issuer versus submitter distinction.

Concordium does not enforce delegation on chain for this deadline, because Protocol Level Locks are not live. ROOTLINE implements the signature verification, the scope attenuation, and the ancestor revocation checks in its own verification engine. The chain provides the identity layer and the tamper evident evidence layer: the registry, the anchored fingerprints, and the anchored revocation records. That distinction is explicit everywhere in this design and in the demo.

Delegation that can only shrink is not a new mechanism. Capability attenuation already exists as UCANs, macaroons, and Biscuit tokens, and the IETF has drafts on agent identity and delegation chains. What is new here is a working Concordium native product: the chain of authority is rooted in a verified human identity, agent identities resolve through the CIS 8004 registry, delegation fingerprints are anchored with RegisterData, and any service can verify it through one MCP call. No shipped Concordium product does that today.

## How to run

```sh
npm install
npm test
```

### Mock demo

The mock demo needs nothing but the repo. It uses an in memory fake registry client with configurable anchors, a temporary in memory passport store, and no chain and no network.

```sh
npm run demo
```

It prints one clear block per step, with the expected decision and the actual decision, and it fails loudly if any step returns the wrong reason code.

### Live demo prerequisites

The live demo runs only when the testnet pieces are in place:

1. A throwaway Concordium testnet account with a mock identity, to act as the human root principal.
2. Testnet CCD from the faucet, to pay for RegisterData anchors.
3. Three registered demo agents on the testnet registry contract 12802 subindex 0: procurement, research, and price comparison, with their token ids recorded exactly as the registry returns them.
4. The environment variables the registry client reads, including the testnet node gRPC host and port.

Then run:

```sh
ROOTLINE_LIVE=1 npm run demo
```

Live mode uses the real RegistryClient built from the environment. If the real client is not ready, live mode says so and stops instead of silently falling back to mock data.

### Dashboard

```sh
npm run dashboard
```

The dashboard listens on port 3108, or on `PORT` when that is set. It serves four pages: the chain overview at `/`, one agent page per token id at `/agent/:tokenId`, the tree view at `/graph`, and the dataset request page at `/merchant`. The merchant page shows the allow screen and the deny screen side by side. Dashboard copy contains no hyphens or dashes, and the pages read cleanly at 390 pixels wide.

### Verifier MCP

```sh
npm run verifier
```

The verifier exposes five MCP tools: `verify_authority`, `trace_authority`, `check_attenuation`, `revoke_delegation`, and `simulate_revocation`. The demo merchant calls `verify_authority` before issuing a 402. On allow the merchant returns a 402 priced at 1 test CCD and the x402 payment completes. On deny the merchant refuses with the reason and no 402 is issued.

`revoke_delegation` requires a signed revocation authorization, not just a revoker string: an Ed25519 signature over the passport fingerprint, reason, a one-time nonce and an expiry. Human revocations must be signed by a key on the revoker Concordium account; agent revocations by the granting agent key. Reused nonces are refused. See `src/verifier/revoke-auth.ts`.

### Public verifier endpoint

`api/verify-authority.ts` is a Vercel serverless function: `GET /api/verify-authority` is a health check, `POST /api/verify-authority` with `{agent, action, amountCcd?, passports}` (passports leaf first, root last) returns the same verify decision the MCP tools return. Fingerprints and signatures are recomputed by the verifier; registry status, root-agent ownership and root account keys are read live from the Concordium testnet registry; anchors and revocations are read live from the root principal account transactions. It is live at https://rootline-fawn.vercel.app/api/verify-authority (health check returns HTTP 200).

## The five non negotiables

The submission is not shippable unless all five are true on a live testnet run, witnessed end to end:

1. Real Concordium testnet agent registration.
2. Real cryptographic delegation signatures.
3. A working permission escalation rejection.
4. Real ancestor revocation and descendant invalidation.
5. An independent verifier that actually makes an access decision.

## CCDExplorer links

What is on chain today, verified against the testnet indexer. Each hash below is a real transaction on testnet.

1. Procurement agent registration, token 1703: `b5fdc6b706a33948dc3c82eca14e681adfe661d29797fc099f82362a4c039695`
2. Procurement role and fingerprint metadata, token 1703: `c1fe24af3c847d0e95769d6b921306f227cd54872ac61e8dfcc5f3e1fe818ab1`
3. Research agent registration, token 1704: `5a8bed731fd82d00581b3ede93f94622b043a4f14fa01244d552337422a3e9e8`
4. Price comparison agent registration, token 1705: `3873b2c44ffa56202c85f38f3b0133ecef44b2a8b62349509423d07b2542f300`
5. x402 payment settled, 1 test CCD: `cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910`
6. Procurement RegisterData anchor, token 1703, passport `rl_14d9c8dee5a14670`, fingerprint `14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64`: `e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67`, block `e0229410e6825ab171bd3d44b90fe3f9e276688fe947eda307c91356a40812b4`, fee 5.222906 CCD, sent by the facilitator account `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, payload `{"type":"rootline/passport/1","passportId":"rl_14d9c8dee5a14670","passportFingerprint":"14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64"}`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67
7. Research role metadata, token 1704: `1c335c118a745532c70ef3deca9b4aab1a6242fde997a384edbb583179dd6fcd`
8. Research fingerprint metadata, token 1704, passport `rl_ed39512499a283a6`, fingerprint `ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622`: `177e6ee53da97c4b2e142767e570a267f31462da67c521e19ecc950a9e3fd06a`
9. Research RegisterData anchor, token 1704, passport `rl_ed39512499a283a6`, fingerprint `ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622`: `f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6`, block `7eeef25f7f142364bf920946ed9e1756ae08d18b310e22711205db96be164b5f`, fee 5.1639 CCD, sent by the facilitator account `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, payload `{"type":"rootline/passport/1","passportId":"rl_ed39512499a283a6","passportFingerprint":"ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622"}`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6
10. Price comparison role metadata, token 1705: `eb1596080eb4fda1048f443be38a5bb6b4bb85907ca5f91586b22ecdb8ab8ee1`
11. Price comparison fingerprint metadata, token 1705, passport `rl_0f157c3faa5f21c0`, fingerprint `0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b`: `9c8b6ae256ddad722f73c8977dc2d0f2b7399e9cfba4ec775519a090b8792cc0`
12. Price comparison RegisterData anchor, token 1705, passport `rl_0f157c3faa5f21c0`, fingerprint `0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b`: `d8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de`, block `f493456bcb13e32bfa2752b3cdc3d573db0643e881bd6aa9662bd1a78215126a`, fee 5.1639 CCD, sent by the facilitator account `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, payload `{"type":"rootline/passport/1","passportId":"rl_0f157c3faa5f21c0","passportFingerprint":"0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b"}`. CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=d8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de

## Repository layout

1. `ARCHITECTURE.md`: the full design, passport format, signature model, authority rules, verification algorithm, revocation and freshness policy, assumptions.
2. `BUILD_PLAN.md`: day by day plan, 3 to 9 December, with done criteria and the biggest risk per day.
3. `src/passport/`: passport schema, types, canonicalisation, fingerprinting, issuance, store.
4. `src/engine/`: attenuation checks and chain verification.
5. `src/registry/`: Concordium testnet client, registry lookup, RegisterData anchoring, revocation index.
6. `src/verifier/`: MCP server and REST API.
7. `src/graph/`: authority graph data and blast radius simulation.
8. `src/dashboard/`: dashboard server.
9. `src/demo/`: the Rogue Subagent Test script.
10. `src/x402/`: paid dataset service and facilitator wiring.
11. `test/`: 386 tests, all passing (193 source tests; vitest also runs the compiled copies under `dist/`). The engine, the graph, the dashboard, and the demo are tested without a chain; the client tests add four live HTTP read tests against testnet (GET only).

## Testnet only

Every account, key, and transaction in this repository is testnet. Demo keys live in local files under `demo-accounts/` and are gitignored. Nothing here is mainnet, and no real identity is involved: testnet identities are mock identities. No private key is ever printed in demo output or in logs.
