# ROOTLINE

ROOTLINE: The authority and spending control layer for AI agents.

Give agents the freedom to act, without giving them unlimited authority over your money.

A human grants an agent restricted authority. That agent delegates narrower authority to its children. Every action is checked against the chain before it is allowed, and revoking an ancestor invalidates the whole branch. For the owner, this is the spending guard: in every flow that asks ROOTLINE, an agent cannot spend beyond what was allowed. For the merchant, it is the check called before money moves: any merchant or service sends an agent and an action to the public verifier, and the verifier answers allow or deny with the reason.

ROOTLINE combines human rooted authority verification with on chain financial enforcement. Its verifier establishes whether an agent is authorised, while its Concordium contract independently enforces spending limits, reservations and settlement. Cryptographically signed authorisations connect the two layers. The dashboard, the Rogue Subagent Test and the Attack Lab are the evidence that the layer works. They are not the product itself.

## Try it

- Live demo: https://rootline-fawn.vercel.app/app/
- GitHub Pages: https://isaiah-54.github.io/rootline-/app/
- Documentation on the website: https://rootline-fawn.vercel.app/app/docs.html
- Start here onboarding: https://rootline-fawn.vercel.app/app/onboarding.html and [docs/onboarding.md](docs/onboarding.md)
- Judges evidence page, every registry entry, badge check, anchor and payment verified live with no wallet and no saved chain: https://isaiah-54.github.io/rootline-/app/evidence.html
- Demo video (2:37, 1280x720): https://youtu.be/EbC52RK4CnA?si=D_4UaPUX4tXbuJEf
- Tester script, a no wallet check of the live endpoints: [docs/tester.md](docs/tester.md). An outside tester ran it on 9 December 2026: 19 passed, 0 failed.

```sh
curl -L -o tester.mjs https://raw.githubusercontent.com/Isaiah-54/rootline-/main/scripts/tester.mjs
node tester.mjs
```

### Run the live demo as your own root

Anyone with a Concordium testnet account can run the live demo page. Connect your own account and the first run registers three fresh agents under your account, links each passport fingerprint in token metadata, and asks your wallet to sign the root passport: four approvals in total. You pay only testnet network fees. A fresh account can claim 20000 test CCD in the wallet under Activity, then Request CCD, once and only before the account receives anything. The page checks for at least 100 test CCD before it starts. A repeat run in the same browser reuses your saved run and sends nothing new. Your agents are yours. The run never touches the original ROOTLINE agents, passports, identity proof or evidence.

Two outside testers completed fresh anyone runs on 9 December 2026, registering tokens 2096, 2097 and 2098, and tokens 2099, 2100 and 2101, under their own accounts.

## Live evidence

Testnet only. Hackathon: Concordium Trusted Agents, Encode Club. Submissions close 9 December 2026, 23:59 UTC.

| What | State | Evidence |
|---|---|---|
| Agent registration | LIVE | Four agents on the Agent Registry (contract 12802): tokens 1703 procurement, 1704 research, 1705 price comparison, and 1754 Research, a child delegated live from procurement on 2026-12-04. All four have role and passport fingerprint linked as on chain metadata, and all four fingerprints anchored with RegisterData transactions sent by the facilitator account |
| Root passport | LIVE | Signed by the human root account and verified against the human account keys |
| Public verifier | LIVE | Token 1705: READ_DATA ALLOW and MAKE_PURCHASE DENY ACTION_NOT_PERMITTED, registry read live. First outside caller Christian (Blessed) ran the same check from his own phone on 2026-12-05 and again on 2026-12-06 with his own script, same two decisions both times. That is a pilot call by an outside caller, not adoption |
| x402 and merchant payment | LIVE | Real 1 test CCD x402 payment settled, transaction `cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910`, facilitator paid about 5.56 CCD settlement gas. Merchant A allowed the procurement dataset read and took a real 1 test CCD payment, transaction `66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558`, facilitator sponsoring 5.375053 CCD gas. Merchant B denied the price comparison purchase with ACTION_NOT_PERMITTED and took no payment |
| Outside buyer dataset | LIVE, outside purchase settled | Hosted `POST /api/dataset`: authority verified first (DENY answers 200 with reason, no payment), ALLOW answers 402, the buyer signs the 1 test CCD payment from their own account, facilitator sponsors gas and settles, dataset delivered only after settlement. First outside purchase settled 7 Dec 2026: Christian created his own testnet account `4erncWQ74A7F7zobsJoD4FEDGLtRvHSjGoKJs3iJ1yyjfgfKu6`, paid 1 test CCD from it, dataset delivered after settlement, tx `fede902769f678d1c6e92263020e9d72844b1277699431986f797e4118cfa361` finalised. Buyer script `scripts/outside-buyer-buy.ts`, instructions `docs/outside-buyer.md` |
| Spend ledger and caps | LIVE | Every settled merchant payment recorded per agent in a persistent store keyed by finalised transaction hash, so a retried payment records once. Before settling, the merchant endpoint reserves the amount atomically against remaining budget with a 5 minute expiry; a reservation the budget cannot cover denies with SPEND_LIMIT_EXCEEDED, a failed settlement releases it, and a store failure denies instead of paying. Every ancestor spend limit binds the whole branch: settled plus reserved spend by the ancestor and all recorded descendants sums against the ancestor cap, so two siblings each inside their own cap cannot together break the parent cap. A refusal denies with BRANCH_SPEND_LIMIT_EXCEEDED and takes no payment |
| Contract wallet | LIVE | Contract `<13266,0>` holds the funds and enforces total budget, per transaction maximum, daily limit, spent and remaining on chain, with atomic reservations, single use nonces and an owner controlled emergency pause. Every spend needs a signed authorisation from the verifier, and a valid signature never overrides the limits. Live proof 6 Dec 2026 on a disposable test branch: 19 of 19 tests passed on chain, test agent token 1825, budget 10 CCD spent in full, including eight direct call bypass tests that all failed on chain as required. On 7 Dec 2026 a merchant purchase settled through the contract end to end: fresh agent token 1905, 10 CCD budget, verified, authorised, reserved and settled for exactly 1 CCD to the merchant, contract balance 4 CCD; the revocation demonstration later that day settled one more 1 CCD child purchase, leaving 3 CCD. The four live demo agents are untouched |
| Signed authorisations | LIVE | The verifier signs a 5 minute authorisation binding network, contract address, agent wallet, agent, action, exact amount and recipient, resource, unique nonce and expiry. The contract verifies the Ed25519 signature on chain and pays only the authorised recipient. A direct call without an authorisation fails on chain |
| Live revocation | LIVE | 5 Dec 2026: parent token 1780 revoked on chain, transaction `59dfcb23f82784669884ea56a567981dbb948d57dc3070dbe074f450f245094f`, fee 7.481236 CCD, and both children, tokens 1781 and 1782, went from ALLOW to DENY REVOKED_ANCESTOR |
| Revocation against spending | LIVE | One continuous flow on 7 Dec 2026: child token 1905 bought for 1 CCD through the spend wallet contract, settle `cd3477ce04809387445effc69bf31a8bfbb6c95677a145669f5334f83bb55a72`; parent token 1825 was then revoked. Both layers denied the next purchase and no funds moved: the contract rejected a pre signed authorisation on chain with AgentRevoked, reserve `85ae12a307d3d1109851fd1cd77fbbe8c2f01ef69c2179ab5807b52cc5806c44` finalised as reject, and the verifier denied with REVOKED_ANCESTOR after the parent revocation anchor `467e51188ca95d799ca4897c314377b35d75d3f567504e0242c456444f86ae45` and refused to sign a new authorisation. Disposable facilitator rooted branch; the four live demo agents and the human root were never touched |
| Revocation freshness | LIVE | The verifier takes its revocation freshness timestamp from a finalised Concordium block read before the fact reads, not from its own clock; a stale snapshot denies with STALE_REVOCATION_DATA |
| Agent Cards and badge | LIVE | Cards hosted at https://isaiah-54.github.io/rootline-/agent-cards/1703.json, /1704.json, /1705.json and /1754.json. The owner set the URI on chain for all four on 2026-12-05, one `CIS-8004.setAgentURI` transaction per agent, and the hosted badge check returns `badge_valid:true` for all four. The live agents carry the Verified by Concordium badge, which is the agent CIS 8004 registry token address |
| A2A layer | LIVE 8 Dec 2026 | A2A Agent Cards for tokens 1703, 1704, 1705 and 1754 under `app/a2a/`, service card at `/.well-known/agent-card.json`, each carrying passport fingerprint, badge address and registry token as extensions. JSON-RPC task endpoint at `POST /a2a`: authority verified against the live registry before a task is accepted, authorised tasks complete with the decision artifact, and a purchase task as token 1705 is rejected with ACTION_NOT_PERMITTED. Client script `scripts/a2a-task.ts`, guide [docs/a2a.md](docs/a2a.md). Testnet pilot, synchronous tasks, no streaming |
| authorize() middleware | LIVE | `authorize()` in `src/client/authorize.ts` against the live public verifier; the worked example in `examples/authorize-merchant/` serves its resource only on ALLOW and answers 403 on DENY |
| GitHub Action | Released v1.0.0 | Any repo can check an agent authority in CI before a deploy or a payment. Released 6 Dec 2026, usable as `Isaiah-54/rootline-@v1`; Marketplace listing pending GitHub two factor authentication. Defined in `action.yml`, runner in `scripts/verify-authority-action.mjs`, usage in [docs/github-action.md](docs/github-action.md) |
| Endpoint protection | LIVE | Anchor endpoint requires a signed issuer authorisation and refuses replays and already anchored fingerprints, with a daily facilitator spend cap and a kill switch. Merchant pay has idempotency and spend caps with its own kill switch. See Endpoint protection below |
| Identity proof | LIVE, proof recorded 7 Dec 2026 | ZK attribute proof against a testnet identity, first name revealed only, provider 3 credential valid to December 2031. See Identity proof below |
| Frontend pages | LIVE, MOCK labelled only when live does not verify | Dashboard, Authority Graph, Delegation, Verification, x402, Rogue Subagent Test, Attack Lab, Merchant Playground, Judges evidence, Live flow, Identity, Start here and Docs. Pages that run the engine use the live chain, the saved live run or the public passports published on this site, labelled LIVE, and fall back to the labelled mock demo chain only when neither verifies. A saved chain that does not verify fails closed |

RegisterData anchors: procurement token 1703 `e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67`, fee 5.222906 CCD; research token 1704 `f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6`, fee 5.1639 CCD; price comparison token 1705 `d8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de`, fee 5.1639 CCD; child Research token 1754 `54d42acac0466159f373bfdd5c7c0b9290054dc9265ee0049b6eb0ea92679b17`, fee 5.218732 CCD. Headline link: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67

The fingerprint metadata entry and the RegisterData anchor are different proofs and are never conflated in this repo: all four agents have both. An anchor proves the fingerprint is on chain in a finalised transaction. It does not prove the human root sent it: the human wallet cannot send the registerData transaction type over WalletConnect, so the facilitator account sent all four anchors. The passport signature, verified against the human account keys, is what ties the passport to the human root, not the anchor sender.

Full transaction hashes, blocks, fees and payloads: [docs/on-chain-evidence.md](docs/on-chain-evidence.md), [docs/contract-wallet-test-branch.json](docs/contract-wallet-test-branch.json), [docs/contract-purchase-run.json](docs/contract-purchase-run.json), [docs/revocation-spending-demo.json](docs/revocation-spending-demo.json).

## How the protocol works

1. **Authority Passport.** One signed credential per delegation. It names the agent, its parent, the human root principal, what the agent may and may not do, when the authority expires, and how deep delegation may go. The full passport stays off chain. Only its fingerprint is anchored on chain with a RegisterData transaction, or linked in token metadata for anyone demo agents. Format in `ARCHITECTURE.md` section 3, types in `src/passport/types.ts`.
2. **Attenuation.** A child permission set must fit inside its parent. A prohibited action is never delegable. Expiry cannot outlive the parent. Depth cannot exceed the parent limit. The root principal never changes down a chain. Rules in `ARCHITECTURE.md` section 5, implemented in `src/engine/attenuation.ts`.
3. **Verification.** The verifier walks the chain leaf to root, recomputes every fingerprint, checks every anchor, verifies every signature against the key above it, checks revocation and expiry at every hop, enforces the Verified by Concordium badge for every carded agent (a failed badge denies `BADGE_INVALID`; an agent with no card has no badge to enforce), checks attenuation at every hop, checks the root against the human account keys, and only then checks the requested action. A decision carries the reason code, the passport it failed on, and a human readable explanation. Algorithm in `ARCHITECTURE.md` section 6, implemented in `src/engine/verify.ts`.
4. **Revocation.** Registry revocation of the agent token, plus a passport revocation record anchored with RegisterData. Revoking a passport invalidates every descendant: the verifier fails the first revoked ancestor with `REVOKED_ANCESTOR`. Revocation is permanent in v1, there is no unrevoke. For spending it is enforced at two layers: the verifier refuses the chain and signs no new authorisation, and the spend wallet contract carries an on chain revoked flag that rejects even a validly signed authorisation. Both layers were proven in one flow on 7 Dec 2026. Rules in `ARCHITECTURE.md` section 8.
5. **Authority Graph.** Derived from the passport store, not stored separately. Nodes are passports, edges run parent to child by parent passport hash. The blast radius simulator returns every descendant that would lose authority if a passport were revoked. See `src/graph/simulator.ts`.
6. **Universal Authority Verifier.** An MCP server and public REST endpoint any merchant or service can call before serving an agent or accepting an x402 payment. It never holds keys and never issues passports. See `src/verifier/mcp.ts`.

### The Rogue Subagent Test

A human registers a procurement agent. Procurement delegates to a research agent. Research delegates to a price comparison agent with read only authority. The price comparison agent tries to buy a dataset and is refused, with the exact reason on screen. The same agent then requests an authorised read only dataset and is allowed. Finally the human revokes the procurement agent and the whole branch is invalidated. On chain the live chain has a fourth agent: token 1754, delegated live from procurement on 2026-12-04.

Step 3 is an escalation refused at delegation time, reason `PERMISSION_EXCEEDS_PARENT`. Step 4 is a legitimate passport refused at action time, reason `ACTION_NOT_PERMITTED`. The demo says so on screen. Step 7 shows the branch cap: a parent cap of 5, two siblings spending 4 each, the second denied with `BRANCH_SPEND_LIMIT_EXCEEDED`, labelled MOCK because it runs the same branch cap code as a worked example. Mapping in `ARCHITECTURE.md` section 10, script outline in `docs/demo-script.md`.

An outside tester ran the Rogue Test with the live public passports on 8 Dec 2026 and every step matched. Their feedback, that the step 5 mock label was too easy to miss and that sibling spend was not summed against the parent cap, was fixed the same night: every step now carries a LIVE or MOCK badge of equal prominence, and branch cumulative caps shipped in the verifier spend ledger.

## Identity proof

The human root account `2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8` holds an identity credential on chain, read live on 7 Dec 2026: identity provider 3 (Digital Trust Solutions TestNet), credId `8a94c3e8da85e430ec309ca031aff167bc96dc3358190a5ccaa4aa7fe57914f2f1b00b14d8407ea19205235ab904e529`, policy valid to December 2031, attribute commitments present, no attributes revealed. Testnet identities are issued without verification, so this credential was issued without real world document verification. It proves no real world identity, and ROOTLINE never claims it does.

The proof flow is live and proven: the root holder ran it on 7 Dec 2026 at 12:22 UTC, first name revealed by zero knowledge proof, record persisted and shown on the evidence page. The identity page (`app/identity.html`) now presents that recorded proof as evidence, with no wallet connect, because the proof is root only and already recorded. The backend (`api/identity-challenge.ts`, `api/identity-verify.ts`, `api/identity-status.ts`) issues a 32 byte challenge with a 5 minute TTL bound to the root account. While the store is available the challenge is single use, rate limited, stored in the same Upstash KV as the spend ledger and deleted before verification. If the store is unavailable, a signed stateless challenge is issued instead; in that fallback mode the same presentation could be resubmitted within its 5 minute validity and would re verify, mitigated by the short TTL and rejection of a challenge hash matching the recorded proof whenever the store can be read. The wallet presentation reveals the first name attribute only; the statement never requests a document number or a national id. The backend applies strict pre verification guards, binds the proven credId to the root account first credential read live from testnet, checks policy expiry, and verifies the cryptography in process with `@concordium/web-sdk`. No hosted verifier trust assumption, no on chain write, no CCD spent. Only proof metadata is recorded; the presentation itself is never stored.

Honest claim ceiling: a ZK attribute proof against a testnet identity. A recorded proof shows the holder controls the root credential. It does not show a real world identity. On mainnet, where identity providers verify documents and liveness before issuing, the same flow with mainnet issuer pinning proves a document verified identity behind the root account. Full design: [docs/identity-integration.md](docs/identity-integration.md).

## Integrate

### Public verifier endpoint

`GET /api/verify-authority` is a health check. `POST /api/verify-authority` with `{agent, action, amountCcd?, passports}`, passports leaf first and root last, returns the verify decision. Fingerprints and signatures are recomputed by the verifier; registry status, root agent ownership and root account keys are read live from the Concordium testnet registry; anchors and revocations are read live from the root principal account transactions. Live at https://rootline-fawn.vercel.app/api/verify-authority (health check returns HTTP 200). No account or API key is required, and it fails closed when required verification data is unavailable. Copy and paste examples are in [docs/onboarding.md](docs/onboarding.md) and on the website Docs page.

### authorize() middleware

Any service can ask ROOTLINE whether an agent may act with one call to `authorize()` in `src/client/authorize.ts`. It posts the agent, action, amount and passport chain to the live public verifier and returns the decision, with a DENY as a normal answer and a verifier that cannot be reached as a thrown error, never a guessed ALLOW. The spend limit is enforced by the verifier from the passport constraints. Worked example in `examples/authorize-merchant/`, guide in [docs/merchant-integration.md](docs/merchant-integration.md).

### Verifier MCP

```sh
npm run verifier
```

Five MCP tools: `verify_authority`, `trace_authority`, `check_attenuation`, `revoke_delegation` and `simulate_revocation`. The demo merchant calls `verify_authority` before issuing a 402: on allow it returns a 402 priced at 1 test CCD and the x402 payment completes; on deny it refuses with the reason and no 402 is issued. `revoke_delegation` requires a signed revocation authorisation, an Ed25519 signature over the passport fingerprint, reason, one time nonce and expiry. Human revocations must be signed by a key on the revoker Concordium account; agent revocations by the granting agent key. Reused nonces are refused. See `src/verifier/revoke-auth.ts`. MCP runs locally as a stdio server; there is no hosted MCP endpoint, and REST is the easy public integration.

### A2A

Agents discover ROOTLINE Agent Cards and send tasks through `POST /a2a`. Authority is verified against the live registry before a task is accepted. Guide in [docs/a2a.md](docs/a2a.md), service card at https://rootline-fawn.vercel.app/.well-known/agent-card.json

### GitHub Action

```yaml
- uses: Isaiah-54/rootline-@v1
```

The action calls the live public verifier with the agent, the action and the passport chain, passes the step on ALLOW and fails it on DENY, and reports the decision and reason as outputs. Runner `scripts/verify-authority-action.mjs`, plain Node with zero dependencies, covered by `test/github-action.test.ts` and checked live on 6 Dec 2026: token 1705 READ_DATA ALLOW, token 1705 MAKE_PURCHASE DENY ACTION_NOT_PERMITTED. Usage and Marketplace steps in [docs/github-action.md](docs/github-action.md).

### Contract wallet

An agent's own wallet is advisory only: an agent holding its own key can spend directly and bypass the verifier. The contract wallet (`contracts/spend-wallet/`) closes that gap for funds held in the contract. Every spend needs a signed authorisation from the verifier (`api/contract-approve.ts`) binding network, contract address, agent wallet, agent, action, exact amount and recipient, resource, unique nonce and 5 minute expiry; the contract verifies the Ed25519 signature on chain before it releases funds, and a valid signature never overrides the contract limits. Two step verifier key rotation with a delay is in [docs/key-rotation.md](docs/key-rotation.md). The dashboard contract wallet panel reads contract state live from `api/contract-spend-status.ts`. Contract link: https://testnet.ccdscan.io/contracts?dcount=1&dentity=contract&dcontractAddressIndex=13266&dcontractAddressSubIndex=0

### Endpoint protection

The public endpoints do not trust the caller. The anchor endpoint requires a signed issuer authorisation verified against the passport issuer key before anything is sent. Replayed authorisations are refused, already anchored fingerprints answer 409, and a duplicate check that cannot be read fails closed with no anchor sent. A daily facilitator spend cap, default 25 CCD, answers 429 when reached; for the judging period the live deployment overrides both daily caps to 1,000 CCD (7 Dec 2026) so sponsored merchant runs stay available, and the defaults return after judging. The kill switch `ROOTLINE_ANCHOR_DISABLED=1` answers 503 with no anchor sent. Merchant pay is idempotent, a repeated request returns the first result verbatim without re verifying or re settling, and it enforces per agent and per merchant spend caps plus the kill switch `ROOTLINE_MERCHANT_DISABLED=1`, which answers 503 and takes no payment. The dataset service uses the real verifier, not a stub.

## Why Concordium, and why this is different

Concordium is the only chain with an on chain agent registry where an agent is a real registered identity, not just a wallet address. The fingerprint anchor is tamper evident evidence anyone can check without our server, and x402 makes the payment itself conditional on the verification passing.

Attenuation is not new. UCANs, macaroons and Biscuit tokens already shrink authority as it passes down a chain, and ROOTLINE does not claim the attenuation math. UCAN is a signed permission slip an agent carries itself; ROOTLINE registers the delegation on chain, anchors its fingerprint as public evidence, and lets the merchant check it before any money moves. The novelty is the root: every chain starts from a human account on Concordium, not a keypair a script generated. The human owns registered CIS 8004 agents (contract 12802 on testnet, tokens 1703, 1704, 1705, 1754) and signs the root passport with the human account key. Every delegation below that root names the same human principal, and the verifier walks the chain leaf to root and checks the root against the human account keys before it allows anything. A merchant is not asking whether the agent holds a token. It is asking whether this action traces back to the human who authorised it.

Concordium does not enforce delegation on chain for this deadline, because Protocol Level Locks are not live. ROOTLINE implements signature verification, scope attenuation and ancestor revocation checks in its own verification engine. The chain provides the identity layer and the tamper evident evidence layer: the registry, the anchored fingerprints and the anchored revocation records.

## Honesty box: what ROOTLINE proves and what it does not prove

What it proves: delegated authority. Who authorised this agent, for what, until when, and whether any part of the chain has been revoked. It checks whether an action falls inside that authority, and it refuses on stale revocation data rather than allowing on old good news.

What it does not prove:

1. It does not stop a compromised parent agent key. An attacker holding it can issue valid delegations. Key custody for agent keys is the deployer responsibility: local testnet files in the demo, the agent framework secret store in production.
2. It does not stop a compromised human account key. The root of trust is the human Concordium account; if it is stolen, the attacker can issue a new root passport.
3. It does not stop an agent that stays inside its authority and still does harm. Authority is not behaviour. A read only agent can still read and republish data it was allowed to read.
4. It does not stop a merchant that does not check. Enforcement is opt in per service. The product is the verifiable credential, not protocol enforcement.
5. It does not find revocations issued outside the service in v1. Revocations are issued through the ROOTLINE service, which anchors them and records them in the local revocation index. Discovering arbitrary RegisterData revocations by scanning the chain is out of scope for v1.
6. It does not prove the human root sent the anchor. The four RegisterData anchors were sent by the facilitator account because the human wallet cannot send the registerData transaction type over WalletConnect. What ties the passport to the human root is the passport signature, not the account that paid the anchor fee. See `ARCHITECTURE.md` section 3.5.
7. Revocation is enforced by the verifier at check time and, for contract funds, by the contract revoked flag. The chain itself does not refuse a revoked agent outside those flows. On chain revocation records are the mainnet step.
8. The badge proves the registry entry is Active and the card matches the chain. It does not prove a verified human stands behind the agent, and it does not prove the agent will act well inside its authority.
9. It does not remove the trusted issuer risk on the contract wallet. The contract cannot read the passport chain or revocation records itself: it trusts signed authorisations from the verifier. If the verifier signing key is compromised, an attacker can spend within the contract limits and recipient restrictions. The limits bound the loss; they do not eliminate the risk. There is no recipient allowlist on the deployed spend wallet, and no owner withdrawal or deposit function.
10. The identity proof does not prove a real world identity. It is a ZK attribute proof against a testnet identity issued without document verification. Document verified identity is the mainnet step.
11. Branch cumulative caps are verifier side, not contract side. The contract wallet budgets are still per agent; a shared branch pool inside the contract is roadmap. Ledger entries recorded before branch caps shipped carry no ancestor keys, so descendant spend counts from the first entry recorded with ancestors.
12. Enforcement is real for flows routed through ROOTLINE and for funds held in the contract wallet. It is advisory for an agent's own wallet spending outside those flows.
13. Self service passport management for arbitrary developer agents, a published SDK package and a hosted MCP endpoint are roadmap. Today a developer can call the public verifier, use the merchant example, the GitHub Action, A2A, local MCP and the anyone live demo.

## Going live

Verification stays free to call. The money comes from the payment flow, not from charging for checks. On mainnet, ROOTLINE earns either a small facilitator fee when it settles an x402 payment, or a fee for the hosted verifier endpoint, per call or subscription. The registry holds the agent identities; ROOTLINE holds the delegation chain above them. Mainnet steps: deploy against the mainnet Agent Registry (contract 10082), move the facilitator to mainnet with real CCD, point the verifier at mainnet, record revocations on chain, set the Agent Card URI for the live agents, complete a security review, and run the identity flow against a document verified mainnet credential. See `docs/submission-pack.md` field 6 for the full path.

## Run locally

```sh
npm install
npm test
npm run demo
```

The mock demo needs nothing but the repo: an in memory fake registry client, a temporary in memory passport store, no chain and no network. It prints one block per step with the expected and actual decision, and fails loudly if any step returns the wrong reason code.

Live mode needs a Concordium testnet account holding an identity credential, testnet CCD for RegisterData anchors, the four registered demo agents on registry contract 12802, and the environment variables the registry client reads, including the testnet node gRPC host and port.

```sh
ROOTLINE_LIVE=1 npm run demo
npm run dashboard
npm run verifier
npm run build:frontend
```

Live mode uses the real RegistryClient built from the environment. If the real client is not ready, live mode says so and stops instead of silently falling back to mock data. The dashboard listens on port 3108, or on `PORT` when set, and serves the chain overview at `/`, one agent page per token id at `/agent/:tokenId`, the tree view at `/graph` and the dataset request page at `/merchant`. The product frontend in `app/` is generated by `scripts/build-frontend-pages.ts` from `src/frontend/pages/`; verify it in a real browser with `node scripts/verify-frontend-browser.mjs`.

## Repository layout

- `ARCHITECTURE.md`: full design, passport format, signature model, authority rules, verification algorithm, revocation and freshness policy, assumptions.
- `BUILD_PLAN.md`: day by day plan, 3 to 9 December, with done criteria.
- `src/passport/`: passport schema, types, canonicalisation, fingerprinting, issuance, store.
- `src/engine/`: attenuation checks and chain verification.
- `src/registry/`: Concordium testnet client, registry lookup, RegisterData anchoring, revocation index.
- `src/verifier/`: MCP server and REST API.
- `src/client/`: `authorize()` middleware.
- `src/graph/`: authority graph data and blast radius simulation.
- `src/dashboard/`: dashboard server.
- `src/demo/`: the Rogue Subagent Test script.
- `src/x402/`: paid dataset service and facilitator wiring.
- `contracts/spend-wallet/`: Concordium spending contract.
- `app/`: product frontend, generated pages, Agent Cards and A2A cards.
- `api/`: public verifier, A2A, dataset, merchant, anchor, identity and contract endpoints.
- `docs/`: onboarding, merchant integration, A2A, tester script, identity, x402, GitHub Action, on chain evidence and submission pack.
- `test/`: 1380 tests passing, 96 files, source tests plus compiled copies under `dist/`. Agent Card tests lock the four card hashes and setAgentURI parameters to the card files.

## Testnet only

Every account, key and transaction in this repository is testnet. Demo keys live in local files under `demo-accounts/` and are gitignored. Nothing here is mainnet, and no real world identity is involved: testnet identities are issued without real world verification, and the identity proof is a ZK attribute proof against a testnet identity. No private key is ever printed in demo output or in logs.
