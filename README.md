# ROOTLINE

ROOTLINE: The authority and spending control layer for AI agents.

Give agents the freedom to act, without giving them unlimited authority over your money.

A human grants an agent restricted authority. That agent delegates narrower authority to its children. Every action is checked against the chain before it is allowed, and revoking an ancestor invalidates the whole branch. For the owner, this is the spending guard: in every flow that asks ROOTLINE, an agent cannot spend beyond what was allowed. For the merchant, it is the check called before money moves: any merchant or service sends an agent and an action to the public verifier, and the verifier answers allow or deny with the reason. The dashboard, the Rogue Subagent Test, and the Attack Lab are the evidence that the layer works. They are not the product itself.

ROOTLINE combines human-rooted authority verification with on-chain financial enforcement. Its verifier establishes whether an agent is authorised, while its Concordium contract independently enforces spending limits, reservations and settlement. Cryptographically signed authorisations connect the two layers.

The chain starts from a human root. On testnet that root is a seed-derived testnet account: the human holds the account key, registered the agents on the CIS 8004 registry, and signs the root passport with the account key. The root account holds an identity credential on chain, issued by Digital Trust Solutions TestNet (identity provider 3, valid to December 2031) without real-world document verification, because testnet identities are issued without verification. The identity proof flow runs a ZK attribute proof against that testnet identity: the wallet reveals the first name attribute, the backend verifies the presentation in process and binds it to the root account's first credential read live. That proves control of the root credential, never a real-world identity. On mainnet, where identity providers verify documents before issuing, the same flow proves a document-verified identity behind the root account. See [Identity proof](#identity-proof). A child can never receive more authority than its parent holds, and revoking an ancestor invalidates every descendant at the next verification.

Judges evidence page: https://isaiah-54.github.io/rootline-/app/evidence.html. Every registry entry, badge check, anchor and payment verified live, with no wallet and no saved chain. See also [Going live](#going-live) for the mainnet path.

Demo video (2:37, 1280x720): https://youtu.be/EbC52RK4CnA?si=D_4UaPUX4tXbuJEf

Live on chain, headline evidence: procurement RegisterData anchor https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67

## Live versus mock

| What | State | Evidence |
|---|---|---|
| Agent registration | LIVE | Four agents registered on the Agent Registry (contract 12802): tokens 1703 procurement, 1704 research, 1705 price comparison, and 1754 Research, a child delegated live from procurement on 2026-12-04 |
| Role and fingerprint metadata | LIVE | All four agents have role and passport fingerprint linked as on chain metadata |
| RegisterData anchors | LIVE | All four fingerprints anchored with RegisterData transactions, finalised on testnet, sent by the facilitator account |
| Root passport signature | LIVE | The root passport is signed and verified against the human account keys |
| x402 payment | LIVE | A real 1 test CCD payment settled on chain, transaction `cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910`. Settlement gas is paid by the facilitator, not the user: about 5.56 CCD gas on that settle |
| Public verifier | LIVE | Observed on a phone on 2026-12-04: READ_DATA ALLOW and MAKE_PURCHASE DENY ACTION_NOT_PERMITTED for token 1705, with the endpoint reading the registry live. First outside caller: Christian (Blessed) ran the same check from his own phone on 2026-12-05 and again on 2026-12-06 with his own script, and got the same two decisions for token 1705 both times |
| Endpoint protection | LIVE | The anchor endpoint requires a signed issuer authorization and refuses replays and already anchored fingerprints, with a daily facilitator spend cap and a kill switch. Merchant pay has idempotency and spend caps with its own kill switch. See the Endpoint protection section |
| authorize() middleware | LIVE | Any service can call `authorize()` in `src/client/authorize.ts` against the live public verifier; the worked example in `examples/authorize-merchant/` serves its resource only on ALLOW and answers 403 on DENY |
| GitHub Action | Built, released v1.0.0 | A GitHub Action any repo can use to check an agent's authority in CI before a deploy or a payment: it calls the live public verifier and fails the step on DENY. Released as v1.0.0 on 6 Dec 2026 and usable as Isaiah-54/rootline-@v1; the Marketplace listing is pending GitHub two factor authentication on the account. Defined in action.yml, runner in scripts/verify-authority-action.mjs, usage in docs/github-action.md |
| Revocation freshness | LIVE | The public verifier takes its revocation freshness timestamp from a finalized Concordium block read before the fact reads, not from its own clock; a stale snapshot denies with STALE_REVOCATION_DATA |
| Live revocation | LIVE | The live revocation ran on 5 Dec 2026: parent token 1780 was revoked on chain, transaction `59dfcb23f82784669884ea56a567981dbb948d57dc3070dbe074f450f245094f`, fee 7.481236 CCD, and both children, tokens 1781 and 1782, went from ALLOW to DENY REVOKED_ANCESTOR. Evidence is in docs/on-chain-evidence.md items 23 to 35 and on the Live flow page, step 6. |
| Revocation against spending | LIVE | One continuous flow on 7 Dec 2026: a child agent (token 1905, fresh passport) bought for 1 CCD through the spend wallet contract, settle `cd3477ce04809387445effc69bf31a8bfbb6c95677a145669f5334f83bb55a72`; the parent authority (token 1825, fresh passport) was then revoked. Both layers denied the next purchase and no funds moved: the contract rejected a pre-signed authorisation on chain with AgentRevoked, reserve `85ae12a307d3d1109851fd1cd77fbbe8c2f01ef69c2179ab5807b52cc5806c44` finalised as reject, and the verifier denied the chain with REVOKED_ANCESTOR after the parent revocation anchor `467e51188ca95d799ca4897c314377b35d75d3f567504e0242c456444f86ae45` and refused to sign a new authorisation. Disposable facilitator rooted branch; the four live demo agents and the human root were never touched. Full record in docs/revocation-spending-demo.json and docs/on-chain-evidence.md. |
| Outside buyer dataset | LIVE, outside purchase settled | Hosted `POST /api/dataset`: authority verified first (DENY answers 200 with reason, no payment), ALLOW answers 402, the buyer signs the 1 test CCD payment from their own account, facilitator sponsors gas and settles, dataset delivered only after settlement. Buyer script `scripts/outside-buyer-buy.ts`, instructions `docs/outside-buyer.md`. First outside purchase settled 7 Dec 2026: Christian created his own testnet account (4erncWQ74A7F7zobsJoD4FEDGLtRvHSjGoKJs3iJ1yyjfgfKu6, no KYC, seed local only), paid 1 test CCD from it, dataset delivered after settlement, tx fede902769f678d1c6e92263020e9d72844b1277699431986f797e4118cfa361 finalised |
| Merchant | LIVE | Merchant A allowed the procurement agent dataset read and took a real 1 test CCD payment, transaction `66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558`, with the facilitator sponsoring 5.375053 CCD gas. Merchant B denied the price comparison agent purchase with ACTION_NOT_PERMITTED and took no payment |
| Per-agent spent ledger | LIVE | Every settled merchant payment is recorded per agent in a persistent store, keyed by its finalised transaction hash: a retried payment records once. The dashboard spending guard panel shows real per-agent remaining, the passport limit minus settled spend minus live reservations. The three settled 1 test CCD payments are backfilled from their transaction hashes |
| Atomic reservations | LIVE | Before settling, the merchant endpoint reserves the amount atomically against the agent's remaining budget with a 5-minute expiry. A reservation the budget cannot cover denies with SPEND_LIMIT_EXCEEDED; a failed settlement releases the reservation; a store failure denies instead of paying |
| Contract wallet | LIVE | A Concordium smart contract holds the funds and enforces the spending limits on chain: total budget, per transaction maximum, daily limit, spent and remaining, with atomic reservations, single-use nonces, and an owner controlled emergency pause. Every spend needs a signed authorisation from the verifier, and a valid signature never overrides the limits. Live proof 6 Dec 2026 on a disposable test branch: contract <13266,0>, 19 of 19 tests passed on chain, test agent token 1825, budget 10 CCD spent in full. On 7 Dec 2026 a merchant purchase settled through the contract wallet end to end: a fresh agent (token 1905) with a 10 CCD budget was verified, authorised, reserved and settled for exactly 1 CCD to the merchant, leaving the contract balance at 4 CCD; the revocation demonstration later that day settled one more 1 CCD child purchase, leaving 3 CCD. Full record in docs/on-chain-evidence.md, docs/contract-wallet-test-branch.json, docs/contract-purchase-run.json and docs/revocation-spending-demo.json. The four live demo agents are untouched: their funds and keys never moved |
| Signed authorisations | LIVE | The verifier signs a 5-minute authorisation binding the network, the contract address, the agent wallet, the agent, the action, the exact amount and recipient, the resource, a unique nonce and the expiry. The contract verifies the Ed25519 signature on chain and pays only the authorised recipient. A direct call without an authorisation fails on chain. Proven live 6 Dec 2026: 19 of 19 tests passed on the disposable test branch, contract <13266,0>, including eight direct-call bypass tests that all failed on chain as required |
| Rogue Subagent Test | LIVE from the saved live chain or the public passports, MOCK labelled only when neither verifies | Runs against the live chain, the saved live run or the public passports published on this site, with the real engine, labelled LIVE; falls back to the labelled mock demo chain only when neither verifies; a saved chain that does not verify fails closed |
| Attack Lab | LIVE from the saved live chain or the public passports, MOCK labelled only when neither verifies | All five attack scenarios blocked; same live bridge and fail closed rule as the Rogue Test |
| Verification page | LIVE from the saved live chain or the public passports, MOCK labelled only when neither verifies | Runs the real `verifyChain` against the live chain, labelled LIVE with the real passport IDs and the real root principal; falls back to the labelled demo chain only when neither verifies; a saved chain that does not verify fails closed |
| Authority Graph | LIVE from the saved live chain or the public passports, MOCK labelled only when neither verifies | Built with the real `buildGraph` from the live chain, labelled LIVE; falls back to the labelled demo chain only when neither verifies; a saved chain that does not verify fails closed |
| Live delegation | LIVE | Child token 1754 was delegated live from procurement on 2026-12-04. All four transactions finalised: register, role metadata, fingerprint metadata, and anchor. The anchor went through the new `api/anchor.ts` facilitator endpoint, which is now proven live |
| Agent Cards | LIVE | Cards written and hosted at https://isaiah-54.github.io/rootline-/agent-cards/1703.json, /1704.json, /1705.json and /1754.json, with SHA-256 recorded in [docs/on-chain-evidence.md](docs/on-chain-evidence.md). The owner set the URI on chain for all four agents on 2026-12-05, one `CIS-8004.setAgentURI` transaction per agent, and the hosted badge check now returns `badge_valid:true` for all four, with no issues and all checks true |
| A2A layer | Built, live verification after deploy | A2A Agent Cards for tokens 1703, 1704, 1705 and 1754 under app/a2a/, service card at /.well-known/agent-card.json, each carrying passport fingerprint, badge address and registry token as extensions. JSON-RPC task endpoint at POST /a2a, folded into the public verifier handler so the Vercel function count stays at 12: authority is verified against the live registry before a task is accepted, authorised tasks complete with the decision artifact, and a purchase task as token 1705 is rejected with ACTION_NOT_PERMITTED. Client script scripts/a2a-task.ts, guide docs/a2a.md. Testnet pilot, synchronous tasks, no streaming |
| Judges evidence | LIVE | `app/evidence.html` verifies every registry entry, badge check, anchor and payment live, with no wallet and no saved chain. A failed fetch shows FAILED plainly with the reason, never a stale snapshot as live |
| Live flow | LIVE | `app/flow.html` walks the whole flow in order with every step read live at page load: human root signed, four agents registered, four passports anchored, the public verifier allow and deny, the merchant payment trigger with its live budget, and live revocation, step 6. |
| Delegation page | LIVE read, issuance in the dApp | Live delegation lives in the dApp, and a real one was issued: token 1754. The product frontend Delegation page reads the live chain and lists the real registered agents; issuing a real child needs the parent agent private key, which is never published, so new children are issued in the live run page |
| Pages with no saved chain | LIVE from the public passports, MOCK labelled only when they do not verify | With no saved live chain the pages run the live chain from the public passports published on this site; only when the public passports do not verify do the pages run the demo chain, labelled MOCK on every page |
| Root identity credential | LIVE on chain | The root account's first credential was read live on 7 Dec 2026: identity provider 3 (Digital Trust Solutions TestNet), credId `8a94c3e8…04e529`, policy valid to December 2031, attribute commitments on chain, none revealed. Testnet identities are issued without real-world verification, so the credential proves no real-world identity |
| Identity proof flow | LIVE, proof recorded 7 Dec 2026 | `app/identity.html` plus `api/identity-challenge.ts`, `api/identity-verify.ts` and `api/identity-status.ts`: 5-minute challenge (single-use while the record store is available; signed stateless fallback with a 5-minute replay window if the store is down, see docs/identity-integration.md), wallet presentation revealing firstName only, in-process verification with `@concordium/web-sdk`, binding to the root credential read live, metadata-only record. A ZK attribute proof against a testnet identity. The root holder proved live on 7 Dec 2026 at 12:22 UTC (first name revealed, provider 3 credential, valid to December 2031); the record shows on the evidence page and judges can re-run the proof on the identity page, by wallet app barcode or browser extension |

Full transaction hashes, blocks, fees, and payloads: [docs/on-chain-evidence.md](docs/on-chain-evidence.md).

## Going live

Verification stays free to call. The money comes from the payment flow, not from charging for checks. On mainnet, ROOTLINE earns either a small facilitator fee when it settles an x402 payment, or a fee for the hosted verifier endpoint (per call or subscription). The verifier is a public endpoint any platform can call. ROOTLINE is the delegation layer on top of the registry: the registry holds the agent identities, ROOTLINE holds the delegation chain above them. The mainnet steps are: deploy against the mainnet Agent Registry (contract 10082), move the facilitator to mainnet with real CCD, point the verifier at mainnet, record revocations on chain, and set the Agent Card URI for the live agents. See `docs/submission-pack.md` field 6 for the full path.

First outside user: Christian (Blessed), who runs PAC, called the public verifier from his own phone on 2026-12-05 and got READ_DATA ALLOW and MAKE_PURCHASE DENY ACTION_NOT_PERMITTED for the price agent, token 1705. That is a pilot call by an outside caller, not adoption: one person checking one agent through the public endpoint, with no integration yet. It is the first real user evidence that the verifier answers an outside caller the same way it answers us. He ran it again on 2026-12-06, with a script he wrote himself to build the passport chain, and got the same two decisions for token 1705, with a fresh revocation snapshot at block 51748574.

## Why Concordium

Concordium is the only chain with an on chain agent registry where an agent is a real registered identity, not just a wallet address. The fingerprint anchor is tamper evident evidence anyone can check without our server, and x402 makes the payment itself conditional on the verification passing.

## Versus UCAN

UCAN is a signed permission slip an agent carries itself; ROOTLINE registers the delegation on chain, anchors its fingerprint as public evidence, and lets the merchant check it before any money moves.

## Why this is different

Attenuation is not new. UCANs, macaroons, and Biscuit tokens already shrink authority as it passes down a chain. ROOTLINE does not claim the attenuation math. The novelty is the root.

The root of every chain is a human account on Concordium, not a keypair a script generated. On testnet the human holds a funded testnet account, owns registered CIS 8004 agents (contract 12802 on testnet, tokens 1703, 1704, 1705, 1754), and signs the root passport with the human account key. Every delegation below that root names the same human principal, and the verifier walks the chain leaf to root and checks the root against the human account keys before it allows anything. A merchant that calls the verifier is not asking "does this agent hold a token". It is asking "does this action trace back to the human who authorised it". That is what no UCAN, macaroon, or Biscuit deployment on Concordium does today, because none of them is rooted in a human identity, resolved through the CIS 8004 registry, anchored with RegisterData, and checkable through one MCP call.

## Status

Hackathon: Concordium Trusted Agents, Encode Club. Submissions close 9 December 2026, 23:59 UTC. Testnet only. Entry is free. The root holds a testnet identity credential issued without real-world verification, and the identity proof flow is live; there is no KYC step on testnet.

Live on testnet now: four demo agents registered on the Agent Registry (contract 12802), tokens 1703, 1704, 1705, 1754, owned by the human wallet account. All four have their role and passport fingerprint linked as on chain metadata, and all four fingerprints are anchored with RegisterData transactions sent by the facilitator account. Procurement (token 1703) anchor `e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67`, fee 5.222906 CCD. Research (token 1704) anchor `f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6`, fee 5.1639 CCD. Price comparison (token 1705) anchor `d8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de`, fee 5.1639 CCD. Child Research (token 1754), delegated live from procurement on 2026-12-04, anchor `54d42acac0466159f373bfdd5c7c0b9290054dc9265ee0049b6eb0ea92679b17`, fee 5.218732 CCD, sent from the facilitator through the new `api/anchor.ts` endpoint, which that anchor proves live. The root passport is signed. The x402 payment of 1 test CCD is settled on chain. The live merchant payment of 1 test CCD is settled on chain, transaction `66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558`, with the facilitator sponsoring 5.375053 CCD gas. Settlement gas is paid by the facilitator, not the user. The fingerprint metadata entry and the RegisterData anchor are different proofs and are never conflated in this repo: all four agents have both. An anchor proves the fingerprint is on chain in a finalised transaction. It does not prove the human root sent it: the human wallet cannot send the registerData transaction type over WalletConnect, so the facilitator account sent all four anchors. The passport signature, verified against the human account keys, is what ties the passport to the human root, not the anchor sender. The metadata links and anchors were completed through a seed signer in the live run page, a testnet demo path: the WalletConnect relay does not answer and the Browser Wallet extension is desktop only, so the wallet app live run cannot complete on a phone through those paths. The seed stays in the browser only, never saved, never sent, and the seed signer is testnet only, not the production path. The mock demo runs end to end with no chain and no network. The Rogue Subagent Test, Attack Lab, Verification page, and Authority Graph in the product frontend run live against the live chain, the saved live run when the browser holds it or the public passports published on this site, labelled LIVE, and fall back to the labelled mock demo chain only when neither verifies. The Delegation page reads the same live chain; issuing a real child needs the parent agent private key, which is never published, so new children are issued in the live run page. A saved chain that does not verify fails closed.

## Agent Cards

The registry client code supports minting with an Agent Card URI and a SHA-256 metadata hash: see `src/registry/client.ts` `registerAgent`. The live agents were registered with the agent URI absent, so the hosted badge check first returned `badge_valid:false` for all four tokens (1703 `JyP9X3D6timub2z8EBXhg`, 1704 `JyP9X4JapkGqRADtmDW4F`, 1705 `JyP9X5Q4kmmmFHTkYhrqE`, 1754 `JyP9Y12fQ3DEuQ6wU3Qn1`), with the issue "no agent_uri set on chain, the agent has no card to check". The owner has now set the URI on chain for all four, and the hosted badge check returns `badge_valid:true` for all four, with no issues and all 14 checks true, and the on chain URI and hash match the hosted cards. The live agents now carry the Verified by Concordium badge.

The cards are written and hosted, one per agent, in ERC-8004 Agent Card format with the Concordium badge extension and a ROOTLINE passport extension carrying the passport ID and fingerprint: https://isaiah-54.github.io/rootline-/agent-cards/1703.json (SHA-256 `1e048b7376c86ac3b2cfa40e8cde64fd3ecc36b1bb73fc6dc058b9e8cc09b37a`), /1704.json (`3f47e172df5a3766f47d2de0155a452f6b3165134c88c99f7e8b2f3547cade4e`), /1705.json (`f14fc6838fcb3781ffb34d22566372d1408579232a8c50ccf424262ac7ae675c`), /1754.json (`321c3c9e907fe49eabe7a8f606bc10b5a24af89de00e5f149db88c7dd3f9aee0`). The owner set the URI on chain on 2026-12-05, one `CIS-8004.setAgentURI` transaction per agent from the root wallet, sent from the dApp Set Agent Cards panel: token 1703 `9f7a7127985bde99294b1a451b7033bad541422703931d8329ae801e03894f0b`, fee 18.24 CCD; token 1704 `10151afe2097f8949b00ef88ac9b38ee4a7e28a9f50c557861da93d4d325b59a`, fee 18.21 CCD; token 1705 `028c430f4d8d74c2f4ae67ac42711015b458db5cde1eb22650f692f102ebbaa2`, fee 18.30 CCD; token 1754 `d049e81b55375d411c83c6df1708bb3b4b73124d41876aa3435de9de30b13e60`, fee 18.21 CCD. Total 72.96 CCD. All four transactions finalised on chain. Full details: [docs/on-chain-evidence.md](docs/on-chain-evidence.md).

## Identity proof

The human root account `2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8` holds an identity credential on chain. Read live on 7 Dec 2026: identity provider 3 (Digital Trust Solutions TestNet), credId `8a94c3e8da85e430ec309ca031aff167bc96dc3358190a5ccaa4aa7fe57914f2f1b00b14d8407ea19205235ab904e529`, policy valid to December 2031, attribute commitments present, no attributes revealed. Testnet identities are issued without verification, so this credential was issued without real-world document verification. It proves no real-world identity, and ROOTLINE never claims it does.

The proof flow is live and proven: the root holder ran it on 7 Dec 2026 at 12:22 UTC from the Concordium Wallet for Testnet, first name revealed by zero knowledge proof, record persisted and shown on the evidence page. The identity page (`app/identity.html`) connects the Concordium Wallet for Testnet over WalletConnect with a tappable deep link and a copy button, so it works on one phone. The backend (`api/identity-challenge.ts`) issues a 32-byte challenge with a 5-minute TTL, bound to the root account and optionally an agent token. While the store is available it is single-use: rate limited, stored in the same Upstash KV as the spend ledger, and deleted before verification. If the store is unavailable, a signed stateless challenge is issued instead so an outage does not block the proof; in that fallback mode the same presentation could be resubmitted within its 5-minute validity and would re-verify, mitigated by the short TTL and rejection of a challenge hash matching the recorded proof whenever the store can be read. Recording is best effort in fallback mode and the response reports whether the proof was recorded. The wallet answers with a verifiable presentation revealing the first name attribute only; the statement never requests a document number or a national id. The backend (`api/identity-verify.ts`) applies strict pre-verification guards (16KB cap, exactly one account credential, issuer pinned to provider 3, presentation context equal to the challenge, statement deep-equal to the requested statement), binds the proven credId to the root account's first credential read live from testnet, checks the policy expiry, and verifies the cryptography in process with `@concordium/web-sdk` (`getPublicData` plus `verifyPresentation`). No hosted verifier trust assumption, no on-chain write, no CCD spent. Only proof metadata is recorded: issuer, credId, account, agent, challenge hash, timestamp and the revealed first name. The presentation itself is never stored. `api/identity-status.ts` reads the credential live and returns the recorded proof metadata; the evidence page shows both and states plainly when no proof has been recorded yet.

Honest claim ceiling: a ZK attribute proof against a testnet identity. A recorded proof shows the holder controls the root credential. It does not show a real-world identity, because the testnet credential was issued without document verification. On mainnet, where identity providers verify documents and liveness before issuing, the same flow with mainnet issuer pinning proves a document-verified identity behind the root account. The pattern (challenge with single-use store mode and a signed fallback, server-built statement, guards, in-process verification, credential binding) is adopted from Deplace (Apache-2.0) with attribution; the code is ROOTLINE's own. Full design: [docs/identity-integration.md](docs/identity-integration.md).

## How the protocol works

1. **Authority Passport.** One signed credential per delegation. It names the agent, its parent, the human root principal, what the agent may and may not do, when the authority expires, and how deep delegation may go. The full passport stays off chain. Only its fingerprint is anchored on chain with a RegisterData transaction. The passport format is defined in `ARCHITECTURE.md` section 3 and the types live in `src/passport/types.ts`.
2. **Attenuation.** A child permission set must fit inside its parent. A prohibited action is never delegable. Expiry cannot outlive the parent. Depth cannot exceed the parent limit. The root principal never changes down a chain. The rules are defined in `ARCHITECTURE.md` section 5 and implemented in `src/engine/attenuation.ts`.
3. **Verification.** The verifier walks the chain from leaf to root, recomputes every fingerprint, checks every anchor, verifies every signature against the key above it, checks revocation and expiry at every hop, enforces the Verified by Concordium badge (the agent's CIS-8004 token address) for every carded agent in the chain (a failed badge denies `BADGE_INVALID`; an agent with no card has no badge to enforce), checks attenuation at every hop, checks the root against the human account keys, and only then checks the requested action. A decision is never a bare yes or no. It carries the reason code, the passport it failed on, and a human readable explanation. The algorithm is defined in `ARCHITECTURE.md` section 6 and implemented in `src/engine/verify.ts`.
4. **Revocation.** Two layers. Layer one is registry revocation of the agent token. Layer two is a passport revocation record anchored with a RegisterData transaction. Revoking a passport invalidates every descendant, because the verifier walks the chain and fails the first revoked ancestor with `REVOKED_ANCESTOR`. Revocation is permanent in v1. There is no unrevoke. Revocation is enforced at two layers for spending: the verifier reads the revocation record and refuses the chain (DENY REVOKED_ANCESTOR, no new authorisation signed), and the spend wallet contract carries an on chain revoked flag that rejects even a validly signed authorisation. Both layers were proven in one flow on 7 Dec 2026 (see Status). The rules are defined in `ARCHITECTURE.md` section 8.
5. **Authority Graph.** The graph is derived from the passport store, not stored separately. Nodes are passports and edges run parent to child by parent passport hash. The blast radius simulator is a pure function over the same graph: give it a passport fingerprint and it returns every descendant that would lose authority if that passport were revoked. See `src/graph/simulator.ts`.
6. **Universal Authority Verifier.** An MCP server any merchant or service can call before serving an agent or accepting an x402 payment. It never holds keys and never issues passports. See `src/verifier/mcp.ts`.

## The demo: the Rogue Subagent Test

A human registers a procurement agent. Procurement delegates to a research agent. Research delegates to a price comparison agent with read only authority. The price comparison agent tries to buy a dataset and is refused, with the exact reason on screen. The same agent then requests an authorised read only dataset and is allowed; the separate live x402 demonstration shows the 1 test CCD payment settlement, while the mock run labels its own settlement as mock, no chain. Finally the human revokes the procurement agent through the signed revocation path and the whole branch is invalidated. One human. Three agents in the Rogue demo. One verifiable chain of authority. Zero permission escalation. On chain the live chain now has a fourth agent: token 1754, a Research child delegated live from procurement on 2026-12-04. See Status and [docs/on-chain-evidence.md](docs/on-chain-evidence.md).

Steps 3 and 4 are different checks and the demo says so on screen. Step 3 is an escalation refused at delegation time, with reason `PERMISSION_EXCEEDS_PARENT`. Step 4 is a legitimate passport refused at action time, with reason `ACTION_NOT_PERMITTED`. Confusing the two would misrepresent the system.

The full mapping is in `ARCHITECTURE.md` section 10 and the script outline is in `docs/demo-script.md`.

## Product frontend

The product UI lives in `app/` and is served from GitHub Pages at https://isaiah-54.github.io/rootline-/app/. It is separate from the live run demo page (`index.html`). It is a multi page site: every section has its own page, all sharing one header (ROOTLINE brand and navigation, current page highlighted) and one footer, and one stylesheet (`app/styles.css`) and bundle (`app/bundle.js`). The pages are generated by `scripts/build-frontend-pages.ts` from the partials in `src/frontend/pages/`. The nine pages:

1. **Dashboard** (`app/index.html`). Live testnet state: the human root account, the four registered agents (tokens 1703, 1704, 1705, 1754) with their status and metadata, balances, and the RegisterData anchor status. Reads the indexer and wallet proxy live, with a build time snapshot (`app/live-state.json`) as fallback.
2. **Authority graph** (`app/graph.html`). The delegation chain as a visual tree, built with the real `buildGraph`. Click a node to preview its blast radius with the real `simulateRevocation`. Nothing is revoked. Runs live against the live chain, the saved live run when the browser holds it or the public passports published on this site, labelled LIVE, and falls back to the labelled mock demo chain only when neither verifies. A saved chain that does not verify fails closed.
3. **Delegation** (`app/delegation.html`). Issue a child passport from a parent with the real `issuePassport`. The attenuation rules run live in the browser, so an escalation is refused on screen with its exact reason code, for example `PERMISSION_EXCEEDS_PARENT`. The page reads the live chain and lists the real registered agents. Issuing a real child needs the parent agent private key, which is never published, so new children are issued in the live run page. Live delegation lives in the dApp, and a real one was issued: token 1754.
4. **Verification** (`app/verification.html`). Pick an agent and an action and run the real `verifyChain`. Shows the verdict, the reason code, the explanation, and the chain trace. Toggles cover a revoked root (`REVOKED_ANCESTOR`) and stale revocation data (`STALE_REVOCATION_DATA`). Runs live against the live chain, the saved live run when the browser holds it or the public passports published on this site, labelled LIVE with the real passport IDs and the real root principal, and falls back to the labelled demo chain only when neither verifies. A saved chain that does not verify fails closed.
5. **x402** (`app/x402.html`). The live facilitator status and the settled 1 CCD dataset payment, read from the wallet proxy. No payment is faked. Settlement gas is paid by the facilitator, not the user.
6. **Rogue Subagent Test** (`app/rogue-test.html`). The full demo runs end to end in the browser with the real engine. Runs live against the live chain, the saved live run when the browser holds it or the public passports published on this site, labelled LIVE, and falls back to the labelled mock demo chain only when neither verifies. A saved chain that does not verify fails closed.
7. **Attack Lab** (`app/attack-lab.html`). Five attack scenarios, all blocked, run with the real engine. Runs live against the live chain, the saved live run when the browser holds it or the public passports published on this site, labelled LIVE, and falls back to the labelled mock demo chain only when neither verifies. A saved chain that does not verify fails closed.
8. **Merchant Playground** (`app/merchants.html`). Merchant A allowed the procurement agent dataset read and took a real 1 test CCD payment, finalised on testnet on 2026-12-04, transaction `66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558`, with the facilitator sponsoring 5.375053 CCD gas. Merchant B denied the price comparison agent purchase with ACTION_NOT_PERMITTED and took no payment.
9. **Judges evidence** (`app/evidence.html`). Every registry entry, badge check, RegisterData anchor and payment verified live, with no wallet and no saved chain. Each check shows LIVE or FAILED with the real values; a failed fetch shows the failure plainly, never a stale snapshot as live. The badge row shows `badge_valid:true` for all four agents, with the on chain URI and hash matching the hosted cards. The badge row also shows the raw badge check response behind a "Raw badge check response" block, with the endpoint link, so the check can be reproduced.

The mock demo chain is shared across the pages in one browser tab through `sessionStorage`, so a passport issued on the Delegation page shows in the authority graph and in verification when the user navigates there. The keys are throwaway demo keys. Pages that run live read the live chain, the saved live run when the browser holds one or the public passports published on this site, and never present the mock chain as live.

Build it with `npm run build:frontend`, which regenerates the live state snapshot and bundles `src/frontend/app.ts` into `app/bundle.js` with esbuild. Verify it in a real browser with `node scripts/verify-frontend-browser.mjs`.

## Honesty box: what ROOTLINE proves and what it does not prove

What it proves: delegated authority. Who authorised this agent, for what, until when, and whether any part of the chain has been revoked. It checks whether an action falls inside that authority, and it refuses on stale revocation data rather than allowing on old good news.

What it does not prove:

1. It does not stop a compromised parent agent key. If an attacker holds the parent agent private key, they can issue valid delegations. Key custody for agent keys is the deployer responsibility. In the demo the keys are local testnet files. In production they belong in the agent framework secret store.
2. It does not stop a compromised human account key. The root of trust is the human Concordium account. If it is stolen, the attacker can issue a new root passport. Concordium account security is outside this project.
3. It does not stop an agent that stays inside its authority and still does harm. Authority is not behaviour. A read only agent can still read and republish data it was allowed to read. That is a policy question for the human who wrote the passport, not something the verifier can detect.
4. It does not stop a merchant that does not check. Enforcement is opt in per service. A rogue agent can pay a merchant that never calls `verify_authority`. The product is the verifiable credential, not protocol enforcement.
5. It does not find revocations issued outside the service in v1. Revocations are issued through the ROOTLINE service, which anchors them and records them in the local revocation index. Discovering arbitrary RegisterData revocations by scanning the chain is out of scope for v1.
6. It does not prove the human root sent the anchor. The four RegisterData anchors were sent by the facilitator account because the human wallet cannot send the registerData transaction type over WalletConnect. Each anchor proves its fingerprint is on chain in a finalised transaction. It does not prove the human root submitted it. What ties the passport to the human root is the passport signature, verified against the human account keys in the verification algorithm, not the account that paid the anchor fee. See `ARCHITECTURE.md` section 3.5 for the issuer versus submitter distinction.
7. In v1 revocation is enforced by the verifier at check time, not by the chain itself. The verifier reads the revocation record and refuses the chain. On chain revocation records are the mainnet step.
8. It does not prove the live agents behave well inside their authority. The Agent Card gap is closed: the live agents have an Agent Card URI set on chain, the hosted badge check returns `badge_valid:true` for all four tokens, and the Verified by Concordium badge is carried by them. The badge proves the registry entry is Active and the card matches the chain; it does not prove a verified human stands behind the agent, and it does not prove the agent will act well inside its authority. The four `setAgentURI` transactions are listed in [docs/on-chain-evidence.md](docs/on-chain-evidence.md).
9. It does not remove the trusted-issuer risk on the contract wallet. The spending contract enforces the limits and reservations on chain, but it cannot read the passport chain or the revocation records itself: it trusts signed authorisations from the verifier. If the verifier signing key is compromised, an attacker can issue authorisations and spend within the contract's limits and recipient restrictions. The limits bound the loss; they do not eliminate the risk.

10. The identity proof does not prove a real-world identity. It is a ZK attribute proof against a testnet identity: the root credential was issued by Digital Trust Solutions TestNet without real-world document verification, because testnet identities are issued without verification. A recorded proof shows the holder controls the root credential. Document-verified identity is the mainnet step, running the same flow against a mainnet credential.

Concordium does not enforce delegation on chain for this deadline, because Protocol Level Locks are not live. ROOTLINE implements the signature verification, the scope attenuation, and the ancestor revocation checks in its own verification engine. The chain provides the identity layer and the tamper evident evidence layer: the registry, the anchored fingerprints, and the anchored revocation records. That distinction is explicit everywhere in this design and in the demo.

Delegation that can only shrink is not a new mechanism. Capability attenuation already exists as UCANs, macaroons, and Biscuit tokens, and the IETF has drafts on agent identity and delegation chains. What is new here is a working Concordium native product: the chain of authority is rooted in a human identity, agent identities resolve through the CIS 8004 registry, delegation fingerprints are anchored with RegisterData, and any service can verify it through one MCP call. No shipped Concordium product does that today.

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

1. A Concordium testnet account holding an identity credential, to act as the human root principal. Testnet identities are issued without real-world verification.
2. Testnet CCD from the faucet, to pay for RegisterData anchors.
3. Four registered demo agents on the testnet registry contract 12802 subindex 0: procurement, research, and price comparison, plus the child Research token 1754 delegated live from procurement, with their token ids recorded exactly as the registry returns them.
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

`revoke_delegation` requires a signed revocation authorization, not just a revoker string: an Ed25519 signature over the passport fingerprint, reason, a one time nonce and an expiry. Human revocations must be signed by a key on the revoker Concordium account; agent revocations by the granting agent key. Reused nonces are refused. See `src/verifier/revoke-auth.ts`.

### Public verifier endpoint

`api/verify-authority.ts` is a Vercel serverless function: `GET /api/verify-authority` is a health check, `POST /api/verify-authority` with `{agent, action, amountCcd?, passports}` (passports leaf first, root last) returns the same verify decision the MCP tools return. Fingerprints and signatures are recomputed by the verifier; registry status, root agent ownership and root account keys are read live from the Concordium testnet registry; anchors and revocations are read live from the root principal account transactions. It is live at https://rootline-fawn.vercel.app/api/verify-authority (health check returns HTTP 200).

### authorize() middleware

Any service can ask ROOTLINE whether an agent may act, with one call to `authorize()` in `src/client/authorize.ts`. It posts the agent, action, amount and passport chain to the live public verifier and returns the decision, with a DENY as a normal answer and a verifier that cannot be reached as a thrown error, never a guessed ALLOW. The spend limit is enforced by the verifier from the passport constraints. See the worked example in `examples/authorize-merchant/`, a small shop that serves its resource only on ALLOW and answers 403 on DENY.

### GitHub Action

Any repo can check an agent's authority in CI before a deploy or a payment with the ROOTLINE Verify Authority Action. It calls the live public verifier with the agent, the action and the passport chain, passes the step on ALLOW and fails it on DENY, and reports the decision and reason as outputs. Defined in `action.yml`, the runner is `scripts/verify-authority-action.mjs` (plain Node, zero dependencies), and the usage, the example workflow and the Marketplace release steps are in `docs/github-action.md`. The runner is covered by `test/github-action.test.ts` and was checked live against the public verifier on 6 Dec 2026: token 1705 READ_DATA returned ALLOW and token 1705 MAKE_PURCHASE returned DENY ACTION_NOT_PERMITTED. Release v1.0.0 was published on 6 Dec 2026, so workflows can use it today as `Isaiah-54/rootline-@v1`. The Marketplace listing is the remaining step and is pending GitHub two factor authentication on the account.

### Contract wallet

An agent's own wallet is advisory only: an agent holding its own key can spend directly and bypass the verifier. The contract wallet (`contracts/spend-wallet/`) closes that gap: a Concordium smart contract holds the funds and enforces the spending limits on chain (total budget, per-transaction maximum, daily limit, spent, remaining), with atomic reservations, single-use nonces, an owner controlled emergency pause, and two-step verifier key rotation with a delay (see `docs/key-rotation.md`). Every spend needs a signed authorisation from the verifier (`api/contract-approve.ts`): the authorisation binds the network, the contract address, the agent wallet, the agent, the action, the exact amount and recipient, the resource, a unique nonce and a 5-minute expiry, and the contract verifies the Ed25519 signature on chain before it releases funds. A valid signature never overrides the contract's limits. The contract is deployed at <13266,0> on testnet and its live proof ran on a disposable test branch on 6 Dec 2026: 19 of 19 tests passed on chain, test agent token 1825, budget 10 CCD spent in full. On 7 Dec 2026 a merchant purchase settled through the contract wallet end to end (`api/contract-purchase.ts`): a fresh agent (token 1905) with a 10 CCD budget was verified, authorised, reserved and settled for exactly 1 CCD to the merchant, leaving the contract balance at 4 CCD; the revocation demonstration later that day settled one more 1 CCD child purchase, leaving 3 CCD. Full record in docs/on-chain-evidence.md, docs/contract-wallet-test-branch.json, docs/contract-purchase-run.json and docs/revocation-spending-demo.json. The four live demo agents are untouched. The dashboard contract wallet panel reads the contract state live from `api/contract-spend-status.ts`.

### Endpoint protection

The public endpoints do not trust the caller. The anchor endpoint requires a signed issuer authorization: the passport issuer signs the anchor request and the endpoint verifies that signature against the passport issuer key before sending anything. Replayed authorizations are refused, already anchored fingerprints answer 409, and a duplicate check that cannot be read fails closed with no anchor sent. A daily facilitator spend cap (default 25 CCD) answers 429 when reached, For the judging period the live deployment overrides both daily caps to 1,000 CCD (7 Dec 2026) so sponsored merchant runs stay available; the account balances, not the caps, are the binding limit, and the defaults return after judging. and the kill switch `ROOTLINE_ANCHOR_DISABLED=1` answers 503 with no anchor sent. Merchant pay is idempotent: a repeated request returns the first result verbatim without re verifying the chain or re settling a payment, and it enforces per agent and per merchant spend caps plus the kill switch `ROOTLINE_MERCHANT_DISABLED=1`, which answers 503 and takes no payment. The dataset service uses the real verifier, not a stub.

## The five non negotiables

The submission is not shippable unless all five are true on a live testnet run, witnessed end to end:

1. Real Concordium testnet agent registration.
2. Real cryptographic delegation signatures.
3. A working permission escalation rejection.
4. Real ancestor revocation and descendant invalidation.
5. An independent verifier that actually makes an access decision.

## On chain evidence

The full hash list, blocks, fees, payloads, and CCDScan links for all four agents, the x402 payment, and the live merchant payment live in [docs/on-chain-evidence.md](docs/on-chain-evidence.md). Headline link: procurement RegisterData anchor https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67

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
11. `test/`: 1160 tests, all passing, 80 files (580 unique tests; each source test runs again as a compiled copy under `dist/`). The engine, the graph, the dashboard, and the demo are tested without a chain; the client tests add four live HTTP read tests against testnet (GET only). The Agent Card tests lock the four card hashes and setAgentURI parameters to the card files.
12. `docs/on-chain-evidence.md`: the full on chain evidence list for all four agents, the x402 payment, and the live merchant payment.
13. `docs/submission-pack.md`: the Encode final submission pack.

## Testnet only

Every account, key, and transaction in this repository is testnet. Demo keys live in local files under `demo-accounts/` and are gitignored. Nothing here is mainnet, and no real-world identity is involved: testnet identities are issued without real-world verification, and the identity proof is a ZK attribute proof against a testnet identity. No private key is ever printed in demo output or in logs.
