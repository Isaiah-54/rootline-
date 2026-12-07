# ROOTLINE: Encode Final Submission pack

Prepared 2026-12-04 ~11:02 WAT. Refreshed through 2026-12-07 to the live state. SUBMITTED by Isaiah from his phone on 2026-12-07 ~09:36 WAT, Checkpoint 2, challenge 'Make your Agents Accountable with Concordium'. Do NOT submit twice. Section 6 below is the path to mainnet text as submitted; the short project description as submitted opens 'Your agent cannot spend more than you allowed.'

## 1. Submission details

ROOTLINE: The authority and spending control layer for AI agents.

Give agents the freedom to act, without giving them unlimited authority over your money.

A human grants an agent restricted authority. That agent delegates narrower authority to its children. Every action is checked against the chain before it is allowed, and revoking an ancestor invalidates the whole branch. For the owner, this is the spending guard: in every flow that asks ROOTLINE, an agent cannot spend beyond what was allowed. For the merchant, it is the check called before money moves: any merchant or service sends an agent and an action to the public verifier, and the verifier answers allow or deny with the reason. A child can never hold more authority than its parent, and revoking an ancestor invalidates the whole branch. The dashboard, the Rogue Subagent Test, and the Attack Lab are the evidence that the layer works. They are not the product itself.

ROOTLINE combines human-rooted authority verification with on-chain financial enforcement. Its verifier establishes whether an agent is authorised, while its Concordium contract independently enforces spending limits, reservations and settlement. Cryptographically signed authorisations connect the two layers.

ROOTLINE's spending contract independently enforces financial limits and reservation rules, but it does not independently verify the underlying agent passport chain or revocation records. It trusts cryptographically signed authorisations issued by the ROOTLINE verifier. If the verifier's signing key is compromised, an attacker may issue fraudulent authorisations and spend available funds within the contract's enforced limits and recipient restrictions. The spending limits reduce potential losses but do not eliminate this trusted-issuer risk.

Team: Isaiah Anyahale (lead and builder), Everest (AI agent, build support).

What works today, live on Concordium testnet:
- Four demo agents registered on the Agent Registry (contract 12802), tokens 1703 (procurement), 1704 (research), 1705 (price comparison), and 1754 (Research), owned by the human wallet account. Token 1754 is a child delegated live from procurement on 2026-12-04.
- All four have their role and passport fingerprint linked as on chain metadata.
- The RegisterData anchors are done for all four fingerprints, finalised on testnet, sent from the facilitator account (not the human root wallet, which cannot send registerData). They prove the fingerprints are on chain, not that the human root attested to them.
- A live delegation has been issued on chain: token 1754 was delegated live from procurement on 2026-12-04. All four transactions finalised: register, role metadata, fingerprint metadata, and anchor. The anchor went through the new `api/anchor.ts` facilitator endpoint, which that anchor proves live.
- A real 1 test CCD x402 payment settled and finalised on testnet, transaction `cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910`. Settlement gas is paid by the facilitator, not the user: about 5.56 CCD gas on the x402 settle, and the facilitator sponsored 5.375053 CCD gas on the live merchant payment.
- The public endpoints do not trust the caller. The anchor endpoint requires a signed issuer authorization, refuses replays and already anchored fingerprints, enforces a daily facilitator spend cap, and has a kill switch. Merchant pay is idempotent and enforces spend caps with its own kill switch. The dataset service uses the real verifier.
- Per-agent settled spend is tracked in a persistent ledger: every settled merchant payment is recorded per agent, keyed by its finalised transaction hash, so a retried payment records once. The dashboard spending guard panel shows real per-agent remaining, the passport limit minus settled spend minus live reservations. The three settled 1 test CCD payments are backfilled from their transaction hashes.
- Before settling, the merchant endpoint reserves the amount atomically against the agent's remaining budget with a 5-minute expiry. A reservation the budget cannot cover denies with SPEND_LIMIT_EXCEEDED; a failed settlement releases the reservation; a store failure denies instead of paying.
- Enforced spending control is live on a disposable test branch, not only advisory: a Concordium smart contract holds the funds and enforces the spending limits on chain (total budget, per transaction maximum, daily limit, spent, remaining), with atomic reservations inside the contract, single-use nonces, an owner controlled emergency pause, and two-step verifier key rotation with a delay. Every spend needs a signed authorisation from the verifier, and a valid signature never overrides the contract's limits. A direct call to the contract without an authorisation fails on chain. Live proof 6 Dec 2026: contract <13266,0>, 19 of 19 tests passed on chain, test agent token 1825, budget 10 CCD spent in full. On 7 Dec 2026 a merchant purchase settled through the contract wallet end to end: a fresh agent (token 1905) with a 10 CCD budget was verified, authorised, reserved and settled for exactly 1 CCD to the merchant, leaving the contract balance at 4 CCD. Full record in docs/on-chain-evidence.md, docs/contract-wallet-test-branch.json and docs/contract-purchase-run.json. The four live demo agents are untouched: their funds and keys never moved.
- A public verifier endpoint is live: anyone can send a passport chain and get the engine decision, allow or deny with the reason code. No account needed, no key needed. The end to end decision was observed live on a phone on 2026-12-04: READ_DATA returned ALLOW and MAKE_PURCHASE returned DENY ACTION_NOT_PERMITTED for the price comparison agent, token 1705, with the endpoint reading the registry live. The first outside caller ran it on 2026-12-05 (see field 6).
- The Rogue Subagent Test runs end to end against the live chain, the saved live chain when the browser holds one, or the public passports published on this site, with the real engine, labelled LIVE; it falls back to the labelled mock demo chain only when neither verifies, and a saved chain that does not verify fails closed: a purchase attempt is denied, an authorised read is allowed, and revoking the root invalidates the whole branch.
- Attack Lab: all five attack scenarios blocked. Merchant Playground: the live merchant is proven on testnet. Merchant A allowed the procurement agent's dataset read and took a real 1 test CCD payment, finalised on testnet on 2026-12-04, transaction 66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558. Merchant B denied the price comparison agent's purchase with ACTION_NOT_PERMITTED and took no payment.
- Agent Cards are set on chain and the badge is valid. The cards are written and hosted, one per agent, in ERC-8004 Agent Card format with the Concordium badge extension and a ROOTLINE passport extension: https://isaiah-54.github.io/rootline-/agent-cards/1703.json, /1704.json, /1705.json and /1754.json, with SHA-256 recorded in docs/on-chain-evidence.md. The owner set the URI on chain for all four on 2026-12-05, one `setAgentURI` transaction per agent: token 1703 `9f7a7127985bde99294b1a451b7033bad541422703931d8329ae801e03894f0b` (18.24 CCD), token 1704 `10151afe2097f8949b00ef88ac9b38ee4a7e28a9f50c557861da93d4d325b59a` (18.21 CCD), token 1705 `028c430f4d8d74c2f4ae67ac42711015b458db5cde1eb22650f692f102ebbaa2` (18.30 CCD), token 1754 `d049e81b55375d411c83c6df1708bb3b4b73124d41876aa3435de9de30b13e60` (18.21 CCD), total 72.96 CCD. The hosted badge check now returns `badge_valid:true` for all four tokens, with no issues and all 14 checks true.
- Verification page and Authority graph: both run against the live chain, the saved live chain when the browser holds one, or the public passports published on this site, labelled LIVE with the real passport IDs and the real root principal, using the real engine. With no saved chain and no verifying public passports they run the demo chain, labelled MOCK. A saved chain that does not verify fails closed: the failure is shown and the demo chain is not used instead. The Delegation page reads the live chain and lists the real registered agents; issuing a real child needs the parent agent private key, which is never published, so new children are issued in the live run page. Live delegation lives in the dApp, and a real one was issued: token 1754.

What is pending, stated honestly:
- The full live wallet run is partial, not fully verified. The WalletConnect relay does not answer, and the Concordium Browser Wallet extension is officially desktop only, so the interactive live run cannot complete on a phone through those paths. The metadata and anchors were completed through a seed signer in the dApp instead (testnet demo path, seed stays in the browser only).

## 2. Link to your code

https://github.com/Isaiah-54/rootline-

## 3. Demo video

https://youtu.be/EbC52RK4CnA?si=D_4UaPUX4tXbuJEf (rootline-demo-video-v7.mp4, 2:37, 1280x720)

## 4. Testnet link

Primary on chain evidence (CCDScan, testnet):

- Live parent revocation: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=59dfcb23f82784669884ea56a567981dbb948d57dc3070dbe074f450f245094f — parent token 1780 revoked on chain 2026-12-05, fee 7.481236 CCD; both children (1781, 1782) went from ALLOW to DENY REVOKED_ANCESTOR.
- Live merchant payment: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558 — Merchant A took a real 1 test CCD payment from the procurement agent on 2026-12-04, facilitator sponsored 5.375053 CCD gas.

The product frontend on Concordium testnet: https://isaiah-54.github.io/rootline-/app/

Dashboard with the live testnet agents panel (all four linked, anchor line, 1 CCD payment line), Authority graph, Delegation, Verification, x402, Rogue Subagent Test, Attack Lab, Merchant Playground. The live run dApp is at https://isaiah-54.github.io/rootline-/index.html. The public verifier is at https://rootline-fawn.vercel.app/api/verify-authority. Full evidence, every registry entry, badge check, anchor and payment verified live: https://isaiah-54.github.io/rootline-/app/evidence.html.

## 5. Concordium components

- Agent Registry, CIS-8004, testnet contract index 12802 subindex 0. Demo agents are CIS-2 tokens. The registry client code supports minting with an Agent Card URI and a SHA-256 metadata hash. Agent Cards are set on chain: the owner sent one `setAgentURI` transaction per agent on 2026-12-05, and the hosted badge check now returns `badge_valid:true` for all four tokens, with no issues and all 14 checks true, and `verify-agent-card` returns the on chain URI and hash matching the hosted cards. The live agents carry the Verified by Concordium badge. The cards are hosted at https://isaiah-54.github.io/rootline-/agent-cards/1703.json, /1704.json, /1705.json and /1754.json, with SHA-256 and the four transaction hashes recorded in docs/on-chain-evidence.md.
- CIS-8 badge enforcement. The verifier enforces the Concordium CIS-8 badge for every hop in a passport chain: it derives each agent's badge address from its registry token and checks it live against the hosted registry MCP (`GET /v1/check-badge/<badge>?network=testnet`, testnet CIS-8 contract `<12801,0>`). A carded agent whose badge fails denies `BADGE_INVALID` with the check issues; an agent with no Agent Card has no badge to enforce and is decided by the passport chain alone. Live evidence in docs/on-chain-evidence.md item 36: all four demo agents return `badge_valid: true`; token 182, a real revoked agent with a card, returns `badge_valid: false`. The badge check proves the registry entry is Active and the card hash matches; it does not prove the caller holds the card's agentWallet key. A fresh signed challenge against that key is the next hardening step.
- RegisterData. Passport fingerprints are anchored on chain as RegisterData transactions.
- x402. The Concordium x402 payment flow, with a real 1 test CCD payment settled on testnet through a facilitator. Settlement gas is paid by the facilitator, not the user: about 5.56 CCD gas on the x402 settle, and the facilitator sponsored 5.375053 CCD gas on the live merchant payment (transaction `66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558`).
- Contract wallet (spend wallet). A Concordium smart contract holds agent funds and enforces spending rules on chain: owner-defined total budget, per-transaction maximum and daily limit per agent, with spent and remaining as contract state, atomic reservations inside the contract (reserve, settle, expire, release), single-use nonces, an owner controlled emergency pause, and two-step verifier key rotation with a delay (see docs/key-rotation.md). Every spend needs a signed authorisation from the verifier: the authorisation binds the network (genesis block hash), the contract address, the agent wallet, the agent, the action, the exact amount and recipient, the resource, a unique nonce and a 5-minute expiry, and the contract verifies the Ed25519 signature on chain before it releases funds. The contract pays only the authorised recipient, and a valid signature never overrides the contract's limits. Live proof 6 Dec 2026 on a disposable test branch: contract <13266,0>, 19 of 19 tests passed on chain (five acceptance tests, pause tests, key rotation, eight direct-call bypass tests, revocation), test agent token 1825, budget 10 CCD spent in full. On 7 Dec 2026 a merchant purchase settled through the contract wallet end to end: a fresh agent (token 1905) with a 10 CCD budget was verified, authorised, reserved and settled for exactly 1 CCD to the merchant, leaving the contract balance at 4 CCD. Full record in docs/on-chain-evidence.md, docs/contract-wallet-test-branch.json and docs/contract-purchase-run.json. The four live demo agents are untouched: their funds and keys never moved, and the merchant demo keeps working alongside it.
- Concordium Identity. On testnet the identity is mock: the human root is a seed-derived testnet account with no Concordium ID verification ever done, and the root passport is signed by the account key. That is the honest testnet position, not a verified identity. On mainnet the root principal completes Concordium ID verification once, and the verifier accepts a zero-knowledge proof of verified identity behind the root account instead of (or in addition to) the seed signature. See section 6.
- WalletConnect and Browser Wallet. Wallet connection for the live run (WalletConnect for the mobile wallet app, Browser Wallet extension for desktop).
- MCP. A verifier server with five MCP tools, plus a REST mirror and a public serverless endpoint.

## 6. Your path to mainnet

ROOTLINE is already built and proven on Concordium testnet. The path to mainnet is deployment, trust, users, and money, in that order. No rebuild is needed: the same passports, the same delegation rules, and the same spend wallet contract carry over unchanged.

1. Deployment. Point the verifier at the mainnet Agent Registry, deploy the spend wallet contract on mainnet, and move the facilitator to mainnet holding real CCD. The facilitator sponsors gas, so checking an agent costs the caller nothing. Everything a judge can test today on testnet, the registry entries, the RegisterData anchors, the badge checks, the x402 payments, the revocation, and the contract enforced budgets, runs the same way on mainnet with real value behind it.

2. Trust. On testnet the human root identity is mock, and we state that plainly. On mainnet the human completes Concordium ID verification once, and the verifier accepts a zero knowledge proof that a verified identity stands behind the root account, without revealing who the human is. That turns the chain of authority into a chain that ends at a real, verified person. Alongside it, the production switches that are already built get turned on: mandatory badges for every agent in a chain, durable rate limiting, signed merchant requests, and threshold signing for the verifier key. The boundary stays honest: the contract enforces the spending limits on chain, the verifier issues the authorisations, and the on chain budget caps the loss if a key is ever compromised.

3. Users. Two sides call the same verifier. Owners who give an agent a wallet use ROOTLINE as the spending guard: the agent cannot spend beyond what the owner allowed, and revoking the agent or any ancestor stops the whole branch. Merchants and agent platforms call the verifier before money moves, so they only serve agents whose authority traces back to a verified human. This is not theory: the first outside caller ran the public verifier from his own phone on 5 Dec 2026, and again on 6 Dec with a script he wrote himself, and got the same allow and deny decisions we get. That is a pilot call, not adoption, and we say so. The GitHub Action, released as v1.0.0, lets any team add the authority check to their pipeline in one step, which is how the first integrations land.

4. Money. Verification stays free to call, because a check nobody calls protects nobody. ROOTLINE earns from the payment flow it makes safe: a small facilitator fee when it settles an x402 payment, and a hosted verifier fee for platforms calling at volume. Daily spend caps bound the sponsored gas cost until the fees cover it, so the service cannot bleed money while it grows.

Timeline: mainnet deployment and the first ID verified agents in January 2027. Fees live and the first merchant integrations in February. Hardening complete and ten integrations by March. The Agent Registry holds who an agent is. ROOTLINE holds what that agent is allowed to do, who allowed it, and how much it may spend. Mainnet is where that layer starts guarding real money.

## Dual wedge: who uses it first

Two users, same verifier. First, owners: anyone who gives an agent a wallet, who uses ROOTLINE as the spending guard: in every flow that asks ROOTLINE, the agent cannot spend beyond what was allowed. Second, merchants: any merchant or service that calls the public verifier before money moves. The owner side is the wedge that exists today, because the problem, an agent overspending its owner's money, is already real; the merchant side grows as agent payments grow. Both sides are served by the same verifier, the same passports, and the same revocation rule.

## Production plan

Targets, not promises. Costs are in CCD, measured on testnet; the fiat cost moves with the CCD price.

Milestones:
- M1, December 2026 (done at submission): testnet end to end — four agents registered, anchored, badged, payments settled, revocation proven, public verifier live, submission sent.
- M2, January 2027: mainnet deploy — verifier pointed at the mainnet Agent Registry (contract 10082), facilitator moved to mainnet with real CCD, first mainnet agent registered under an ID-verified human root, first mainnet RegisterData anchor.
- M3, February 2027: money on — facilitator fee on settled payments and hosted verifier fee live; first 3 merchant or platform integrations.
- M4, March 2027: mainnet hardening shipped (see below); 10 integrations.

Costs, measured on testnet and carried to mainnet in CCD:
- RegisterData anchor: about 5.2 CCD each (measured 5.16 to 5.22 CCD).
- setAgentURI (Agent Card): about 18.2 CCD each (measured 18.21 to 18.30 CCD).
- x402 settle gas: about 5.4 to 5.6 CCD per payment (measured 5.375053 and about 5.56 CCD).
- Facilitator float: 1,000 CCD topped up on testnet; the same order of float covers the first mainnet month at the current daily caps (25 CCD facilitator, 15 CCD payer).
- No licence or per check cost: verification stays free to call; the facilitator fee covers the gas it sponsors.

Risks:
- Revocation freshness: the verifier reads the finalized block, then reads registry facts through separate reads; an indexer behind the snapshot height could miss a recent revocation. Today the design fails closed (stale data denies). Indexed-height proof is the hardening below.
- Facilitator economics: sponsored gas loses money until the fee lands. The daily caps bound the loss (25 CCD facilitator, 15 CCD payer) and the kill switch stops it.
- Wallet onboarding on mobile: the WalletConnect relay is unreliable and the seed signer is a testnet-only demo path. Mainnet needs a working wallet path (relay, desktop browser wallet, or ID-verified account creation).
- Adoption is early: no merchant is asking for this today. The wedge is one integration at a time, starting with the owner side.
- Key custody: the facilitator and payer keys are server secrets. Rotation, least privilege, and no key in the repo are the standing rules.

Adoption targets:
- 3 merchant or agent-platform integrations in the first quarter after mainnet.
- 10 integrations by mid 2027.
- First users are owners guarding their agents' spending and merchants verifying before payment.

## Mainnet hardening (not built on testnet, by design)

These are real gaps, recorded honestly rather than built in a rush before the deadline. Each is mainnet work, after the testnet proof above.

- Mandatory badges: in production verification a hop with no Agent Card denies `BADGE_MISSING`; a carded hop with a failing badge denies `BADGE_INVALID`. The badge-free revocation experiment (tokens 1780 to 1782, no cards) stays an explicitly isolated test mode, not a production path. The switch is a configuration flag (`ROOTLINE_REQUIRE_BADGE`), off by default on testnet and on in production. It stays off on testnet because the revocation experiment and the contract purchase agent, which has no card, are decided by the passport chain alone; flipping it would break their live runs.
- Indexed-height revocation freshness: record the indexed height of every source used for revocation checks and confirm each source has indexed at least the snapshot height; otherwise deny `STALE_REVOCATION_DATA`. Today the snapshot comes from a finalized block and stale data fails closed, but the snapshot alone does not prove every read caught up to it.
- Signed action envelope and resource delivery: the merchant verifies a signed envelope binding the agent, the action, the exact resource, the amount, the pay-to address, the network, the expiry and a nonce, before any payment; a paid request releases the actual protected resource, not only a receipt. Today the merchant endpoint returns the payment receipt; the dataset service serves data after an x402 payment on a separate path.
- Signed merchant request and durable rate limiting: the merchant signs each payment request; rate limits and idempotency live in a durable store shared across serverless instances (today the idempotency store is in-memory per warm instance and the key is now bound to the request hash). The atomic budget reserve that was listed with this item is now built and live: the merchant endpoint reserves the amount against the agent's remaining budget before settling, and the contract wallet reserves atomically on chain. The request limits are already enforced server side and are not part of this item: every public endpoint caps the passport chain at 4, the request body at 256KB with a 413, and the action name at 64 characters. What is still mainnet work is durable per key rate limiting in a shared store, so a burst from one caller cannot exhaust the verifier's registry reads.
- Agent key-possession challenge: the verifier issues a fresh nonce and the agent signs it with the key associated with its Agent Card or passport; the verifier checks the signature before accepting the request, so a copied card alone cannot impersonate the agent. Today the badge check proves the registry entry is Active and the card hash matches; it does not prove the caller holds the card's agentWallet key.
