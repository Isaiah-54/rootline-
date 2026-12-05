# ROOTLINE: Encode Final Submission pack

Prepared 2026-12-04 ~11:02 WAT. Refreshed 2026-12-05 to the live state and the endpoint protection work. Isaiah submits from his phone on the Encode project page. Do NOT submit twice.

## 1. Submission details

ROOTLINE is the permission layer other agents call before money moves. Any merchant or service sends an agent and an action to the public verifier, and the verifier answers allow or deny with the reason, after walking the delegation chain from that agent back to a verified human. A child can never hold more authority than its parent, and revoking an ancestor invalidates the whole branch. The dashboard, the Rogue Subagent Test, and the Attack Lab are the evidence that the layer works. They are not the product itself.

Team: Isaiah Anyahale (lead and builder), Everest (AI agent, build support).

What works today, live on Concordium testnet:
- Four demo agents registered on the Agent Registry (contract 12802), tokens 1703 (procurement), 1704 (research), 1705 (price comparison), and 1754 (Research), owned by the human wallet account. Token 1754 is a child delegated live from procurement on 2026-12-04.
- All four have their role and passport fingerprint linked as on chain metadata.
- The RegisterData anchors are done for all four fingerprints, finalised on testnet, sent from the facilitator account (not the human root wallet, which cannot send registerData). They prove the fingerprints are on chain, not that the human root attested to them.
- A live delegation has been issued on chain: token 1754 was delegated live from procurement on 2026-12-04. All four transactions finalised: register, role metadata, fingerprint metadata, and anchor. The anchor went through the new `api/anchor.ts` facilitator endpoint, which that anchor proves live.
- A real 1 test CCD x402 payment settled and finalised on testnet, transaction `cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910`. Settlement gas is paid by the facilitator, not the user: about 5.56 CCD gas on the x402 settle, and the facilitator sponsored 5.375053 CCD gas on the live merchant payment.
- The public endpoints do not trust the caller. The anchor endpoint requires a signed issuer authorization, refuses replays and already anchored fingerprints, enforces a daily facilitator spend cap, and has a kill switch. Merchant pay is idempotent and enforces spend caps with its own kill switch. The dataset service uses the real verifier.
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

[VIDEO LINK — Isaiah uploads rootline-demo-video-v3.mp4 (2:58, 1280x720) to YouTube and pastes the link here; the YouTube link is still to be added by Isaiah]

## 4. Testnet link

https://isaiah-54.github.io/rootline-/app/

The product frontend on Concordium testnet: Dashboard with the live testnet agents panel (all four linked, anchor line, 1 CCD payment line), Authority graph, Delegation, Verification, x402, Rogue Subagent Test, Attack Lab, Merchant Playground. The live run dApp is at https://isaiah-54.github.io/rootline-/index.html. The public verifier is at https://rootline-fawn.vercel.app/api/verify-authority.

## 5. Concordium components

- Agent Registry, CIS-8004, testnet contract index 12802 subindex 0. Demo agents are CIS-2 tokens. The registry client code supports minting with an Agent Card URI and a SHA-256 metadata hash. Agent Cards are set on chain: the owner sent one `setAgentURI` transaction per agent on 2026-12-05, and the hosted badge check now returns `badge_valid:true` for all four tokens, with no issues and all 14 checks true, and `verify-agent-card` returns the on chain URI and hash matching the hosted cards. The live agents carry the Verified by Concordium badge. The cards are hosted at https://isaiah-54.github.io/rootline-/agent-cards/1703.json, /1704.json, /1705.json and /1754.json, with SHA-256 and the four transaction hashes recorded in docs/on-chain-evidence.md.
- RegisterData. Passport fingerprints are anchored on chain as RegisterData transactions.
- x402. The Concordium x402 payment flow, with a real 1 test CCD payment settled on testnet through a facilitator. Settlement gas is paid by the facilitator, not the user: about 5.56 CCD gas on the x402 settle, and the facilitator sponsored 5.375053 CCD gas on the live merchant payment (transaction `66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558`).
- Concordium Identity. The chain starts from a verified human: the human root holds a verified Concordium identity and a funded testnet account.
- WalletConnect and Browser Wallet. Wallet connection for the live run (WalletConnect for the mobile wallet app, Browser Wallet extension for desktop).
- MCP. A verifier server with five MCP tools, plus a REST mirror and a public serverless endpoint.

## 6. Your path to mainnet

ROOTLINE is the permission layer other agents call before money moves, and the path to mainnet is the path to more callers of that layer. Verification stays free to call. The money comes from the payment flow, not from charging for checks. On mainnet, ROOTLINE earns either a small facilitator fee when it settles an x402 payment, or a fee for the hosted verifier endpoint (per call or subscription). The verifier is a public endpoint any platform can call. ROOTLINE is the delegation layer on top of the registry: the registry holds the agent identities, ROOTLINE holds the delegation chain above them.

First outside user: Christian (Blessed), who runs PAC, called the public verifier from his own phone on 2026-12-05 and got READ_DATA ALLOW and MAKE_PURCHASE DENY ACTION_NOT_PERMITTED for the price agent, token 1705. That is a pilot call by an outside caller, not adoption: one person checking one agent through the public endpoint, with no integration yet. It is the first real user evidence that the verifier answers an outside caller the same way it answers us. The mainnet work is to turn that one pilot call into integrations: the next callers are marketplaces and agent platforms that already check the registry, and the verifier is the endpoint they call before they serve an agent or take a payment.

The build already runs on testnet end to end: the registry contract, the RegisterData anchors, the x402 facilitator, the verifier, and the protected anchor and merchant endpoints. The mainnet steps are: deploy against the mainnet Agent Registry (contract 10082), move the facilitator to mainnet with real CCD, point the verifier at mainnet, record revocations on chain, set the Agent Card URI for the mainnet agents with an owner `setAgentURI` call (already done for the four testnet agents on 2026-12-05), and keep the honest disclosure that a live wallet run needs a working relay or a desktop browser. No new cryptography is needed: the same Ed25519 passports, the same canonicalisation, and the same attenuation rules carry over unchanged.
