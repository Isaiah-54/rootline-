# ROOTLINE — Encode Final Submission pack

Prepared 2026-12-04 ~11:02 WAT. Isaiah submits from his phone on the Encode project page. Do NOT submit twice.

## 1. Submission details

ROOTLINE is a verifiable chain of authority from a verified human through every subagent. A child can never hold more authority than its parent, and revoking an ancestor invalidates the whole branch.

Team: Isaiah Anyahale (lead and builder), Everest (AI agent, build support).

What works today, live on Concordium testnet:
- Three demo agents registered on the Agent Registry (contract 12802), tokens 1703 (procurement), 1704 (research), 1705 (price comparison), owned by the human wallet account.
- All three have their role and passport fingerprint linked as on-chain metadata.
- The RegisterData anchors are done for all three fingerprints, finalised on testnet, sent from the facilitator account (not the human root wallet, which cannot send registerData). They prove the fingerprints are on chain, not that the human root attested to them.
- A real 1 test CCD x402 payment settled and finalised on testnet.
- A public verifier endpoint is live: anyone can send a passport chain and get the engine decision, allow or deny with the reason code. No account needed, no key needed. The end to end decision was observed live on a phone on 2026-12-04: READ_DATA returned ALLOW and MAKE_PURCHASE returned DENY ACTION_NOT_PERMITTED for the price comparison agent, token 1705, with the endpoint reading the registry live.
- The Rogue Subagent Test runs end to end against the saved live chain when the browser holds one, and in mock mode only when it does not: a purchase attempt is denied, an authorised read is allowed, and revoking the root invalidates the whole branch.
- Attack Lab: all five attack scenarios blocked. Merchant Playground: the live merchant is proven on testnet. Merchant A allowed the procurement agent's dataset read and took a real 1 test CCD payment, finalised on testnet on 2026-12-04, transaction 66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558. Merchant B denied the price comparison agent's purchase with ACTION_NOT_PERMITTED and took no payment.
- Verification page and Authority graph: both run against the saved live chain when the browser holds one, labelled LIVE with the real passport IDs and the real root principal, using the real engine. With no saved chain they run the demo chain, labelled MOCK. A saved chain that does not verify fails closed: the failure is shown and the demo chain is not used instead.
- Live delegation flow built in the live run dApp: a "Delegate a live child agent" panel picks a real parent from the saved chain, checks attenuation in the browser first, registers the child token through the wallet, signs the child with the saved parent key, and anchors the child fingerprint through a new facilitator endpoint. No live delegation has been issued yet; see pending below.

What is pending, stated honestly:
- The full live wallet run is partial, not fully verified. The WalletConnect relay does not answer, and the Concordium Browser Wallet extension is officially desktop-only, so the interactive live run cannot complete on a phone through those paths. The metadata and anchors were completed through a seed signer in the dApp instead (testnet demo path, seed stays in the browser only).
- No live delegation has been issued on chain yet. The delegation flow is built in the dApp, but issuing a child needs Isaiah's phone run: wallet approval for the register and metadata transactions. The new facilitator anchor endpoint is also not yet proven live: it needs the deploy plus one real anchor to finalise before it can be called proven.

## 2. Link to your code

https://github.com/Isaiah-54/rootline-

## 3. Demo video

[VIDEO LINK — Isaiah uploads rootline-demo-video.mp4 (2:43, 1280x720) to YouTube and pastes the link here]

## 4. Testnet link

https://isaiah-54.github.io/rootline-/app/

The product frontend on Concordium testnet: Dashboard with the live testnet agents panel (all three linked, anchor line, 1 CCD payment line), Authority graph, Delegation, Verification, x402, Rogue Subagent Test, Attack Lab, Merchant Playground. The live-run dApp is at https://isaiah-54.github.io/rootline-/index.html. The public verifier is at https://rootline-fawn.vercel.app/api/verify-authority.

## 5. Concordium components

- Agent Registry, CIS-8004, testnet contract index 12802 subindex 0. Demo agents are CIS-2 tokens with Agent Cards.
- RegisterData. Passport fingerprints are anchored on chain as RegisterData transactions.
- x402. The Concordium x402 payment flow, with a real 1 test CCD payment settled on testnet through a facilitator.
- Concordium Identity. The chain starts from a verified human: the human root holds a verified Concordium identity and a funded testnet account.
- WalletConnect and Browser Wallet. Wallet connection for the live run (WalletConnect for the mobile wallet app, Browser Wallet extension for desktop).
- MCP. A verifier server with five MCP tools, plus a REST mirror and a public serverless endpoint.

## 6. Your path to mainnet

Verification stays free to call. The money comes from the payment flow, not from charging for checks. On mainnet, ROOTLINE earns either a small facilitator fee when it settles an x402 payment, or a fee for the hosted verifier endpoint (per call or subscription). The build already runs on testnet end to end: the registry contract, the RegisterData anchors, the x402 facilitator, and the verifier. The mainnet steps are: deploy against the mainnet Agent Registry (contract 10082), move the facilitator to mainnet with real CCD, point the verifier at mainnet, and keep the honest disclosure that a live wallet run needs a working relay or a desktop browser. No new cryptography is needed: the same Ed25519 passports, the same canonicalisation, and the same attenuation rules carry over unchanged.
