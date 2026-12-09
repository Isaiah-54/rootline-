# ROOTLINE final checklist

Run through this the day before you submit, and again on the morning of the submission. Every item names what to open, what to look for, and the value you should see. A value that does not match is a stop: fix it before you submit, do not explain it away.

Deadline: 9 Dec 2026, 23:59 UTC. Judging: 10 to 11 Dec 2026. Submit once only, from the Encode project page.

## 1. README first screen

Open: https://github.com/Isaiah-54/rootline-

1. First line after the title is the positioning: "ROOTLINE: The authority and spending control layer for AI agents."
2. Next is the tagline: "Give agents the freedom to act, without giving them unlimited authority over your money."
3. Next is the plain story: "A human grants an agent restricted authority..." The plain story comes before the mechanism paragraph, never after it.
4. The trusted issuer caveat is in the Honesty box, not in the first screen. Search the first screen for the words "trusted issuer": they must not appear before the "Live versus mock" heading.
5. The demo video link is the v4 link, and the judges evidence link points at the evidence page.

## 2. Dashboard

Open: https://rootline-fawn.vercel.app/app/ (or https://isaiah-54.github.io/rootline-/app/)

1. Headline reads "Your agent cannot spend more than you allowed".
2. Lede starts "A human owns a registered agent on Concordium." and ends with the merchant sentence: "Any merchant or service sends an agent and an action to the public verifier, and the verifier answers allow or deny with the reason."
3. "Judge path" sits near the top, with four steps in order: Evidence page, Live Flow page, Rogue Subagent Test, Contract wallet section. Each step is a link and each link opens.
4. Spending guard panel shows real per agent remaining, and shows unknown, never 0, when the ledger cannot be read.
5. Contract wallet panel shows contract 13266, 0, balance 4 CCD, test agent token 1825 with budget 10 CCD, spent 10 CCD, 0 CCD left, revoked.

## 3. Evidence page

Open: https://isaiah-54.github.io/rootline-/app/evidence.html

1. Summary line reads "19 of 19 checks read live, 0 failed, 0 shown from the on chain record." No FAILED badge anywhere on the page.
2. Four agent cards, tokens 1703, 1704, 1705, 1754. Each shows registry LIVE, metadata LIVE, badge check LIVE with badge valid true, anchor LIVE.
3. Two payment cards, both LIVE: Merchant A and x402 settlement, each 1 test CCD, finalised, success.
4. Contract wallet card shows LIVE: contract 13266, 0, test agent token 1825, budget 10 CCD, spent 10 CCD, 0 CCD left, revoked true, balance 4 CCD, and the line "19 of 19 tests passed on chain on 6 Dec 2026, and on 7 Dec 2026 a merchant purchase settled through the contract wallet end to end".
5. Press "Recheck live now": the page reads again and still shows 19 of 19.

## 4. Live flow page

Open: https://isaiah-54.github.io/rootline-/app/flow.html

1. Step 1 Human root: account 2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8, balance read live, and the note that testnet identity is mock.
2. Step 2 Agents registered: all four tokens listed, each Active.
3. Step 3 Passports anchored: all four anchors read live, finalised.
4. Step 4 Verify allow and deny: token 1705 READ_DATA ALLOW, MAKE_PURCHASE DENY ACTION_NOT_PERMITTED, both from the live verifier.
5. Step 5 Merchant pays: budget panel reads live; Merchant A allowed with a 1 test CCD payment, Merchant B denied with no payment. If the daily cap is hit the trigger is hidden with a plain reason; that is correct behaviour, not a failure.
6. Step 6 Revocation kills the branch: revocation transaction 59dfcb23f82784669884ea56a567981dbb948d57dc3070dbe074f450f245094f finalised, both children DENY REVOKED_ANCESTOR.
7. Step 7 Contract wallet enforces the spending: 19 of 19 tests passed, contract 13266, 0, budget 10 CCD spent in full, balance 4 CCD, live state read from the contract.

## 5. Rogue Subagent Test

Open: https://isaiah-54.github.io/rootline-/app/rogue-test.html

1. Run the test against the live chain (or the public passports). The rogue purchase is denied with ACTION_NOT_PERMITTED.
2. The page states the 1 test CCD never moves.
3. No MOCK label unless the live chain genuinely cannot be reached, and then the label must say why.

## 6. Merchant payment

1. Open the Merchant A payment on CCDScan: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558. It is finalised, success, 1 test CCD, 4 Dec 2026, facilitator sponsored 5.375053 CCD gas.
2. Known gap, stated plainly: the real count of settled 1 test CCD payments is four, not three. The fourth is transaction ec50716115a94560b2c4df879b7d6c17b370e96b93caa3e0672480e08ca549ea, 6 Dec 2026, block 51739090, finalised, success. It is not in the spend ledger, so the dashboard and the pack say three. Do not change the number to four in the pack or the README without fixing the ledger first: the ledger is the source the dashboard reads, and the words must match what the ledger holds.

## 7. Public verifier

Call: POST https://rootline-fawn.vercel.app/api/verify-authority with agent token 1705 and the passport chain, leaf first, root last.

1. Action READ_DATA returns ALLOW.
2. Action MAKE_PURCHASE returns DENY ACTION_NOT_PERMITTED.
3. Christian ran the same two calls from his own phone on 5 Dec 2026 and again on 6 Dec 2026 with his own script, and got the same two decisions both times.

## 8. Live revocation

1. Open the revocation transaction: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=59dfcb23f82784669884ea56a567981dbb948d57dc3070dbe074f450f245094f. Finalised, success, fee 7.481236 CCD, 5 Dec 2026.
2. Parent token 1780 revoked. Children 1781 and 1782 went from ALLOW on READ_DATA to DENY REVOKED_ANCESTOR after it. The four demo agents were never touched.

## 9. Contract wallet proof

1. Open the contract: https://testnet.ccdscan.io/contracts?dcount=1&dentity=contract&dcontractAddressIndex=13266&dcontractAddressSubIndex=0. Contract 13266, subindex 0.
2. Module ref 1d9154722270e3160b8664ef9271216cf980e30652f3ea562fb27b35735f7b3b, deploy transaction 0bd104eb516e875fccbbc38897a55d75a1b52b2ef5b1389ea87b02b56d85d147, fee 493.311570 CCD.
3. Test agent token 1825, passport rl_3be2f9e9ab2671b8, budget 10 CCD, spent 10 CCD, 0 CCD left, revoked, contract balance 4 CCD.
4. 19 of 19 tests passed on chain, 6 Dec 2026. Full record in docs/on-chain-evidence.md and docs/contract-wallet-test-branch.json.
5. The evidence page contract wallet card and the flow page step 7 both read this state live and match it.

## 10. GitHub Action release v1.0.0

Open: https://github.com/Isaiah-54/rootline-/releases/tag/v1.0.0

1. Release v1.0.0 is published and marked Latest, on commit 887d2fa4.
2. Tags v1.0.0 and v1 both exist on the same commit. Workflows can use Isaiah-54/rootline-@v1.
3. No Marketplace listing. The Developer Agreement v2.4 was accepted, but two factor authentication is not set up on the Isaiah-54 account, so GitHub does not allow a Marketplace publish. This is expected, not a failure.

## 11. Demo video

Open: https://youtu.be/EbC52RK4CnA?si=D_4UaPUX4tXbuJEf

1. The link opens and plays. It is public. Title "ROOTLINE", 2 minutes 56 seconds, 1280x720.
2. First 20 seconds state the problem and the one sentence solution, in animated diagrams, then a live demo.
3. v5 is verified clean and newer but is not uploaded. v6 has a static block from 30 to 39 seconds and is not uploaded. v4 stays the linked video until a newer version is verified and uploaded.

## 12. The six Encode submission fields

Fill from docs/submission-pack.md. Each field must match the live state above, not an older copy.

1. Field 1, project description: pack section 1. Opens with the positioning line and the tagline, then the plain story, then what works today.
2. Field 2, code: https://github.com/Isaiah-54/rootline-
3. Field 3, demo video: the v4 link above.
4. Field 4, testnet links: revocation transaction 59dfcb23f82784669884ea56a567981dbb948d57dc3070dbe074f450f245094f, merchant payment 66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558, frontend https://isaiah-54.github.io/rootline-/app/, evidence https://isaiah-54.github.io/rootline-/app/evidence.html.
5. Field 5: pack section 5.
6. Field 6, path to production: pack section 6, including the GitHub Action paragraph.

Before you send:

1. Submit once only. Never submit twice.
2. Fill the form today, submit on the 7th or the 8th, keep the 9th as buffer.
3. Send the project link to Everest before you send it, so the six fields can be checked against the live state.

## 13. Known gaps, stated plainly

1. Settled payments count: the real count is four, the dashboard and the pack say three. The fourth payment (ec50716115a94560b2c4df879b7d6c17b370e96b93caa3e0672480e08ca549ea, 6 Dec 2026) is not in the spend ledger. The fix is offered and not yet approved. Do not edit the number by hand.
2. The evidence page verifies two settled payments live (Merchant A and x402). The third (09b5d93658573f9667a9b8b6a31fe2698a17e126a36b7b907ba6fd082dd352e6, 5 Dec 2026) and the fourth (ec50716115a94560b2c4df879b7d6c17b370e96b93caa3e0672480e08ca549ea, 6 Dec 2026) are on chain and finalised but are not separate cards on the evidence page.
3. Testnet identity is mock. No Concordium ID verification has ever run on testnet. Identity verification is a mainnet step. The README, the pack and the flow page all say this.
4. The facilitator cap is 2000, not 40. The return to 40 after building was agreed and is not done yet.
5. No Marketplace listing for the GitHub Action (see section 10, item 3).
6. Video v6 has a static block from 30 to 39 seconds. v4 stays linked.
