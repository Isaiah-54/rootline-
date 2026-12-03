# ROOTLINE — Build Plan, 3 to 9 December 2026

Deadline: Wednesday 9 December 2026, 23:59 UTC. Testnet only.
Day 1 (2 December, evening): architecture and scaffold. Done. This file starts Day 2.

Scope is fixed. Isaiah confirmed the full scope on 2 December: all four components, the passport format, the signature verification engine, the graph with the blast radius simulator, the five MCP tools, plus x402. No scope cuts. If a day slips, the slip is absorbed by compressing demo polish time and by the morning of 9 December, not by dropping a component. The five non-negotiables (§0) are protected first on every day: they are the submission, everything else is presentation.

## 0. The five non-negotiables

The submission is not shippable unless all five are true on a live testnet run, witnessed end to end:

1. Real Concordium testnet agent registration.
2. Real cryptographic delegation signatures.
3. A working permission escalation rejection.
4. Real ancestor revocation and descendant invalidation.
5. An independent verifier that actually makes an access decision.

## Isaiah's steps (human, not code)

| Step | When | Notes |
|---|---|---|
| Create the Encode project page | Immediately, 2 to 3 December | Confirms late registration works. Checkpoint 1 (22 November) was missed; nothing on the official page says it blocks submission, but this is unverified inside the portal. If the portal refuses, the whole plan changes and that news is needed on Day 2, not Day 8. |
| Approve the demo video | 8 December | He posts videos himself. The video must be watched end to end before it is delivered, per his video standard: live motion only, fresh audio to match, no screenshots or stills. |
| Submit | 9 December, before 23:59 UTC | From the project page: description, public repo, demo video under 3 minutes, CCDExplorer link, path to production. |

## Day 2 — Wednesday 3 December: Concordium integration

Goal: the machine can talk to testnet, and three demo agents exist.

Tasks:

- Connect `@concordium/node-sdk` v9 to the testnet node from the VM. Read account info and a transaction status.
- Confirm the testnet registry contract `<12802,0>` and read back token data through the node and through the hosted MCP (`agent_by_token_address`).
- Claim testnet CCD from the faucet and confirm the balance.
- Create the throwaway human testnet account with a mock identity. Confirm the account keys are visible through the node and that the key can sign a test message locally.
- Register the three demo agents: procurement, research, price comparison. Record each token id exactly as the registry returns it.
- Send one RegisterData transaction and read it back. Confirm the format, the cost, and the finalisation path.
- Probe the hosted MCP from the VM and record whether it is reachable.
- Look up the testnet CIS-8 contract index for the record (v1 does not depend on it).

Done criteria: `scripts/register-demo-agents.ts` runs and prints three token ids; one RegisterData round trip is logged with its transaction hash; the human account address and its public key are recorded in the local state directory; the node, the registry, and the faucet all answer from the VM.

Biggest risk: the testnet account and mock identity flow needs the browser wallet and cannot be done headlessly. If it does, that is Isaiah's step on his phone, and it must be known on the morning of Day 2, not discovered on Day 3. Mitigation: attempt the headless path first, and ask for the phone step the moment it blocks.

## Day 3 — Thursday 4 December: Delegation engine

Goal: passports can be created, signed, anchored, and checked without a chain in the loop.

Tasks:

- Implement `src/passport/canonical.ts` fully (scaffolded Day 1) and add test vectors: a fixed passport body must produce a fixed fingerprint on every machine.
- Implement the §5.2 attenuation rules in `src/engine/attenuation.ts` as pure functions.
- Implement `src/engine/verify.ts` (`verifyChain`) per §6, taking fetched facts as input.
- Implement passport issuance: create, sign, anchor through the Day 2 RegisterData path, and store in the local passport store.
- Write the engine unit tests in `test/`: valid chain allows; each attenuation rule fails with its exact reason code; tampered passport fails `FINGERPRINT_MISMATCH`; bad signature fails `BAD_SIGNATURE`; expired chain fails `EXPIRED`.
- Issue the demo chain on testnet: root passport for procurement, delegation to research, delegation to price comparison. Anchor all three.

Done criteria: `npm test` passes with every reason code in §6.3 covered by at least one test; the three demo passports exist with finalised anchors; `check_attenuation` refuses a proposed `MAKE_PURCHASE` delegation to the price comparison agent with `PERMISSION_EXCEEDS_PARENT`.

Biggest risk: canonicalisation mismatch between the signer and the verifier. One function, shared, with test vectors, is the whole mitigation. If a fingerprint ever disagrees between two runs of the same code, stop and fix that before writing another line.

## Day 4 — Friday 5 December: Revocation

Goal: revocation works, propagates through the chain in the verifier, and stale data fails closed.

Tasks:

- Implement the §8.2 revocation record: authorisation check, RegisterData anchoring, revocation index with refresh timestamps.
- Implement the freshness policy (§8.3): `maxRevocationAgeSec`, refresh before deciding, deny with `STALE_REVOCATION_DATA` when a refresh fails.
- Implement registry revocation checks (layer 1) alongside passport revocation (layer 2) in the verifier path.
- Tests: revoke a middle passport and confirm the leaf fails with `REVOKED_ANCESTOR`; revoke the root and confirm the whole branch fails; simulate a stale revocation snapshot and confirm the verifier denies instead of allowing; confirm there is no un-revoke path.
- Do not revoke the live demo chain yet. Revocation testing uses a disposable parallel chain so the demo chain stays intact for Day 6.

Done criteria: a test chain is revoked mid chain and the verifier returns `REVOKED_ANCESTOR` for the leaf; a stale data test returns `STALE_REVOCATION_DATA`; the demo chain is untouched and still verifies `ALLOW`.

Biggest risk: the revocation read path. Finding revocation records depends on the RegisterData read path proven on Day 2. If reading registered data back turns out to be awkward through the node SDK, the fallback is the local revocation index plus on chain re-validation of each anchor by transaction hash. Decide on Day 4 morning, not Day 4 evening.

## Day 5 — Saturday 6 December: MCP and x402

Goal: an independent service can call the verifier, and a paid dataset completes over x402 when authority allows.

Tasks:

- Implement the five MCP tools in `src/verifier/mcp.ts` per §9, plus the REST mirror in `src/verifier/rest.ts`.
- Build the demo merchant: a dataset service that calls `verify_authority` before issuing a 402.
- Wire the `@x402/concordium` facilitator on testnet. Charge in test CCD (the research rule: no universal testnet PLT faucet).
- Run the paid flow end to end: price comparison agent requests the authorised read only dataset, verifier allows, 402 is issued, payment completes, facilitator settles.
- Run the denied flow: the same agent requests a purchase, verifier denies, no 402 is issued, the reason is returned.
- Log every step with transaction hashes for the submission (CCDExplorer links).

Done criteria: `verify_authority` answers from the MCP server for a real demo agent; the allowed payment completes on testnet with a finalised transaction; the denied request returns `ACTION_NOT_PERMITTED` and no 402; all five tools respond to a smoke test.

Biggest risk: the facilitator setup. The package exists on npm (2.33.0, verified 2 December) but running your own facilitator against testnet is the least documented step in the whole build. If the facilitator resists, the fallback is a recorded, honest downgrade: the merchant still calls `verify_authority` and still issues the 402, and the payment is shown completing through the x402 client against the testnet facilitator path that does work, with the README stating exactly which part is live. Do not fake a payment on camera. The verifier decision is the product; the payment is the proof it gates something real.

## Day 6 — Sunday 7 December: Interface and security tests

Goal: the graph is visible, the blast radius simulator works, and the security tests are green.

Tasks:

- Build the dashboard: agent page showing badge, passport chain, what narrowed at each hop, and status. Authority graph view with the full path from the human root.
- Implement the blast radius simulator in `src/graph/simulator.ts` and show it in the dashboard: pick a passport, preview the affected descendants before revoking.
- Security test pass, all live on testnet: escalation attempt (step 3 of the demo), tampered passport (edit one byte, fingerprint and signature both fail), invalid signature (sign with the wrong key), expired passport, revoked ancestor, stale revocation data.
- Polish the demo merchant page so the allow and deny screens are readable on a phone.
- Website copy rule: visible copy contains no hyphens or dashes. Check every string the dashboard renders.

Done criteria: the graph renders the three agent demo chain with narrowing shown at each hop; the simulator lists the correct descendants for a revocation preview; every security test above passes on testnet; the dashboard reads cleanly at 390 pixels wide.

Biggest risk: interface time. The graph and the simulator are real work, and the day is also the security test day. Protect the security tests first: they are the evidence. If the interface runs long, the graph ships simple (clean tree, no animation) and the simulator ships as a list, not a visualisation. The four components still ship; only the polish flexes.

## Day 7 — Monday 8 December: Demo and submission prep

Goal: the Rogue Subagent Test is recorded, the repo is public and complete, and the submission packet is ready.

Tasks:

- Record the demo video following §10 exactly, in order, live on testnet. No screenshots, no stills, live motion only, fresh audio to match. Maximum 3 minutes.
- Watch the video end to end before delivering it. Check every frame for the exact denial reasons and the final revocation screen.
- Write the README: what ROOTLINE is, how the protocol works, the honesty box (what it proves and does not prove, §14), the path to production, and setup instructions that a judge can follow from the repo alone.
- Push to the public GitHub repo. Verify the push on GitHub and confirm the README renders, including the CCDExplorer links for the anchor and revocation transactions.
- Draft the submission text: description, path to production, and the video link.

Done criteria: video watched end to end and approved; repo public with README, architecture, and build plan; every CCDExplorer link in the submission resolves; submission text drafted and ready to paste.

Biggest risk: the video. A live demo has exactly one thing that can go wrong on camera: the chain. Rehearse the full Rogue Subagent Test twice before recording, with the demo chain in its final state, and record the revocation step last so a failed take does not burn the chain. If a take fails, the chain can be rebuilt (new passports, new anchors), but that costs an hour, so rehearse first.

## Day 8 — Tuesday 9 December: Submit

Goal: submitted before 23:59 UTC, with margin.

Tasks:

- Final end to end run of the Rogue Subagent Test on the live deployment, morning.
- Fix only what breaks. No new features.
- Submit from the Encode project page: description, public repo, demo video, CCDExplorer link, path to production.
- Confirm the submission landed and record the confirmation.

Done criteria: submission confirmed on the project page before 23:59 UTC. Target the morning, not the evening.

Biggest risk: the portal. Late registration was never verified from inside the portal. If the project page creation (Isaiah's Day 2 step) already confirmed it works, this day is routine. If it was left until today, it is the whole risk. That is why the project page is a Day 2 step, not a Day 8 step.

## If a day slips

Slips are absorbed in this order, and none of them cut scope:

1. Compress Day 6 interface polish (graph ships simple, simulator ships as a list).
2. Use the morning of 9 December as overflow for submission prep, keeping the afternoon free for the submit itself.
3. Cut the optional CIS-8 key binding investigation entirely. It was never in v1.
4. Never cut: the five non-negotiables, the five MCP tools, the x402 payment completing, or the video.
