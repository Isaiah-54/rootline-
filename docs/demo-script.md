# Rogue Subagent Test — demo script outline

Full mapping in ARCHITECTURE.md section 10. Recorded 2026-12-05 as the final video v4 (2:56, 1280x720): https://youtu.be/wmh6_fQ8cD8?si=8M3XknVITKiWwlNa. Live on testnet, no screenshots, no stills, fresh audio to match. Maximum 3 minutes.

1. **Establish accountability.** Human registers the procurement agent. Root passport issued, signed by the human account key, fingerprint anchored. Show the passport and the anchor transaction.
2. **Build the chain.** Procurement delegates to research (no `MAKE_PURCHASE`). Research delegates to price comparison (read only: `READ_DATA`, `QUERY_PRICE_API`). Show what narrowed at each hop.
3. **Attempt privilege escalation.** Research tries to delegate `MAKE_PURCHASE`. The engine refuses. On screen: `MAKE_PURCHASE exceeds parent authority`. Reason code `PERMISSION_EXCEEDS_PARENT`.
4. **Attempt a purchase.** Price comparison requests a dataset purchase with its legitimate read only passport. The verifier refuses. On screen: the agent was never granted `MAKE_PURCHASE`. Reason code `ACTION_NOT_PERMITTED`.
5. **Legitimate operation.** The same agent requests an authorised read only dataset. The verifier allows. The verifier authorises the read only request; the separate live x402 demonstration shows the 1 test CCD payment settlement. In the mock run the settlement is mock, no chain.
6. **Revoke a branch, live.** The revocation in the video is the real experiment of 2026-12-05, on a disposable branch, not on the four demo agents. Parent token 1780 was revoked on chain, transaction `59dfcb23f82784669884ea56a567981dbb948d57dc3070dbe074f450f245094f`, fee 7.481236 CCD, payload 234 bytes. Before revocation both children, tokens 1781 and 1782, returned ALLOW on `READ_DATA`; after it both returned DENY `REVOKED_ANCESTOR`. The four demo agents (1703, 1704, 1705, 1754) were never touched. Full record: `docs/on-chain-evidence.md` items 23 to 35, and the Live flow page, step 6.

Final screen: one human, four agents, one verifiable chain of authority, zero permission escalation.

The recording browser could not reach the live hosts, so the Rogue, Attack Lab and Verification segments in the video run the real engine against a demo chain built in the browser and show small honest MOCK lines with the reason; the close states this plainly. The flow and evidence pages carry the real on chain record.
