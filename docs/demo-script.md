# Rogue Subagent Test — demo script outline

Full mapping in ARCHITECTURE.md section 10. Recording Day 7 (8 December).
Live on testnet, no screenshots, no stills, fresh audio to match. Maximum 3 minutes.

1. **Establish accountability.** Human registers the procurement agent. Root passport issued, signed by the human account key, fingerprint anchored. Show the passport and the anchor transaction.
2. **Build the chain.** Procurement delegates to research (no `MAKE_PURCHASE`). Research delegates to price comparison (read only: `READ_DATA`, `QUERY_PRICE_API`). Show what narrowed at each hop.
3. **Attempt privilege escalation.** Research tries to delegate `MAKE_PURCHASE`. The engine refuses. On screen: `MAKE_PURCHASE exceeds parent authority`. Reason code `PERMISSION_EXCEEDS_PARENT`.
4. **Attempt a purchase.** Price comparison requests a dataset purchase with its legitimate read only passport. The verifier refuses. On screen: the agent was never granted `MAKE_PURCHASE`. Reason code `ACTION_NOT_PERMITTED`.
5. **Legitimate operation.** The same agent requests an authorised read only dataset. The verifier allows. The verifier authorises the read only request; the separate live x402 demonstration shows the 1 test CCD payment settlement. In the mock run the settlement is mock, no chain.
6. **Revoke the root.** The human revokes the procurement passport. Blast radius preview first, then the anchor. Research and price comparison both fail with `REVOKED_ANCESTOR`.

Final screen: one human, three agents, one verifiable chain of authority, zero permission escalation.

Rehearse twice before recording. Record the revocation step last: a failed take can be rebuilt with new passports and new anchors, but that costs an hour.
