# Revocation experiment: phone steps

Run this only after the review fixes push is live on GitHub Pages, because
the experiment panel and the revoke endpoint land in that push. The panel is
in the dApp at the root of the site, below the delegation panel.

## What it proves

A disposable parent agent and two disposable children are registered,
anchored, verified ALLOW, then the parent is revoked with a signed
revocation anchored on chain, and both children are verified DENY
REVOKED_ANCESTOR from a fresh call to the public verifier. The four demo
agents (1703, 1704, 1705, 1754) are never touched.

## Before you start

1. Open the dApp on your phone: https://isaiah-54.github.io/rootline-/
   If the page looks old, close the tab and open the link fresh.
2. Connect the seed signer to the ROOTLINE root account
   (2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8), the same way you
   connected it for the live run. The experiment refuses to start on any
   other account.
3. The seed signer signs everything locally on the page. There are no
   wallet approvals to tap during the experiment.
4. Cost: your wallet pays 3 registrations and 6 metadata updates (a few
   CCD each). The facilitator pays 3 passport anchors and 1 revocation
   anchor (about 5.2 CCD each).

## The run

1. Scroll to the panel titled "Revocation experiment (disposable branch)".
2. Tap "Run the revocation experiment".
3. Watch the steps. In order:
   a. Register the revocation parent agent, then the revocation research
      child, then the revocation price child.
   b. Sign the parent passport with the seed signer (the children are
      signed by the parent agent key, no tap needed).
   c. Link the role and the passport fingerprint for each of the three
      agents (6 metadata updates).
   d. Anchor the three passports through the facilitator.
   e. Verify both children ALLOW on READ_DATA.
   f. Revoke the parent agent (one signed revocation, anchored on chain
      by the facilitator).
   g. Verify both children DENY REVOKED_ANCESTOR on READ_DATA, from fresh
      calls to the public verifier.
4. The panel ends with an "EXPERIMENT SUMMARY" block: three tokens, three
   passport ids, and every transaction hash (register, role, fingerprint,
   anchor, revocation).

## If a step stops halfway

Tap "Run the revocation experiment" again. Finished steps are remembered
in the phone browser and skipped, so the run resumes at the step that
failed instead of starting over. If a step fails twice with the same
message, copy that message and send it back.

## What to send back

Tap "Copy the experiment summary" in the panel and paste the text back.
That text is the evidence: it holds the revocation transaction hash and
the two DENY lines. Once it arrives, the revocation section is added to
docs/on-chain-evidence.md and the Live flow page step 6 is updated from
preview only to the live revocation, in a follow up push.
