# Verifier signing key rotation

The contract wallet trusts one Ed25519 public key: the ROOTLINE
verifier's. The key is the trusted issuer for spending
authorisations. This document is the rotation procedure. It contains
no key material. The signing key itself lives server-side only, in
the `ROOTLINE_VERIFIER_SIGNING_KEY` Vercel env var (128 hex chars,
the 64-byte Ed25519 secret key). It is never in the repo, never in
the frontend, never in an API response, never in a log.

## When to rotate

- The key may have leaked (a log, a screenshot, a shared terminal,
  a compromised deployment).
- A team member with access leaves.
- On a schedule the owner sets (quarterly is the standing
  suggestion; there is no enforced schedule on testnet).
- After any incident where the verifier host was reachable by
  someone who should not have had it.

When in doubt, rotate. Rotation is cheap; a leaked issuer key is
not.

## The contract mechanism

Rotation is a two-step owner operation, with a delay between the
steps:

1. `proposeVerifierKey(newPublicKey)` — owner only. Records the new
   public key and the proposal time on chain. The proposal is visible
   on chain before it can take effect, so a bad proposal is seen
   before it lands.
2. `confirmVerifierKey()` — owner only, and only after the rotation
   delay has passed since the proposal. Replaces the trusted verifier
   public key. The old key stops being trusted the moment the confirm
   lands: any authorisation signed with it afterwards fails on chain.

The rotation delay is set at contract init: 24 hours in production,
60 seconds on the test branch so rotation is demonstrable. The
emergency pause (`pause()` / `unpause()`, owner only) covers the gap
while a rotation is delayed: while paused, reserve and settle are
rejected, so a leaked key cannot spend during the delay.

There is no way to rotate the key from the frontend, from an API
call, or from any account but the owner. A proposal from a non-owner
fails on chain.

## Procedure

1. Pause the contract from the owner account (`pause()`). Spending
   stops at once. The merchant endpoint keeps working: it does not
   use the contract wallet, and its own caps still bind.
2. Generate a fresh Ed25519 keypair off line, on a machine that does
   not hold the old key. Keep the secret key out of every chat, file
   and screenshot. The public key is the 32-byte hex you publish.
3. From the owner account, call `proposeVerifierKey(newPublicKey)`.
   Record the transaction hash.
4. Wait the rotation delay (24 hours in production; 60 seconds on
   the test branch). The pause stays on for the whole delay.
5. From the owner account, call `confirmVerifierKey()`. Record the
   transaction hash. From this moment the old key is dead: an
   authorisation signed with it fails on chain.
6. Rotate the server-side secret: set the Vercel env var
   `ROOTLINE_VERIFIER_SIGNING_KEY` to the new secret key (128 hex
   chars) and redeploy, so the verifier signs with the new key.
   Verify the endpoint reports the new public key
   (GET /api/contract-approve returns `verifierPublicKey`).
7. Unpause the contract from the owner account (`unpause()`).
8. Prove it: request one authorisation from the endpoint and settle
   one small spend through the contract (a test reservation and
   settle). Confirm an authorisation signed with the OLD key is
   rejected: the contract returns the signature error, and the
   transaction finalises as a failure on CCDScan.

## If the owner key is lost

The contract has no recovery path without the owner account: the
owner sets the budget, pauses, revokes and rotates. If the owner
account is lost, the funds in the contract are locked. The owner
account is the human root on mainnet and the facilitator on the test
branch. Guard it like the funds depend on it, because they do.

## What rotation does not fix

Rotation replaces the issuer key. It does not change the budgets,
the reservations, or the spent totals. It does not refund spend
authorised by the old key before the rotation landed. The spending
limits are what bound that loss: a compromised key could authorise
spending up to the budget, to a recipient of its choosing. Keep the
budgets small and the pause ready.
