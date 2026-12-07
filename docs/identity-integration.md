# Identity integration: a ZK attribute proof against the root identity

Status: live on testnet since 7 Dec 2026, added after the Encode submission the same day; the submitted entry is unchanged. The human root account holds an identity credential on chain, and ROOTLINE runs the real Concordium verifiable presentation flow against it. Honest claim ceiling, stated everywhere the proof is presented: **a ZK attribute proof against a testnet identity**. Testnet identities are issued without verification, so the root credential was issued without real-world document verification. A verified proof shows the holder controls the root credential. It does not prove a real-world identity, and nothing in this document claims otherwise. The same flow on mainnet, where identity providers verify documents and liveness before issuing, is the production path.

## 1. The root credential, read live

The human root account is `2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8`. Its first account credential was read live from testnet on 7 Dec 2026:

- Identity provider 3, Digital Trust Solutions TestNet.
- credId `8a94c3e8da85e430ec309ca031aff167bc96dc3358190a5ccaa4aa7fe57914f2f1b00b14d8407ea19205235ab904e529`.
- Policy created December 2026, valid to December 2031.
- Attribute commitments on chain for firstName, lastName, sex, dob, countryOfResidence, nationality, idDocType, idDocNo, idDocIssuer and nationalIdNo. No attributes revealed.

The association between identity and account is the credential itself: it sits on the root account, so binding a proof means proving that exact credential. The root passport is still signed by the account key and verified against the account keys read live. The identity proof adds a second fact: the holder of that account also holds its identity credential and can prove attributes from it in zero knowledge.

## 2. The proof flow

Pattern adopted from Deplace (KAMEVETRICS/deplace, Apache-2.0) with attribution; the code is ROOTLINE's own, in `src/identity/proof.ts` and the three endpoints below.

1. **Challenge.** `POST /api/identity-challenge` issues a 32-byte hex challenge with a 5-minute TTL, bound to the root account and optionally an agent token. When the store is available the challenge is single-use: stored in the same Upstash KV as the spend ledger, rate limited (at most 10 open, at most 20 verify attempts per hour), and deleted before any verification work, so a presentation can never be replayed. If the store is unavailable, a signed stateless challenge is issued instead (mode `signed`), so a store outage does not block the proof; in that fallback mode the same presentation could be resubmitted within its 5-minute validity and would re-verify the same proof. Mitigations: the short TTL, and a resubmission whose challenge hash matches the recorded proof is rejected whenever the store can be read. Recording is best effort in fallback mode and the verify response reports `recorded: true|false`, never faking a recording. The response carries the credential statement to prove, built server side with `Web3StatementBuilder`: issuer pinned to identity provider 3, reveal `firstName` only. The statement never requests a document number or a national id.
2. **Wallet presentation.** The identity page (`app/identity.html`) connects the Concordium Wallet for Testnet over WalletConnect (namespace `ccd`, chain `ccd:testnet`, method `request_verifiable_presentation`) with a tappable deep link and a copy button, so the flow works on one phone with no QR code. The root holder approves revealing the first name attribute, and the wallet returns a verifiable presentation bound to the challenge.
3. **Guards before trust.** `POST /api/identity-verify` consumes the store challenge exactly once before any verification work, so in store mode a presentation can never be replayed, whether the first attempt passed or failed; in signed fallback mode it verifies the signed token instead, with the replay window and mitigations stated above. It then applies strict pre-verification guards, because the SDK parser does not throw on bogus input: 16KB presentation cap, exactly one credential proof, account credential DID on testnet, issuer DID pinned to provider 3, no Web3 ID commitments, presentation context equal to the issued challenge, and the statement inside the presentation deep-equal to the statement that was requested.
4. **Binding.** The proven credId must equal the root account's first credential read live from testnet at verify time, the issuer must equal that credential's `ipIdentity`, and the policy `validTo` must be unexpired. A proof of any other credential, however valid cryptographically, is rejected.
5. **Cryptographic verification in process.** `getPublicData` plus `verifyPresentation` from `@concordium/web-sdk` against the public testnet node, with credential status checked when reported. There is no hosted verifier trust assumption, no on-chain write and no CCD spent.
6. **Metadata-only record.** On success only metadata is recorded: issuer, credId, account, agent, challenge hash, timestamp and the revealed first name. The presentation itself is never stored. `GET /api/identity-status` reads the root credential live and returns the recorded proof metadata; the evidence page shows both, and states plainly when no proof has been recorded yet. A failed live read shows FAILED with the reason, never a stale credential as live.

## 3. What the proof does and does not prove

It proves the holder controls the root account's identity credential and that the revealed first name matches its on-chain commitments, at the moment of the proof, against a fresh challenge. Bound to an agent token, it ties that proof to one agent in the delegation chain.

It does not prove a real-world identity. The credential was issued by a testnet identity provider without document verification, because testnet identities are issued without verification. It does not prove the human approved any particular agent action; that is what passport permissions, spend limits and the merchant check are for. The Verified by Concordium badge is a separate fact again: it proves the Agent Card is set on chain and its hash matches, and it proves no identity at all.

## 4. How child agents inherit accountability without exposing the human

Every child passport carries its parent's fingerprint and the same root principal, all the way down the chain. Authority only narrows at each hop: permitted actions are a subset of the parent's, prohibited actions a superset, expiry no later than the parent's, depth one more than the parent's. The verifier walks the chain from the acting agent back to the human root and checks every hop: registry status, badge, anchor, signature, attenuation, revocation, freshness. A child can never hold more authority than its parent, and revoking an ancestor invalidates the whole branch at the next verification.

Accountability follows the chain, not the person. Personal information is never in any passport. The identity proof reveals one attribute, the first name, only when the root holder approves it in the wallet. If a child misbehaves, the human revokes the ancestor and the whole branch is invalid, and the revocation itself is an on-chain record with a transaction hash.

## 5. How a merchant independently verifies

The merchant needs no trust in the agent's claims and no access to the human's identity data. The merchant sends the agent, the action and the passport chain (leaf first, root last) to the public verifier and gets back ALLOW or DENY with the reason code:

- REST: `POST https://rootline-fawn.vercel.app/api/verify-authority` with `{agent, action, amountCcd?, passports}`. No account, no key.
- MCP: the `verify_authority` tool on the `rootline-verifier` MCP server (see `docs/merchant-integration.md`).
- SDK: `authorize({agent, action, amountCcd, passports})` from `src/client/authorize.ts`, which posts to the same verifier and throws instead of guessing when the verifier cannot be reached.

For identity, anyone can read `GET https://rootline-fawn.vercel.app/api/identity-status`: the root credential read live from the chain plus the recorded proof metadata. Anyone can also run a fresh proof challenge through the identity page with the root holder, or check the credential on CCDScan. The merchant serves the resource only on ALLOW, answers 403 on DENY, and answers 502 when the verifier cannot be reached, because a verifier that cannot be reached is never a reason to serve.

## 6. Mainnet path

On mainnet the human completes Concordium ID verification once through a real identity provider, which checks identity documents and liveness before issuing the credential. The flow above then runs unchanged except for network and issuer pinning: `ccd:mainnet`, mainnet identity provider ids, mainnet node reads. Only then does a recorded proof support the claim that a document-verified identity stands behind the root account. Until then the claim stays exactly what testnet supports: a ZK attribute proof against a testnet identity issued without real-world verification.
