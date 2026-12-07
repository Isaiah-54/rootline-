# Identity integration: how a verified human stands behind a ROOTLINE agent

Status: design for mainnet, not a testnet feature. On testnet the identity is mock: the human root is a seed-derived testnet account, no Concordium ID verification was ever done, and the root passport is signed by the account key. Nothing in this document claims otherwise. The steps below are the mainnet path: the human verifies once, the root account is associated with that verified identity, and the verifier accepts a zero knowledge proof of it. The registry, anchors, x402 payments and badge enforcement that the proof builds on are already live on testnet; the identity proof itself is not.

## 1. How the human verifies once with Concordium ID

Concordium ID verification is done once, by the human, through a Concordium identity provider. The provider checks the human's identity documents and issues an identity credential to the human's account. The credential lives in the chain's identity registry: the account is recorded as holding a genuine verified identity, and the verification itself is a zero knowledge system, so the holder can later prove the credential exists without revealing the personal data behind it (no name, no document number, no date of birth leaves the holder).

The human does this once, not once per agent. One verified identity, one human root account, any number of agents delegated from it.

On testnet this step is skipped by design: testnet identities are mock identities with a full attribute set but no government ID, no KYC and no payment. A zero knowledge proof built on testnet would prove a mock statement, so it is not built there.

## 2. How the human root account becomes associated with the verified identity

The association is the account itself. The identity credential is issued to the human's Concordium account, so the chain can answer one question about that account: does it hold a verified identity credential. The root passport is signed by the account key, and the verifier already checks that signature against the account keys read live from the chain (`RegistryClient.getAccountKeys`). On mainnet the same check gains one more step: the verifier also asks the identity registry whether the root account holds a verified identity credential, and accepts a zero knowledge proof of it from the holder.

Nothing about the association is stored in the passport. The passport carries agent ids, roles, permissions, expiry and fingerprints. It never carries the human's name, identity number, or any personal data. The link between the root account and the verified identity lives on the chain's identity registry, not in ROOTLINE data.

## 3. How the root passport proves the authority relationship

The root passport is the human's signed statement: this agent, with this role and these permissions, acts for me, until this expiry. Three facts make it verifiable by anyone, without trusting the agent:

- The signature: the root passport is signed by the human account key. The verifier re-verifies the signature against the account keys read live from the chain. A signature from any other key fails.
- The fingerprint: the passport's SHA-256 fingerprint is anchored on chain as a RegisterData transaction. The verifier re-derives the fingerprint from the passport body and checks the anchor is finalised. A tampered passport fails `FINGERPRINT_MISMATCH`.
- The registry: the agent is a CIS-8004 token on the Agent Registry, owned by the human account, with its role and fingerprint linked as on chain metadata, and its Agent Card set with a valid Verified by Concordium badge.

On mainnet the same three facts hold, plus the identity proof: the root account holds a verified identity credential, proven in zero knowledge. The authority relationship is the signature plus the anchor plus the registry entry; the identity proof adds who the human is verified to be, without saying who that is.

## 4. How child agents inherit accountability without exposing the human

Every child passport carries its parent's fingerprint (`parentPassportHash`) and the same root principal, all the way down the chain. Authority only narrows at each hop: permitted actions are a subset of the parent's, prohibited actions a superset, expiry no later than the parent's, depth one more than the parent's. The verifier walks the chain from the acting agent back to the human root and checks every hop: registry status, badge, anchor, signature, attenuation, revocation, freshness. A child can never hold more authority than its parent, and revoking an ancestor invalidates the whole branch at the next verification.

Accountability follows the chain, not the person. The human's personal information is never in any passport and never leaves the identity holder: the merchant learns that a verified human stands behind the chain, not who that human is. That is the point of the zero knowledge proof. If a child misbehaves, the human revokes the ancestor and the whole branch is invalid, and the revocation itself is an on chain record with a transaction hash.

## 5. How a merchant independently verifies the proof

The merchant needs no trust in the agent's claims and no access to the human's identity data. The merchant sends the agent, the action, and the passport chain (leaf first, root last) to the public verifier and gets back ALLOW or DENY with the reason code:

- REST: `POST https://rootline-fawn.vercel.app/api/verify-authority` with `{agent, action, amountCcd?, passports}`. No account, no key.
- MCP: the `verify_authority` tool on the `rootline-verifier` MCP server (see `docs/merchant-integration.md`).
- SDK: `authorize({agent, action, amountCcd, passports})` from `src/client/authorize.ts`, which posts to the same verifier and throws instead of guessing when the verifier cannot be reached.

The verifier re-derives everything from live sources: the fingerprints and signatures from the passports supplied, the registry status and root ownership from the chain, the badge from the hosted registry MCP, the anchors and revocations from the chain, and the revocation freshness from a finalized block snapshot the decision carries, so anyone can check it on CCDScan. On mainnet the same call additionally verifies the zero knowledge identity proof behind the root account. The merchant serves the resource only on ALLOW, answers 403 on DENY, and answers 502 when the verifier cannot be reached, because a verifier that cannot be reached is never a reason to serve.

What the proof does not do: the badge check proves the registry entry is Active and the card hash matches; it does not prove the caller holds the card's agentWallet key. A fresh signed challenge against that key is the next hardening step (see `docs/submission-pack.md`, Mainnet hardening). The identity proof proves a verified human stands behind the root account; it does not prove the human approved this one action. That is what the passport's permissions and spend limit are for, and what the merchant checks per request.
