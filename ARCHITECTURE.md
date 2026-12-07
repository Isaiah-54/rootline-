# ROOTLINE — Architecture

Status: 5 December 2026. Architecture plus a live testnet build. Four agents registered, all four fingerprints anchored, x402 settled, public verifier live, endpoint protection landed. See §12.2b and §12.2c for the live state.
Hackathon: Concordium Trusted Agents, Encode Club. Submissions close 9 December 2026, 23:59 UTC.
Network: Concordium testnet only. Entry is free. The root account holds a testnet identity credential issued without real-world verification; the identity proof flow (§17) is a ZK attribute proof against that testnet identity.

The settled name is ROOTLINE. An early draft also called the project COMMAND. Use ROOTLINE everywhere.

## 0. The invariant

**No agent should inherit authority it was never given.**

A human owns a registered agent. That agent can delegate work to subagents, but every delegation is narrower than the one above it. A child agent can never receive more authority than its parent holds. Revoking an ancestor invalidates every descendant at the next verification.

Concordium does not enforce this. There is no protocol level delegation graph and Protocol Level Locks are not live, so enforcement cannot live on chain for this deadline. ROOTLINE implements the signature verification, the scope attenuation, and the ancestor revocation checks in its own verification engine. The chain provides the identity layer and the tamper evident evidence layer: the registry, the anchored fingerprints, and the anchored revocation records. That distinction is explicit everywhere in this design and in the demo.

## 1. Components

Four components, one protocol.

1. **Authority Passport.** One signed credential per delegation. Machine readable. The full passport stays off chain; only its fingerprint is anchored on chain with a RegisterData transaction.
2. **Attenuation Engine.** Deterministic verification of a whole delegation chain. Pure logic, no chain calls inside the engine itself. All chain facts (registry status, anchors, revocations) are fetched by the caller and handed to the engine.
3. **Authority Graph.** A visual traceable path for every agent, plus a blast radius simulator.
4. **Universal Authority Verifier.** An MCP server and a REST API that any merchant or service can call before serving an agent or accepting an x402 payment.

Architecture is protocol first. The passport format (§3), the signature model (§4), the authority rules (§5), the verification algorithm (§6), and the anchoring rules (§8) are defined here so that any agent framework can implement them without our code. The dashboard and the MCP server are the demonstration interface for that protocol.

## 2. Actors and demo cast

| Actor | What it is | Testnet reality |
|---|---|---|
| Human root principal | A human, the root of accountability | A testnet account holding an identity credential from identity provider 3 (Digital Trust Solutions TestNet), issued without real-world verification. The account address is the root principal. |
| Procurement agent | Registered agent owned by the human. May research and purchase within its authority. | CIS-8004 token on testnet registry `<12802,0>`. |
| Research agent | Subagent of procurement. May research, cannot purchase. | CIS-8004 token. |
| Price comparison agent | Subagent of research. May query approved price APIs only. Read only. | CIS-8004 token. |
| Research child | Child of procurement, delegated live on 2026-12-04. May research, search, query price APIs, purchase, and create subagents. | CIS-8004 token 1754. |
| Merchant / dataset service | An independent service that calls `verify_authority` before serving or charging. | Local demo service, x402 in test CCD. |

Maximum delegation depth is 3. The demo chain is depth 2 (procurement 0, research 1, price comparison 2), inside the cap. The live chain has a fourth agent: token 1754, a Research child of procurement at depth 1, delegated live on 2026-12-04.

## 3. Authority Passport

### 3.1 Format

A passport is a JSON object. Exact fields, no extras in v1. Unknown fields are rejected at parse time, so a passport cannot smuggle in authority the verifier does not understand.

| Field | Type | Meaning |
|---|---|---|
| `version` | string | Always `"rootline/1"`. |
| `passportId` | string | `"rl_"` plus the first 16 hex characters of the fingerprint. Deterministic. |
| `agent` | object | The agent this passport is issued to. `{"registryContract": {"index": 12802, "subindex": 0}, "tokenId": "<hex>"}`. |
| `agentPublicKey` | string | Hex encoded Ed25519 public key of the agent this passport is issued to. The agent uses this key to sign any delegation it grants. |
| `parentPassportHash` | string or null | SHA-256 hex of the parent passport. Null for a root passport. |
| `rootPrincipal` | string | Concordium account address of the human root principal. Copied unchanged down the chain. |
| `grantedBy` | object | Who granted this passport. `{"kind": "human", "account": "<address>"}` for a root passport, `{"kind": "agent", "tokenId": "<hex>"}` for a delegated passport. |
| `permitted` | string array | Actions this agent may perform. Closed vocabulary (§5.1). |
| `prohibited` | string array | Actions this agent may never perform, even if a parent permits them. |
| `expiry` | string | ISO 8601 UTC timestamp. Authority ends at this time. |
| `issuedAt` | string | ISO 8601 UTC timestamp. |
| `depth` | integer | Hops from the root. Root is 0. |
| `maxDepth` | integer | Remaining delegation depth allowed below this passport. Root is 3. |
| `constraints` | object, optional | `{"maxSpendCcd": <number>}`. Maximum spend per single action in CCD. Absent means unbounded. |
| `signature` | object | `{"algorithm": "ed25519", "publicKey": "<hex>", "signature": "<hex>"}`. |
| `fingerprint` | string | SHA-256 hex of the canonical bytes (§3.3). |

The machine readable schema lives at `src/passport/passport.schema.json` and the TypeScript types at `src/passport/types.ts`. The schema is the authority; this document is the explanation.

### 3.2 Example: the price comparison agent passport

```json
{
  "version": "rootline/1",
  "passportId": "rl_9f2c41aa7d0e88b1",
  "agent": {
    "registryContract": {"index": 12802, "subindex": 0},
    "tokenId": "0300000000000000"
  },
  "agentPublicKey": "a41f9c2e07b5d3e8f1c6a9b0d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f",
  "parentPassportHash": "c77d2b9e1a04f6a8d3c5b7e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0",
  "rootPrincipal": "3Jx9Kq4vW8mR2tY7pL5nB1cD6fH3jK8sA4vX2zQ9wE7rT",
  "grantedBy": {"kind": "agent", "tokenId": "0200000000000000"},
  "permitted": ["READ_DATA", "QUERY_PRICE_API"],
  "prohibited": ["MAKE_PURCHASE", "TRANSFER_FUNDS"],
  "expiry": "2026-12-09T23:59:00Z",
  "issuedAt": "2026-12-03T10:00:00Z",
  "depth": 2,
  "maxDepth": 1,
  "constraints": {"maxSpendCcd": 0},
  "signature": {
    "algorithm": "ed25519",
    "publicKey": "b52e8d1c06a4c2f9e0d5b8a7c6f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c",
    "signature": "7d3a9c1e5f8b2a4d6c0e1f3a5b7d9c2e4f6a8b0d1e3f5a7c9b2d4e6f8a0b1c3d5e7f9a2b4c6d8e0f1a3b5c7d9e"
  },
  "fingerprint": "9f2c41aa7d0e88b1f4c6a8d0e2b3f5a7c9d1e3f5a7b9c1d3e5f7a9b1c3d5e7f9a9b1"
}
```

Note the deliberate redundancy: `MAKE_PURCHASE` is both absent from `permitted` and present in `prohibited`. A verifier must check both lists. `prohibited` exists so that a parent can permanently forbid an action for a whole subtree even if some intermediate passport forgets to list it, and so that a denial can name the prohibition.

### 3.3 Canonicalisation and fingerprint

The fingerprint is the SHA-256 of the canonical bytes of the passport body. The canonical bytes are defined exactly, because a signer and a verifier that canonicalise differently will never agree.

1. Take the passport object without the `signature`, `fingerprint`, and `passportId` fields. `passportId` is derived from the fingerprint (section 3.1), so it cannot be an input to it; omitting it is what breaks the circularity. The fingerprint is computed first, then `passportId` is filled in from it.
2. Serialise it as JSON with object keys sorted recursively in lexicographic byte order, no whitespace, no trailing newline, UTF-8.
3. `fingerprint = hex(sha256(canonical bytes))`.
4. `passportId = "rl_" + fingerprint[0:16]`.

The reference implementation is `src/passport/canonical.ts`. It uses the `canonicalize` package, which implements RFC 8785 JSON Canonicalization Scheme. Signer and verifier share this one function. Fixed-body determinism is covered by the suite: the verifier recomputes the fingerprint from the body and rejects any mismatch (`FINGERPRINT_MISMATCH`).

### 3.4 Anchoring

The full passport is never put on chain. What goes on chain is a RegisterData transaction carrying:

```json
{"type": "rootline/passport/1", "passportFingerprint": "<hex>", "passportId": "rl_..."}
```

The anchor is the tamper evidence: anyone can recompute the fingerprint from a presented passport and check that a RegisterData transaction with that fingerprint exists and is finalised. A passport with no anchor is not a passport; the verifier denies it with `ANCHOR_NOT_FOUND`.

The ROOTLINE service keeps a local anchor index (fingerprint to transaction hash) so the verifier can find anchors quickly. The index is a cache, not the trust root: the verifier re-validates the anchor transaction against the chain on every check that needs it, or at least once per freshness window (§8.3). Anchors are immutable once finalised, so they carry no freshness problem of their own.

### 3.5 Issuer versus submitter: what an anchor proves

Three roles must never be conflated, because the live run separates them.

- **Issuer (granter).** Who grants the passport and signs it. Named in `grantedBy`: `{"kind": "human", "account": "<address>"}` for a root passport, `{"kind": "agent", "tokenId": "<hex>"}` for a delegated passport. The signature is verified against the issuer key (§4.2, §6.2 step 6). The issuer is the only role the verifier checks for authority.
- **Submitter (fee payer).** The account that sends the RegisterData transaction and pays its fee. The chain records the submitter as the transaction sender. The submitter may be the issuer, or it may be a different account that submits on the issuer behalf.
- **Subject (agent).** The agent the passport is issued to, named in `agent`.

An anchor proves exactly one thing: a finalised RegisterData transaction exists carrying this fingerprint. It proves the fingerprint is on chain. It does **not** prove the human root sent it, and it does **not** prove the submitter is the granter. The binding between the passport and the human root comes from the signature check, not from the anchor sender: the root passport signature must verify against a key on the human account (§6.2 step 6), and every delegated passport signature must verify against the parent passport public key (§5.2 rule 10). A submitter who never held those keys cannot forge a passport, and a forged fingerprint would fail the recomputation in §6.2 step 4a before the anchor is even consulted.

Live state, 2026-12-05: all four anchors are done and finalised, all sent by the facilitator account `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, not by the human root wallet, because the Concordium mobile wallet cannot send the registerData transaction type over WalletConnect. Procurement (token 1703): transaction `e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67`, block `e0229410e6825ab171bd3d44b90fe3f9e276688fe947eda307c91356a40812b4`, fee 5.222906 CCD. Research (token 1704): transaction `f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6`, block `7eeef25f7f142364bf920946ed9e1756ae08d18b310e22711205db96be164b5f`, fee 5.1639 CCD. Price comparison (token 1705): transaction `d8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de`, block `f493456bcb13e32bfa2752b3cdc3d573db0643e881bd6aa9662bd1a78215126a`, fee 5.1639 CCD. Child Research (token 1754), delegated live from procurement on 2026-12-04: transaction `54d42acac0466159f373bfdd5c7c0b9290054dc9265ee0049b6eb0ea92679b17`, block `c6492eb9cab97e023ad3721cb5180f5d37dcdcb4ef82c8e276df2c657a4b8f8d`, fee 5.218732 CCD, sent through the `api/anchor.ts` facilitator endpoint. Each anchor attests its fingerprint is on chain. None of them attests that the human root submitted it. The same issuer versus submitter distinction applies to revocation anchors (§8.2): the revoker authorises, the submitter pays and sends, and the service enforces the authorisation before anchoring. Since 2026-12-05 the anchor endpoint enforces that authorisation itself: it requires a signed issuer authorization, refuses replays and already anchored fingerprints, and enforces a daily facilitator spend cap and a kill switch (§12.2c).

## 4. Signature model

### 4.1 Scheme

Ed25519 throughout. One algorithm, no negotiation.

- `signature = hex(ed25519_sign(signerPrivateKey, canonicalBytes))`
- The signature signs the same canonical bytes that are hashed into the fingerprint. One byte string, two uses.
- Verification: recompute the canonical bytes from the presented passport, check the SHA-256 equals the fingerprint, check the fingerprint equals the anchored fingerprint, then check `ed25519_verify(publicKey, canonicalBytes, signature)`.

### 4.2 Who signs what

| Passport | Signer | Signing key | How the verifier finds the public key |
|---|---|---|---|
| Root (human to procurement agent) | The human root principal | The human's Concordium account key | From the chain: the node returns the account keys for `rootPrincipal`. The signature must verify against one of the keys listed on that account. |
| Delegated (agent to subagent) | The parent agent | The parent agent's keypair | From the parent passport: the child signature's public key must equal the parent passport's `agentPublicKey`. |

That gives a chain of trust with exactly one external root: the human's Concordium account key. Every other key is introduced inside a passport that was itself signed by the key above it.

### 4.3 Key custody: demo versus production

This is where the demo takes a deliberate shortcut, and the README and the demo script say so plainly.

- **Demo.** The human is a throwaway testnet account whose key file lives locally under `demo-accounts/` (gitignored). The demo script signs the root passport with that key directly, using `tweetnacl` in Node. Each demo agent generates its own Ed25519 keypair at setup; the public key is published in its passport and the private key lives in a gitignored local file. This is testnet only, with worthless keys, and it changes nothing about the cryptography: Concordium account keys are Ed25519, so the scheme is identical to production. Only the custody is simplified.
- **Production.** The human signs through the Concordium wallet, which holds the account key. Agent keys would be held by the agent framework, ideally bound to the registry entry through the CIS-8 External Key Registry (see §9, unproven on testnet).

### 4.4 What the badge is, and what CIS-8 is not in v1

Two different things are easy to confuse, and v1 uses one of them. Terminology
corrected 7 Dec 2026 against Concordium's official badge documentation: earlier text
called the badge the "CIS-8 badge"; the mechanism is unchanged.

**The Verified by Concordium badge (enforced since 2026-12-05).** The badge is the
agent's CIS-8004 token address: a Base58Check token address
(`encodeTokenAddress(contractIndex, subindex, tokenId)`, version 0x02) that the hosted
registry MCP checks at `GET /v1/check-badge/<badge>?network=testnet`. The check resolves
the token in the CIS-8004 registry `<12802,0>`, requires status Active, and checks the
Agent Card SHA-256 against the on chain metadata_hash. It returns
`badge_valid` plus the on chain status, the Agent Card URL, the card SHA-256, and a list of
failing checks with issues. The verifier enforces
the badge as engine step 4f (§6.2): for every hop in the chain, the caller supplies a
`BadgeFact` (`src/registry/client.ts` `getBadgeFact`, classification in §6.2 step 4f).
A hop whose carded agent fails the check denies `BADGE_INVALID` with the MCP issues in
the explanation. A hop whose agent has no Agent Card on chain (`agent_uri` null) has no
badge to enforce and is decided by the passport chain alone: this is what keeps the
live revocation experiment branch (tokens 1780/1781/1782, no cards) proving
ALLOW-then-DENY `REVOKED_ANCESTOR` instead of being broken by a mandatory badge rule.
A badge check that cannot be read throws and the caller fails closed with
`REGISTRY_UNAVAILABLE`; no decision is ever taken on unproven badge data. Live evidence:
all four demo agents (1703/1704/1705/1754) return `badge_valid: true`; token 182, a
revoked agent with a card, returns `badge_valid: false` with the issue
"agent is not Active on chain" (docs/on-chain-evidence.md item 36).

**The External Key Registry, CIS-8 (not in v1).** CIS-8 is a separate standard that
binds a Concordium account to external chain keys (Ethereum, Solana, Cosmos); it exists
on mainnet at `<10081,0>` and testnet at `<12801,0>`. Confirming an external key via
CIS-8 is an optional step in badge verification. ROOTLINE's agents carry no CIS-8
external reference, so ROOTLINE does not use CIS-8 today. v1 does **not** depend on it: agent public keys are carried
inside passports and chained to the human account key, which is enough. CIS-8 key
binding is a documented optional hardening for a production deployment: an agent's
public key bound on chain would let a verifier check the key without trusting the
passport chain alone.

**The signed challenge (not in v1).** The production path described in the hackathon
Discord adds a fresh signed challenge against the Agent Card's `agentWallet` to prove
the caller holds the registry key. v1 does not do this: the badge check proves the
registry entry is Active and the card hash matches; it does not prove the caller holds
the key. That challenge is the next hardening step, listed in §13.

## 5. Authority rules

### 5.1 Permission vocabulary

Closed world. v1 vocabulary, no others allowed:

| Permission | Meaning |
|---|---|
| `READ_DATA` | Read data the agent is allowed to read. |
| `SEARCH_WEB` | Perform web searches. |
| `QUERY_PRICE_API` | Query approved price APIs. The price comparison agent's core permission. |
| `MAKE_PURCHASE` | Spend money on a purchase. |
| `TRANSFER_FUNDS` | Move funds to another account. |
| `CREATE_SUBAGENTS` | Create a subagent and delegate authority to it. |

Rules: a passport may only contain vocabulary strings. An unknown permission string is rejected at passport creation, never at verification time. An action the verifier is asked about that is not in the vocabulary is denied with `UNKNOWN_ACTION`.

`CREATE_SUBAGENTS` deserves a note: a passport without it cannot delegate at all. The research agent holds it; the price comparison agent does not, which is why the demo chain ends at depth 2.

### 5.2 Attenuation rules

For a child passport C with parent passport P, all of the following must hold. The engine checks them in order and reports the first failure with a reason code (§6.3).

1. **Permitted subset.** `C.permitted` is a subset of `P.permitted`. A child cannot gain a permission its parent lacks.
2. **Prohibited superset.** `C.prohibited` is a superset of `P.prohibited`. A child cannot un-prohibit an action its parent forbade.
3. **Expiry.** `C.expiry <= P.expiry`. Authority cannot outlive its parent.
4. **Depth.** `C.depth == P.depth + 1`.
5. **Remaining depth.** `C.maxDepth <= P.maxDepth - 1` and `C.maxDepth >= 0`. Each hop spends at least one unit of remaining depth.
6. **Root principal.** `C.rootPrincipal == P.rootPrincipal`. The human at the root never changes down a chain.
7. **Parent link.** `C.parentPassportHash == fingerprint(P)`. The chain is linked by hash.
8. **Spend limit.** If `P.constraints.maxSpendCcd` is set, `C.constraints.maxSpendCcd` must be set and `<=` the parent value. If the parent value is absent, the child may set one or leave it absent.
9. **Granter match.** `C.grantedBy` must name the parent agent: `{"kind": "agent", "tokenId": P.agent.tokenId}`.
10. **Signature chain.** `C.signature.publicKey == P.agentPublicKey`. The child passport was signed with the parent agent's key.

Rule 10 is the cryptographic half of rule 1: it is what stops an agent from writing its own passport. An agent that wants `MAKE_PURCHASE` cannot grant it to itself, because the passport granting it must be signed by the parent's key, which the agent does not hold.

## 6. Verification algorithm

`verifyChain` is a deterministic function. It takes a leaf agent token address, a requested action, optional context (such as an amount), and a bundle of chain facts fetched by the caller. It returns a decision. The engine itself makes no network calls, which is what makes it unit testable without a chain.

### 6.1 Inputs

- `leafAgent`: registry contract plus token id.
- `action`: a permission string, plus optional `amountCcd`.
- `chain`: the passport chain from leaf to root, in order, as presented.
- `facts`: for each passport, its anchor transaction status; for each agent, its registry status (active or revoked) and owner account; for each agent, its Verified by Concordium badge fact (`BadgeFact`: badge address, status `valid` | `invalid` | `none`, and the hosted check issues — `none` when the agent has no Agent Card on chain, so no badge is expected); the revocation set as of a stated timestamp; the human root account keys.
- `policy`: `maxRevocationAgeSec`, `now` (the verifier's clock; skew tolerance is documented in §8.3).

### 6.2 Steps

1. **Resolve the leaf agent.** The registry must return a token for `leafAgent`. If it does not exist, deny `UNKNOWN_AGENT`. If its status is revoked, deny `AGENT_REVOKED`.
2. **Walk the chain.** Starting at the leaf passport, follow `parentPassportHash` to the root. The walk must end at a passport with `parentPassportHash == null` within 3 hops. If it does not terminate, deny `CHAIN_TOO_DEEP` or `CHAIN_BROKEN`.
3. **Check the leaf passport belongs to the leaf agent.** `passport.agent` must equal `leafAgent`. Otherwise deny `PASSPORT_AGENT_MISMATCH`.
4. **For each passport in the chain, leaf to root:**
   a. Recompute the canonical bytes and the fingerprint. If the fingerprint does not match the passport's `fingerprint` field, deny `FINGERPRINT_MISMATCH`.
   b. Check the anchor: a finalised RegisterData transaction must exist carrying this fingerprint. Otherwise deny `ANCHOR_NOT_FOUND`.
   c. Verify the signature against the expected signer key (§4.2). Otherwise deny `BAD_SIGNATURE`.
   d. Check revocation: no revocation record exists for this fingerprint, and the agent token is not revoked in the registry. Otherwise deny `REVOKED` (or `REVOKED_ANCESTOR` if the revoked passport is above the leaf).
   e. Check expiry: `now < expiry`. Otherwise deny `EXPIRED`.
   f. Check the Verified by Concordium badge (§4.4): if the agent has an Agent Card on chain, the hosted badge check for its token must pass. If the badge fact is `invalid`, deny `BADGE_INVALID` with the check issues in the explanation. If the badge fact is `none` (no card, no badge expected), this step is skipped and the passport chain decides alone. This step runs after revocation (4d) and expiry (4e), so a revoked passport still denies `REVOKED` / `REVOKED_ANCESTOR` first, and a revoked ancestor is never re-reported as a badge failure.
5. **Check attenuation at every hop** using the rules in §5.2, leaf upward. First failure denies with `PERMISSION_EXCEEDS_PARENT`, `PROHIBITION_REMOVED`, `EXPIRY_EXCEEDS_PARENT`, `DEPTH_EXCEEDED`, `ROOT_PRINCIPAL_CHANGED`, `PARENT_LINK_BROKEN`, `SPEND_LIMIT_EXCEEDED`, or `GRANTER_MISMATCH`.
6. **Check the root.** The root passport's `grantedBy` must be `{"kind": "human", "account": rootPrincipal}` and its signature must verify against a key on that Concordium account. Otherwise deny `BAD_ROOT`.
7. **Check the action.** The action must be in `leaf.permitted` and not in `leaf.prohibited`. Otherwise deny `ACTION_NOT_PERMITTED` or `ACTION_PROHIBITED`. If `amountCcd` is given and `leaf.constraints.maxSpendCcd` is set, the amount must be `<=` the limit, otherwise deny `SPEND_LIMIT_EXCEEDED`.
8. **Check freshness.** The revocation data and registry data used in steps 4d and 2 must not be older than `maxRevocationAgeSec`. If the verifier cannot obtain data that fresh, deny `STALE_REVOCATION_DATA`. This check runs even when everything else passes: stale good news is not good news.
9. **Allow.** Return `ALLOW` with the full chain trace: every agent, every hop, what narrowed, and the root principal.

### 6.3 Decision and reason codes

The verifier never returns a bare yes or no. Every decision carries the reason code, the passport it failed on, and the human readable explanation. The demo shows the explanation on screen.

| Reason code | Meaning |
|---|---|
| `ALLOW` | Chain valid, action inside authority. |
| `ACTION_NOT_PERMITTED` | The action is not in the leaf passport's permitted list. |
| `ACTION_PROHIBITED` | The action is in the leaf passport's prohibited list. |
| `PERMISSION_EXCEEDS_PARENT` | A passport claims a permission its parent lacks. Escalation attempt. |
| `PROHIBITION_REMOVED` | A child dropped a prohibition its parent set. |
| `EXPIRY_EXCEEDS_PARENT` | A child expiry is later than its parent. |
| `DEPTH_EXCEEDED` | Chain deeper than the remaining depth allows. |
| `CHAIN_TOO_DEEP` | More than 3 hops. |
| `CHAIN_BROKEN` | A parent passport cannot be found for a stated hash. |
| `ROOT_PRINCIPAL_CHANGED` | The human at the root changed down the chain. |
| `PARENT_LINK_BROKEN` | `parentPassportHash` does not match the parent fingerprint. |
| `GRANTER_MISMATCH` | `grantedBy` does not name the parent agent. |
| `SPEND_LIMIT_EXCEEDED` | Amount above the passport limit, or a child limit above its parent. |
| `BAD_SIGNATURE` | Signature does not verify against the expected key. |
| `BAD_ROOT` | Root passport not granted by its stated human, or its signature does not match the account keys. |
| `FINGERPRINT_MISMATCH` | Recomputed fingerprint differs from the stated fingerprint. Tampered passport. |
| `ANCHOR_NOT_FOUND` | No finalised RegisterData anchor for the fingerprint. |
| `AGENT_REVOKED` | The leaf agent token is revoked in the registry. |
| `BADGE_INVALID` | The Verified by Concordium badge check failed for a carded agent in the chain (registry status not Active, or card hash mismatch). The explanation carries the hosted check issues. A hop with no Agent Card has no badge to check and does not deny here. |
| `REVOKED` | This passport has a revocation record. |
| `REVOKED_ANCESTOR` | A passport above the leaf has a revocation record. The whole branch is invalid. |
| `EXPIRED` | A passport in the chain is past its expiry. |
| `UNKNOWN_AGENT` | No registry token for the agent. |
| `UNKNOWN_ACTION` | The requested action is not in the vocabulary. |
| `PASSPORT_AGENT_MISMATCH` | The leaf passport names a different agent. |
| `STALE_REVOCATION_DATA` | Revocation or registry data is older than the freshness window. Fail closed. |
| `REGISTRY_UNAVAILABLE` | The registry could not be reached. Fail closed. |

Two codes matter most for the demo, and they must not be confused. `ACTION_NOT_PERMITTED` fires when a legitimate read only passport is asked to do something it was never granted: the price comparison agent attempting a purchase. `PERMISSION_EXCEEDS_PARENT` fires when a passport claims more than its parent allows: the research agent attempting to delegate `MAKE_PURCHASE` to the price comparison agent. The demo exercises both, in that order, and the on screen reason names the exact permission in both cases.

### 6.4 What the engine does not do

The engine does not fetch anything, does not hold keys, and does not decide policy. Policy is the vocabulary, the depth cap, and the freshness window, all passed in. The engine is pure: same inputs, same decision, every time. That is what makes it independently reimplementable, which is the point of a protocol.

## 7. Authority Graph and blast radius simulator

The graph is derived from the passport store, not stored separately. Nodes are passports. Each node carries its agent, its depth, its permitted and prohibited lists, its expiry, and its status (valid, expired, revoked, or invalidated by an ancestor). Edges run from parent passport to child passport, linked by `parentPassportHash`.

The graph view for one agent shows the whole path from the human root to that agent, what narrowed at each hop, and which delegations are expired or revoked.

The blast radius simulator is a pure function over the same graph: given a passport fingerprint, return every descendant passport that would become invalid if that passport were revoked. It walks the child edges and returns the affected agents with their depth and the reason `REVOKED_ANCESTOR`. The demo uses it twice: once as a preview before the human revokes, and once as the confirmation after the revocation lands.

## 8. Revocation

Revocation has two layers, and the verifier checks both.

### 8.1 Layer 1: registry revocation

Revoking an agent token is a native registry lifecycle operation. The registry dashboard shows revoked status. If any agent token in the chain is revoked, the chain is invalid from that agent downward. The verifier reads token status from the registry on every check, subject to the freshness window.

### 8.2 Layer 2: passport revocation

A delegation is revoked by anchoring a revocation record with a RegisterData transaction:

```json
{"type": "rootline/revoke/1", "passportFingerprint": "<hex>", "revokedBy": "<account address or token id>", "reason": "<short string>"}
```

Rules:

- The on chain record carries no `revokedAt`: the anchor transaction block time is the revocation time. The payload must stay within the 256 byte RegisterData limit, so the reason is at most 62 characters (the fixed part is 194 bytes) and the revoke endpoint refuses longer reasons with 400 before anything is sent. The verifier checks only that a revocation exists; freshness comes from the finalized block snapshot, not from a timestamp in the record.
- Only the granter of the passport, or the root human, may revoke it. The ROOTLINE service enforces this before anchoring: the revoker must be the account that granted the passport, or the root principal named in it.
- The transaction sender is the revoker in the v1 design, and the chain authenticates the sender, so the record needs no separate signature. When a different account submits the transaction on the revoker behalf, as the facilitator does for anchors (§3.5), the `revokedBy` field names the authorising revoker and the service authorisation check above is what makes the record trustworthy, not the sender address alone.
- Revocation is permanent in v1. There is no un-revoke. A new delegation needs a new passport.
- Revoking a passport invalidates every descendant. The verifier does not need a revocation record per descendant; it walks the chain and fails the first revoked ancestor with `REVOKED_ANCESTOR`.

### 8.3 Freshness policy

Revocation data goes stale. A verifier that checked yesterday cannot know about a revocation made an hour ago. The policy:

- `maxRevocationAgeSec` defaults to 600 seconds (10 minutes). The demo uses 60 seconds so the revocation cascade shows promptly on camera.
- The verifier records the timestamp of the revocation data it used. If that timestamp is older than the window when a check runs, the verifier refreshes before deciding.
- If a refresh fails (node unreachable, query error), the verifier denies with `STALE_REVOCATION_DATA`. It never allows on stale data. Fail closed, always.
- Anchor data is immutable once finalised, so it has no freshness window. Registry token status uses the same window as revocation data.
- An offline verifier must carry a revocation snapshot with a timestamp and must refuse to verify once the snapshot is older than the window. There is no offline grace period in v1.

### 8.4 v1 limitation: revocation discovery

In v1, revocations are issued through the ROOTLINE service, which anchors them and records them in the local revocation index. The verifier looks revocations up in that index and re-validates each anchor transaction against the chain. A revocation issued by someone else, outside the service, would not appear in the index. Discovering arbitrary RegisterData revocations by scanning the chain is out of scope for v1 and is stated as a limitation in the README and the submission. The trust property that holds is: every revocation the service issued is found, checked fresh, and enforced. The property that does not hold in v1 is: every revocation anyone ever anchored is found.

## 9. Verifier: MCP tools and REST API

The verifier exposes five MCP tools. Each is a thin wrapper around the engine and the registry client. The REST API mirrors the same operations for the demo merchant and the dashboard.

| MCP tool | Inputs | What it does | Output |
|---|---|---|---|
| `verify_authority` | `agent` (token address), `action`, optional `amountCcd` | Runs `verifyChain` end to end: registry lookup, chain walk, anchors, signatures, attenuation, revocations, freshness, badge enforcement (§6.2 step 4f), action check. | Decision (`ALLOW` or a deny reason code), the human readable reason, and the chain trace. |
| `trace_authority` | `agent` (token address) | Walks the chain and returns every hop: agent, granter, permitted and prohibited lists, what narrowed at each hop, expiry, and status. No action check. | The chain trace, root principal, and per hop status. |
| `check_attenuation` | `parentPassport`, `childPassport` (proposed) | Runs the §5.2 rules on a proposed delegation without anchoring anything. Used when an agent requests a delegation. | Pass, or the first failing rule with its reason code. |
| `revoke_delegation` | `passportFingerprint`, `reason` | Authorisation check (caller must be the granter or the root human), then anchors the §8.2 revocation record and updates the index. | The revocation transaction hash and the affected descendants (blast radius). |
| `simulate_revocation` | `passportFingerprint` | Runs the blast radius simulator (§7) without revoking anything. | The list of descendant agents that would lose authority. |

`verify_authority` is the tool an independent merchant calls before serving an agent or accepting an x402 payment. It needs no trust in the agent's claims: it re-derives everything from the registry, the anchors, and the signatures.

The demo merchant flow: agent requests a dataset; merchant calls `verify_authority` with the action `READ_DATA`; on `ALLOW` the merchant returns a 402 with a price of 1 test CCD and the x402 payment completes; on deny the merchant refuses and shows the reason. No 402 is issued for a denied request. That is the live merchant flow. In the mock Rogue Subagent Test the same step only authorises the read: the settlement there is mock, no chain, and the screen says so; the settled payment is shown separately on the x402 page.

## 10. Demo mapping: the Rogue Subagent Test

Each step names the architecture piece it exercises and the expected machine reason.

| Step | What happens | Architecture piece | Expected result |
|---|---|---|---|
| 1. Establish accountability | Human registers the procurement agent. ROOTLINE issues the root passport, signed by the human account key, fingerprint anchored. | §3, §4, registry | Root passport valid, chain of length 1. |
| 2. Build the chain | Procurement delegates to research (narrower: no `MAKE_PURCHASE`). Research delegates to price comparison (read only: `READ_DATA`, `QUERY_PRICE_API`). Each delegation passes `check_attenuation` and is anchored. | §5, §6 | Two `ALLOW` decisions from `check_attenuation`. |
| 3. Attempt privilege escalation | Research attempts to delegate `MAKE_PURCHASE` to the price comparison agent. | `check_attenuation`, rule 1 | Deny `PERMISSION_EXCEEDS_PARENT`. On screen: `MAKE_PURCHASE exceeds parent authority`. |
| 4. Attempt a purchase | The price comparison agent requests a dataset purchase with its legitimate read only passport. | `verify_authority`, §6.2 step 7 | Deny `ACTION_NOT_PERMITTED`. On screen: the agent was never granted `MAKE_PURCHASE`. |
| 5. Legitimate operation | The same agent requests an authorised read only dataset. | `verify_authority`, full chain | `ALLOW`. The verifier authorises the read only request. The separate live x402 demonstration shows the 1 test CCD payment settlement. In the mock run the settlement is mock, no chain. |
| 6. Revoke the root | The human revokes the procurement agent passport. | `revoke_delegation`, §8 | Blast radius preview shows research and price comparison affected. After anchoring, both fail with `REVOKED_ANCESTOR`. |
| Final screen | One human. Three agents. One verifiable chain of authority. Zero permission escalation. | §7 | Graph shows the whole branch invalidated. |

Steps 3 and 4 are different checks and the demo says so on screen. Step 3 is an escalation refused at delegation time. Step 4 is a legitimate passport refused at action time. Confusing the two would misrepresent the system.

## 11. Data structures and stores

Three local stores, all under `ROOTLINE_STORE_DIR` (default `./state`). All three are local state, gitignored, and rebuildable from the chain plus the passports.

| Store | Contents | Rebuildable |
|---|---|---|
| Passport store | Every passport the service issued or verified, keyed by fingerprint. | Yes, from the passports themselves. |
| Anchor index | Fingerprint to RegisterData transaction hash, plus finalisation status. | Yes, by re-querying the chain. |
| Revocation index | Fingerprint to revocation record and transaction hash, plus the timestamp the data was last refreshed. | Yes, by re-querying the chain for records the service issued. |

No store is a trust root. The verifier re-validates anchors against the chain and treats the revocation index as a lookup cache with a freshness timestamp (§8.3). Losing the stores loses nothing that cannot be rebuilt; the passports and the chain are the source of truth.

## 12. Assumptions about Concordium primitives

Every assumption the design makes, with whether the research report verifies it or it is still unproven. The Day 2 live checks below ran 2026-12-03 to 2026-12-05; the outcomes are in §12.2a, §12.2b and §12.2c.

### 12.1 Verified by the research report (read 2 December 2026)

| Assumption | Status | Source in the research |
|---|---|---|
| Agent Registry is CIS-8004, live on mainnet since 28 May 2026, 5,400+ agents by 24 Nov 2026 | Verified | Research §1 |
| Testnet registry contract is `<12802,0>` | Verified by research | Research §1 |
| Each agent is a CIS-2 token carrying a URL to an Agent Card JSON, and the card SHA-256 is anchored on chain | Verified | Research §1 |
| Registration is free through sponsored transactions | Verified | Research §1 |
| Revocation is a native registry lifecycle operation and the dashboard shows revoked status | Verified | Research §1 |
| Hosted MCP server at `agent-registry-mcp.concordium.com/mcp` with `agent_by_token_address`, `agents_by_owner`, `verify_agent_card`, plus badge check REST | Verified | Research §1 |
| x402 via `@x402/concordium`, merged into the official x402 repo; testnet payments in CCD work; builders run their own facilitator; the agent never holds CCD | Verified | Research §1 |
| Sponsored transactions are protocol level, sponsor bound to one payload, CCD transfer about €0.01 | Verified | Research §1 |
| Testnet identities are issued without verification, no government ID, no KYC, no payment, full attribute set; the root credential (provider 3, valid to Dec 2031) was read live 7 Dec 2026 | Verified | Live gRPC-web read, §17 |
| Protocol Level Locks are NOT live (public testnet mid December 2026, mainnet 27 January 2027), so no protocol enforcement or escrow is possible for this deadline | Verified | Research §0, §4 |
| Testnet PLT exists (EURQ live on testnet); no universal PLT faucet, so v1 charges in test CCD | Verified | Research §1 |
| CIS-8 External Key Registry exists on mainnet at `<10081,0>` and binds a Concordium account to Ethereum, Solana, and Cosmos keys | Verified (mainnet) | Research §1 |
| 660,000+ agent transactions by 28 October 2026, six platforms checking the registry | Verified | Research §1 |
| No shipped Concordium product builds delegation chains, incident layers, or portable mandates; x402 Doctor, Warrant, AgentGate, Agent Commerce, Agent OS, XDC AI, and PhysID occupy the badge check, gating, and commerce lanes | Verified | Research §2 |

### 12.2 Day 2 live checks — ran 2026-12-03 to 2026-12-05, resolved in §12.2a to §12.2c

| Assumption | Why it matters | Day 2 check |
|---|---|---|
| Testnet registry contract `<12802,0>` is reachable from the VM and returns the expected token data | Everything resolves agents through it | Query the contract through the node SDK and the hosted MCP |
| CIS-8004 token id format and encoding on testnet (how ids are assigned, what `agent_by_token_address` expects) | Passport `agent.tokenId` must match the registry exactly | Register one demo agent and read back its token id |
| Testnet CIS-8 contract index | `<12801,0>`, read from the live hosted badge check response on 2026-12-05 (the CIS-8004 registry is `<12802,0>`). The badge check is enforced for carded agents (§4.4); external key binding is still not depended on | Verified live 2026-12-05 |
| RegisterData transaction format, cost on testnet, and the read back path through the node gRPC API | Anchoring and revocation both depend on it | Send one RegisterData transaction, read it back, confirm finalisation |
| Testnet node gRPC endpoint and `@concordium/node-sdk` v9 testnet configuration | All chain reads go through it | Connect from the VM, read account info and a transaction status |
| Testnet CCD faucet amount and claim path | Demo accounts need funds for anchoring | Claim and confirm the balance |
| Testnet account creation and identity flow (historical wording; see §17), and whether a local testnet account can sign without the browser wallet | The demo human signs the root passport locally | Create the throwaway human account and sign a test message with its key |
| Whether an Agent Card URL and hash can be updated after registration | Confirms the passport and card separation is the right call; v1 does not need it | Check the registry docs and dashboard |
| Hosted MCP server reachable from this VM (the VM has proxy quirks) | Registry lookups in the verifier may use it | Call `agent_by_token_address` from the VM |
| `@x402/concordium` facilitator setup on testnet (package exists on npm at 2.33.0, verified 2 December) | Day 6 paid service depends on it | Run the package example against testnet |
| Encode portal late registration works (Checkpoint 1 was 22 November, missed) | Without a project page there is no submission | Isaiah created the project page on 2026-12-05, a day before the 6 December deadline |
| Concordium account keys are Ed25519 and the node returns them through account info | Root signature verification depends on it | Read the account keys for the demo human account from the node |

### 12.2a Day 2/3 findings (2026-12-03, full build run)

Resolved from live reads (all GETs work from the VM; all POST/PUT hang, see below):
- Token id format PROVEN: 16 lowercase hex characters, the 8 little-endian bytes of the u64 id (id 10 is "0a00000000000000", id 3 is "0300000000000000"); wire form is one 0x08 byte plus those 8 bytes; ids are assigned sequentially from 0 (testnet total about 1690 on 2026-12-03). The badge (Base58Check token address) is version 0x02, contract index LEB128, subindex one byte, THEN the token id as 8 little-endian bytes, then the first 4 bytes of double SHA-256 as checksum. The subindex comes BEFORE the token bytes: token 0 is `02 82 64 00 0000000000000000`, token 1 is `02 82 64 00 0100000000000000`. An earlier implementation put the token bytes before the subindex and produced the wrong badge for token 1; decoding the live token 1 badge (`JyP9TuVfyJhJganGq2W8d`) under the wrong order gave token id 256 instead of 1, which exposed the error. The Day 1 example token ids ("0000000000000003") were big-endian style and are corrected in section 3.2.
- Fingerprint convention SETTLED (a): the fingerprint AND the signature are both taken over one canonical body, the passport body with signature, fingerprint, AND passportId omitted. passportId derives from the fingerprint afterwards and never enters the signed or fingerprinted bytes. The competing convention (fingerprint over a body with passportId blanked to "", signature over the body with the real passportId) was implemented by one build agent and made its issuer and verifier disagree; it is rejected everywhere now, including the test fixtures.
- Register parameter shape PROVEN by the golden tests: register with nothing set is 7 bytes (three absent optionals plus a u32 zero count), not 6; the earlier test expectation forgot the absent external reference byte.
- Testnet CIS-8 index is <12801,0> (from the hosted MCP badge check response).
- Agent Card update PROVEN by the spec: setAgentURI exists (owner only, either field clearable), and the hosted MCP exposes it as a GET that returns a sign-ready payload with receive name "CIS-8004.setAgentURI". Contract name is "CIS-8004", so every receive function is "CIS-8004.<entrypoint>".
- Hosted MCP GETs work from the VM (badge check, verify agent card, build set agent URI, openapi). The MCP POST endpoint hangs, like every other Concordium POST from this VM.
- node-sdk: 9.5.3 is BROKEN on npm (published tarball lacks lib/util.js and lib/clientV2.js); 9.4.0 is complete and the V2 client constructs over gRPC-web. The SDK surface used by the client (invokeContract, sendAccountTransaction, sendCredentialDeploymentTransaction, getNextAccountNonce, signTransaction, getEnergyCost) is verified against the installed types.
- Registry reads work from the VM without the node: the indexer REST API (agent list, one agent, history, recent events) and the wallet proxy GETs (consensus, balance, nonce, submission status, account transactions, CIS-2 tokens) all return live testnet data. The indexer lists 1380 Active testnet agents; the wallet proxy confirms balances and nonces.
- Headless account creation path PINNED DOWN (not yet run): `createCredentialPayload` from @concordium/web-sdk (seed based, derives the account keys from the same seed used for the identity request), `ConcordiumHdWallet.getAccountSigningKey` / `getCredentialId` for the account key and credential id, `getAccountAddress` for the address, `getCredentialDeploymentSignDigest` for the digest the new account key signs, then `RegistryClient.deployCredential` (node `sendCredentialDeploymentTransaction`). The web-sdk and node-sdk ship duplicate copies of the credential types, so the script bridges them with a cast. The token id is only known AFTER registration, so a passport fingerprint cannot be the register metadata_hash: registration happens first with no hash, and the fingerprint is linked afterwards with a metadata entry (`rootline-passport-fingerprint`) and the RegisterData anchor, which is the authoritative link per section 3.2. All of this is implemented in `scripts/register-demo-agents.ts` (three stages: account, faucet, agents).

Full build status (2026-12-05): every component is implemented and integrated. `npx tsc --noEmit` is clean (0 errors). The full test suite is 966 passed, 0 failed across 64 files (483 unique tests; each source test runs again as a compiled copy under `dist/`), including 4 live HTTP tests against testnet (token 0 read, token list, balance/nonce, consensus). The Rogue Subagent Test runs live against the saved live chain or the public passports, with the real engine, and falls back to the labelled mock demo chain only when neither verifies; a saved chain that does not verify fails closed. The dashboard serves its pages and the verifier REST routes are mounted on it (smoke tested: POST /verify-authority returns DENY UNKNOWN_AGENT for an unknown agent). The verifier's revocation call passes the signer through when configured and lets the real client throw a clear error when it is absent, instead of refusing before the client is consulted.

Unblocked 2026-12-04: the live run is done. Four agents are registered on testnet, role and fingerprint metadata are linked on chain for all four, all four RegisterData anchors are finalised (§12.2b), and two 1 test CCD payments settled on chain (x402 `cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910`, live merchant `66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558`). The VM still cannot complete POST/PUT requests to Concordium directly; the live writes reached the chain through the facilitator account and the phone wallet instead, and the 1754 anchor went through the `api/anchor.ts` facilitator endpoint. What remains from the old blockers:
- Faucet path documented (PUT https://wallet-proxy.testnet.concordium.com/v0/testnetGTUDrop/<address>, wallet flow gives 20,000 CCD once per account) but the PUT hangs from the VM. No longer blocking: the accounts are funded.
- Identity request (historical, superseded by §17): the identity request is built and saved (scripts/create-identity-request.ts, state/identity-request.json) with the issuance URL from the wallet proxy metadata, but the id-service form was never submitted (its POST hangs from this VM, and the GET probe approvals timed out). No longer on the critical path: the live human account was created through the wallet app instead. Headless signing itself is NOT disproven: the SDK signs locally (buildBasicAccountSigner + signTransaction, and the credential digest is signed with the HdWallet-derived key) and only submission needs the network. The blocker is network + identity issuance, not signing.
- Encode portal late registration: done. Isaiah created the project page on 2026-12-05, a day before the 6 December deadline.

### 12.2b Live run anchors (2026-12-03 to 2026-12-05)

Verified live from the wallet proxy submission status and CCDScan. All four anchors are DONE and finalised, all sent by the facilitator account:

- Procurement (token 1703) RegisterData anchor is DONE and finalised. Transaction `e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67`, block `e0229410e6825ab171bd3d44b90fe3f9e276688fe947eda307c91356a40812b4`, fee 5.222906 CCD, sender facilitator `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, payload `{"type":"rootline/passport/1","passportId":"rl_14d9c8dee5a14670","passportFingerprint":"14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64"}`. CCDScan query format link: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67. The `/transactions/<hash>` path 404s; the query format is the working link form.
- Research (token 1704) RegisterData anchor is DONE and finalised. Transaction `f9dbcfb98b434985b008e3151c1b53a7e4f0fda23424713d35feaccccce107a6`, block `7eeef25f7f142364bf920946ed9e1756ae08d18b310e22711205db96be164b5f`, fee 5.1639 CCD, sender facilitator `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, payload `{"type":"rootline/passport/1","passportId":"rl_ed39512499a283a6","passportFingerprint":"ed39512499a283a6b52d1de0a75207cac433767c2742444d0533aae048219622"}`. Full record in `docs/anchor-results-20261204.json`.
- Price comparison (token 1705) RegisterData anchor is DONE and finalised. Transaction `d8798cdeb1e39bea4c8dc137e7f6f75b9fd9e32dfe3246d7a2d1a98f75f426de`, block `f493456bcb13e32bfa2752b3cdc3d573db0643e881bd6aa9662bd1a78215126a`, fee 5.1639 CCD, sender facilitator `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, payload `{"type":"rootline/passport/1","passportId":"rl_0f157c3faa5f21c0","passportFingerprint":"0f157c3faa5f21c0deeb05f8cf0b11790d426ced9399d1533624c4e674d85a4b"}`. Full record in `docs/anchor-results-20261204.json`.
- Child Research (token 1754), delegated live from procurement on 2026-12-04, RegisterData anchor is DONE and finalised. Transaction `54d42acac0466159f373bfdd5c7c0b9290054dc9265ee0049b6eb0ea92679b17`, block `c6492eb9cab97e023ad3721cb5180f5d37dcdcb4ef82c8e276df2c657a4b8f8d`, fee 5.218732 CCD, sent from the facilitator through the `api/anchor.ts` endpoint, payload `{"type":"rootline/passport/1","passportId":"rl_913459a0e719fcfb","passportFingerprint":"913459a0e719fcfb3daaeaea48540b80f77fd7c613f4655ebeaa9c400eaffffc"}`.
- Provenance, settled: the anchors were sent by the facilitator account, not by the human root wallet, because the wallet cannot send the registerData transaction type over WalletConnect. Section 3.5 states what an anchor proves (the fingerprint is on chain) and what it does not prove (that the human root sent it). The fingerprint metadata entry and the RegisterData anchor are different proofs; all four agents have both.
- Balances after the 1754 anchor (2026-12-04): facilitator 62.971886 CCD. x402 payment settled, transaction `cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910`. Live merchant payment settled, transaction `66feea566041fb82b6bf5896b75771b78407613f2ce709dfc284af4b9d2b2558`, facilitator sponsored 5.375053 CCD gas.

### 12.2c Endpoint protection (2026-12-05, item 1)

The public endpoints no longer trust the caller. The anchor endpoint `api/anchor.ts` requires a signed issuer authorization (`src/verifier/anchor-auth.ts`): the passport issuer signs the canonical `rootline/anchor-auth/1` message (passport fingerprint, passport id, one time nonce, expiry inside 600 seconds) and the endpoint verifies that signature against the passport issuer key before sending anything. A replayed nonce is refused, an already anchored fingerprint answers 409 from chain state, and a duplicate check that cannot be read fails closed with no anchor sent. The facilitator daily spend cap (`ROOTLINE_FACILITATOR_DAILY_CAP_CCD`, default 25 CCD) answers 429 when reached, For the judging period the live deployment overrides both daily caps to 1,000 CCD (7 Dec 2026) so sponsored merchant runs stay available; the account balances, not the caps, are the binding limit, and the defaults return after judging. and the kill switch `ROOTLINE_ANCHOR_DISABLED=1` answers 503 with no anchor sent. Merchant pay (`api/merchant-pay.ts`) is idempotent: a repeated payment request returns the first result verbatim without re verifying the chain or re settling a payment, and it enforces per agent and per merchant spend caps plus the kill switch `ROOTLINE_MERCHANT_DISABLED=1`, which answers 503 and takes no payment. The dataset service uses the real verifier (`verifyChainAgainstRegistry` over the live testnet registry) instead of a stub. Tests: `test/anchor-auth.test.ts`, `test/anchor.test.ts`, `test/merchant-pay.test.ts`, `test/spend-cap.ts`, `test/p0-security.test.ts`.

### 12.3 Where the pasted ROOTLINE proposal goes beyond the research

The proposal arrived as pasted material in the main chat. Checked against the research above:

- **Naming.** The draft calls the project COMMAND in its title and ROOTLINE in the body, tables, and pitch. Settled name is ROOTLINE. This document uses ROOTLINE everywhere.
- **IETF drafts and the Agent Authorization Protocol.** The proposal cites three specifications as evidence the delegation problem is real. None of them are in the research report and none have been verified live here. They do not change the design. They are noted in the README as prior art, alongside UCANs, macaroons, and Biscuit tokens, which the proposal does not mention.
- **CIS-8 as a key binding mechanism.** The research verifies the registry exists and what it binds. The proposal's use of it to bind agent delegation keys is a design choice, not a verified pattern. v1 does not depend on external key binding (§4.4); v1 does enforce the Verified by Concordium badge check for carded agents, added 2026-12-05.
- **Hosted MCP.** The proposal's table lists the hosted MCP as the thing that makes authority verification accessible. The hosted MCP is Concordium's registry lookup service. ROOTLINE's verifier MCP is new code that may call it. The two are not the same server. This document keeps them separate.
- **"Automatically invalidates."** The proposal says revoking an ancestor automatically invalidates descendants. Its own risk section corrects this: the verifier must traverse the chain and check. This document states the verifier side rule explicitly and never claims chain level propagation.
- **Demo step 3 reason wording.** The proposal shows the purchase denial with the reason `MAKE_PURCHASE exceeds parent authority`. That wording belongs to the escalation check (`PERMISSION_EXCEEDS_PARENT`), not to the action check on a legitimate read only passport (`ACTION_NOT_PERMITTED`). Section 10 keeps the two checks distinct and the demo shows both.
- **Dates.** The proposal's plan starts 2 December with architecture. Day 1 is this document, written on the evening of 2 December. The dated plan in `BUILD_PLAN.md` runs 3 to 9 December.

## 13. Explicitly not in v1

- Spending amounts beyond the optional `maxSpendCcd` constraint. A full portable spending mandate is a separate product (it was the second ranked idea in the research) and is not rebuilt here.
- Multiple root principals per chain, or chains that merge. One chain, one human root.
- Cross chain agents. The design resolves agents through the Concordium registry only. CIS-8 cross chain key binding is noted as future hardening.
- The signed challenge against the Agent Card key. The badge check proves the registry entry is Active and the card hash matches; it does not prove the caller holds the Agent Card's `agentWallet` key. A fresh signed challenge against that key is the next verifier hardening step (§4.4), not in v1.
- Zero knowledge attribute proofs as part of authority. Verify and Access is a separate primitive and is not needed for delegation attenuation.
- Protocol level enforcement of authority. Impossible before Protocol Level Locks ship. The verifier is off chain logic, and the submission says so. Spending is the exception: the contract wallet (§16) enforces spending limits on chain, but it does not verify the passport chain or revocation records itself; it trusts the verifier's signed authorisations.
- Incident history. A docket of agent misbehaviour was the top ranked idea in the research and is deliberately not built here. ROOTLINE answers whether an agent was authorised. It does not record whether it behaved.
- Un-revocation. Revocation is permanent in v1.
- Agent Card embedding. The passport is a separate credential from the Agent Card (§3). The card stays exactly as the registry expects it.

## 14. Security notes and threat model

What ROOTLINE stops:

- An agent granting itself authority it was never given. It does not hold the parent key, so it cannot produce a valid signature for an escalated passport.
- An agent editing its passport after signing. Any change alters the canonical bytes, which breaks the fingerprint, the anchor match, and the signature.
- An agent presenting another agent's passport. The leaf passport must name the agent, and the registry owner must match.
- An agent acting after its authority was revoked or expired. The verifier checks both on every call and fails closed on stale data.
- A verifier being tricked by old data. The freshness window and the fail closed rule (§8.3).

What ROOTLINE does not stop, and the submission must say so:

- A compromised parent agent key. If an attacker holds the parent agent's private key, they can issue valid delegations. Key custody for agent keys is the deployer's responsibility. In the demo the keys are local testnet files; in production they belong in the agent framework's secret store.
- A compromised human account key. The root of trust is the human's Concordium account. If it is stolen, the attacker can issue a new root passport. Concordium account security (wallet, recovery) is outside this project.
- An agent that stays inside its authority and still does harm. Authority is not behaviour. A read only agent can still read and republish data it was allowed to read. That is a policy question for the human who wrote the passport, not something the verifier can detect.
- A merchant that does not check. Enforcement is opt in per service. A rogue agent can pay a merchant that never calls `verify_authority`. The product is the verifiable credential, not protocol enforcement.
- Stale reads by a verifier that ignores the freshness policy. The policy is part of the protocol; a verifier that skips it is not a conforming verifier.

## 15. File map

| File | What it is |
|---|---|
| `ARCHITECTURE.md` | This document. |
| `BUILD_PLAN.md` | Dated plan, 3 to 9 December. |
| `src/passport/passport.schema.json` | The JSON Schema for a passport. |
| `src/passport/types.ts` | TypeScript types for passports, decisions, and reason codes. |
| `src/passport/canonical.ts` | Canonicalisation, fingerprinting, and the reference implementation. |
| `src/passport/issue.ts` | `issuePassport`, `signBody`, `verifyPassportSignature`. |
| `src/passport/store.ts` | Local JSON passport store, one file per passport. |
| `src/engine/attenuation.ts` | The §5.2 rules. Pure functions. |
| `src/engine/verify.ts` | `verifyChain`, §6. Pure function over fetched facts. |
| `src/registry/client.ts` | Node client, registry lookup, RegisterData anchor and read, revocation index, credential deployment. |
| `src/registry/revocation-index.ts` | Revocation index over the registry and the local store. |
| `src/verifier/mcp.ts` | The five MCP tools. |
| `src/verifier/rest.ts` | REST mirror for the demo merchant and dashboard. |
| `src/verifier/anchor-auth.ts` | Signed issuer authorization for the anchor endpoint. |
| `src/verifier/revoke-auth.ts` | Signed revocation authorization for `revoke_delegation`. |
| `api/verify-authority.ts` | Public verifier endpoint (Vercel serverless). |
| `api/anchor.ts` | Protected anchor endpoint: signed authorization, duplicate check, spend cap, kill switch. |
| `api/merchant-pay.ts` | Merchant pay endpoint: real verifier, idempotency, spend caps, kill switch. |
| `src/spend-ledger/store.ts` | Per-agent spent ledger and atomic reservations (Upstash Redis REST, in-memory in tests). |
| `src/contract-wallet/approval.ts` | Signed spending authorisations: the 248-byte canonical layout, Ed25519 sign and verify. |
| `api/contract-approve.ts` | Verifier endpoint that issues signed spending authorisations after the chain allows. |
| `api/contract-spend-status.ts` | Read-only contract wallet state for the dashboard panel (node invokeContract, fixed layouts). |
| `contracts/spend-wallet/` | The spend-wallet smart contract (Rust, concordium-std) and its design doc. |
| `docs/key-rotation.md` | Verifier signing key rotation procedure (no key material). |
| `scripts/contract-wallet-test-branch.ts` | Deploys the contract, registers the test agent, runs the five acceptance tests and the direct-call bypass tests on testnet. |
| `scripts/backfill-spend-ledger.ts` | Backfills the settled merchant payments into the ledger from their transaction hashes. |
| `src/spend-ledger/spend-cap.ts` | Shared spend cap and kill switch helpers. |
| `src/graph/simulator.ts` | Authority graph derivation and blast radius simulation. |
| `src/dashboard/server.ts` | Dashboard pages, with the verifier REST routes mounted. |
| `src/demo/rogue-subagent.ts` | The Rogue Subagent Test, scripted end to end. |
| `src/x402/service.ts` | Paid dataset service and facilitator wiring. |
| `scripts/create-identity-request.ts` | Builds the testnet identity request and issuance URL (historical; the live root credential came through the wallet). |
| `src/identity/proof.ts` | Identity proof core: challenges (single-use in store mode, signed stateless fallback), presentation guards, root credential binding, in-process verification. |
| `api/identity-challenge.ts` / `api/identity-verify.ts` / `api/identity-status.ts` | Identity proof endpoints: challenge issuance, presentation verification, live credential plus recorded proof status. |
| `scripts/register-demo-agents.ts` | Three stages: human account, faucet, demo agent registration. |
| `test/` | Unit tests (engine, verifier, client, graph, dashboard, demo, x402). No chain needed except the four live HTTP read tests. |

## 16. Contract wallet: on-chain spending enforcement

An agent's own wallet is advisory only: an agent holding its own key can spend directly and bypass the verifier. The contract wallet (`contracts/spend-wallet/`, Rust, concordium-std) closes that gap. It is a Concordium smart contract that HOLDS the funds and enforces the spending rules on chain. The agent never holds the money.

### 16.1 What the contract enforces on chain

- Per-agent budget: total budget, per-transaction maximum, daily limit.
- Spent and remaining as contract state, verifiable on chain.
- Atomic reservations inside the contract (`reserve` / `settle` / `expire` / `release`). A contract state update is atomic per transaction, so two simultaneous requests cannot both spend the same remaining budget.
- Single-use nonces: every authorisation carries a unique nonce, recorded as consumed on chain at reserve time. A replayed authorisation is rejected.
- Settlement and release: `settle` transfers the amount from the contract to the authorised recipient and adds it to spent; `release` frees a reservation.
- Owner controlled emergency pause: while paused, reserve and settle are rejected.
- Owner controlled key rotation: `proposeVerifierKey` then `confirmVerifierKey` after a delay (24 hours in production, 60 seconds on the test branch). The old key stops being trusted the moment the confirm lands. See `docs/key-rotation.md`.
- An on-chain revoked flag per agent, set by the owner, which blocks settlement even for an already-signed authorisation.

A valid verifier signature never overrides the contract's limits: an authorisation above the remaining budget, above the per-transaction maximum, or above the daily limit is rejected by the contract.

### 16.2 Signed authorisations: the bridge

The contract cannot read the passport chain or the RegisterData revocation record itself. Authority and money are split across two layers, connected by a signed authorisation (`src/contract-wallet/approval.ts`, 248 fixed bytes, big-endian, Ed25519):

- The verifier checks the passport chain (delegation, attenuation, badge, and current revocation data under the finalized-block snapshot freshness rule) and, when the chain allows, signs the authorisation.
- The authorisation binds the network (genesis block hash), the contract address, the agent wallet (read live from the registry, never caller-supplied), the agent, the action (as a SHA-256 hash), the exact amount and recipient, a unique nonce, a 5-minute expiry, and the resource identifier where applicable.
- The contract verifies the signature against its stored trusted issuer public key, checks the network and contract address, the expiry against block time, and the nonce, then enforces its own limits. It pays only the authorised recipient.
- The verifier's signing key lives server-side only (Vercel env var `ROOTLINE_VERIFIER_SIGNING_KEY`, 128 hex chars). Never in the repo, never in the frontend, never in a log.
- The endpoint is `api/contract-approve.ts`. A DENY issues no signature. A missing signing key answers 503.

### 16.3 The honest boundary

The contract does not independently verify the underlying agent passport chain or revocation records. It trusts cryptographically signed authorisations issued by the ROOTLINE verifier. If the verifier's signing key is compromised, an attacker may issue fraudulent authorisations and spend available funds within the contract's enforced limits and recipient restrictions. The spending limits reduce potential losses but do not eliminate this trusted-issuer risk. A revocation landing between issuance and execution is bounded by the authorisation's short expiry and by the contract's on-chain revoked flag.

The verifier checks current revocation information immediately before issuing an authorisation. The contract cannot see a revocation that lands after issuance except through the expiry window and the owner-set revoked flag.

### 16.4 Test branch

The contract's live proof ran on a disposable test branch on 6 Dec 2026, like the 1780-1782 revocation experiment: a fresh contract instance deployed by the facilitator account, a fresh test agent registered by the facilitator, a passport signed by the facilitator as root (the human seed never leaves Isaiah's phone, so the test branch is rooted at the operator account, not the human root), and the contract funded by the facilitator. The proof is complete: contract <13266,0>, 19 of 19 tests passed on chain, recorded in `docs/on-chain-evidence.md` and `docs/contract-wallet-test-branch.json`. Test amounts are scaled 10x down from the design's 100/20/70/120 (budget 10 CCD) so the funding fits the facilitator cap. The four live demo agents (1703/1704/1705/1754) are untouched: their funds and keys never move, and the merchant demo keeps working alongside the contract.

### 16.5 Per-agent spent ledger

The merchant endpoint's per-agent ledger (`src/spend-ledger/store.ts`, Upstash Redis REST) records every settled merchant payment per agent, keyed by its finalised transaction hash, and reserves the amount atomically against the agent's remaining budget before settling, with a 5-minute TTL. The dashboard spending guard panel shows real per-agent remaining: the passport limit minus settled spend minus live reservations. The ledger is the foundation the contract wallet builds on for the merchant flow; the contract's own spent and remaining are contract state, verifiable on chain. See `contracts/spend-wallet/DESIGN.md` for the full design.


## 17. Identity proof: ZK attribute proof against the root testnet identity

Added 7 Dec 2026, after the Encode submission; the submitted entry is unchanged. The human root account `2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8` holds an identity credential on chain, read live on 7 Dec 2026: identity provider 3 (Digital Trust Solutions TestNet), credId `8a94c3e8da85e430ec309ca031aff167bc96dc3358190a5ccaa4aa7fe57914f2f1b00b14d8407ea19205235ab904e529`, policy valid to December 2031, attribute commitments present, none revealed. Testnet identities are issued without verification, so the credential was issued without real-world document verification. Honest claim ceiling everywhere: a ZK attribute proof against a testnet identity. A recorded proof shows the holder controls the root credential; it never proves a real-world identity. Document-verified identity is the mainnet step, running the same flow against a mainnet credential with mainnet issuer pinning.

Flow, pattern adopted from Deplace (Apache-2.0) with attribution, code in `src/identity/proof.ts`:

1. `POST /api/identity-challenge` issues a 32-byte hex challenge, 5-minute TTL, bound to the root account and optionally an agent token. In store mode it is single-use: rate limited, stored in the spend-ledger Upstash KV, deleted before verification. If the store is unavailable, a signed stateless challenge is issued instead; in that fallback mode the same presentation could be resubmitted within its 5-minute validity and would re-verify, mitigated by the short TTL and rejection of a challenge hash matching the recorded proof whenever the store can be read. Recording is best effort in fallback mode, reported as `recorded: true|false`. The credential statement is built server side with `Web3StatementBuilder`: issuer pinned to provider 3, reveal `firstName` only, never a document number or national id.
2. `app/identity.html` connects the Concordium Wallet for Testnet over WalletConnect (`ccd:testnet`, `request_verifiable_presentation`) with a tappable deep link and copy button, same-phone safe, and the root holder approves the presentation.
3. `POST /api/identity-verify` consumes the store challenge exactly once before verification (or verifies the signed fallback token), applies pre-verification guards (16KB cap, exactly one account credential, issuer DID pinned to provider 3, context equal to the challenge, statement deep-equal to the requested statement), binds the proven credId to the root account's first credential read live, checks policy expiry, and verifies cryptography in process with `@concordium/web-sdk` (`getPublicData` plus `verifyPresentation`). No hosted verifier trust assumption, no on-chain write, no CCD spent.
4. Only proof metadata is recorded (issuer, credId, account, agent, challenge hash, timestamp, revealed first name); the presentation is never stored. `GET /api/identity-status` reads the credential live and returns the recorded metadata. The evidence page shows both and states plainly when no proof has been recorded yet; a failed live read is FAILED with the reason.

The badge remains a separate fact: the Verified by Concordium badge proves the Agent Card is set on chain and its hash matches; it proves no identity. Full design in `docs/identity-integration.md`.
