# ROOTLINE — Architecture

Status: Day 1, 2 December 2026. Architecture and scaffold only. No chain calls yet.
Hackathon: Concordium Trusted Agents, Encode Club. Submissions close 9 December 2026, 23:59 UTC.
Network: Concordium testnet only. Entry is free. Testnet identity is a mock identity.

The settled name is ROOTLINE. An early draft also called the project COMMAND. Use ROOTLINE everywhere.

## 0. The invariant

**No agent should inherit authority it was never given.**

A verified human owns a registered agent. That agent can delegate work to subagents, but every delegation is narrower than the one above it. A child agent can never receive more authority than its parent holds. Revoking an ancestor invalidates every descendant at the next verification.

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
| Human root principal | A verified human, the root of accountability | A throwaway testnet account with a mock identity. The account address is the root principal. |
| Procurement agent | Registered agent owned by the human. May research and purchase within its authority. | CIS-8004 token on testnet registry `<12802,0>`. |
| Research agent | Subagent of procurement. May research, cannot purchase. | CIS-8004 token. |
| Price comparison agent | Subagent of research. May query approved price APIs only. Read only. | CIS-8004 token. |
| Merchant / dataset service | An independent service that calls `verify_authority` before serving or charging. | Local demo service, x402 in test CCD. |

Maximum delegation depth is 3. The demo chain is depth 2 (procurement 0, research 1, price comparison 2), inside the cap.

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

The reference implementation is `src/passport/canonical.ts`. It uses the `canonicalize` package, which implements RFC 8785 JSON Canonicalization Scheme. Signer and verifier share this one function. Day 4 adds test vectors: a fixed passport body must produce a fixed fingerprint on every machine.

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

Live state, 2026-12-03: the procurement anchor was sent by the facilitator account `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, not by the human root wallet, because the Concordium mobile wallet cannot send the registerData transaction type over WalletConnect. The anchor is finalised (transaction `e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67`, block `e0229410e6825ab171bd3d44b90fe3f9e276688fe947eda307c91356a40812b4`, fee 5.222906 CCD) and it attests the procurement fingerprint is on chain. It does not attest that the human root submitted it. The research and price comparison anchors are pending: their full fingerprints live only in the live run browser tab on the phone and cannot be recovered from this machine, so no anchor can be sent for them here. The same issuer versus submitter distinction applies to revocation anchors (§8.2): the revoker authorises, the submitter pays and sends, and the service enforces the authorisation before anchoring.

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

### 4.4 What CIS-8 is and is not in v1

The CIS-8 External Key Registry binds a Concordium account to external chain keys (Ethereum, Solana, Cosmos). The research verifies it exists on mainnet at `<10081,0>`. v1 does **not** depend on it: agent public keys are carried inside passports and chained to the human account key, which is enough. CIS-8 binding is a documented optional hardening for a production deployment: an agent's public key bound on chain would let a verifier check the key without trusting the passport chain alone. The testnet CIS-8 contract index is not in the research and must be confirmed on Day 2 before any use is planned.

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
- `facts`: for each passport, its anchor transaction status; for each agent, its registry status (active or revoked) and owner account; the revocation set as of a stated timestamp; the human root account keys.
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
{"type": "rootline/revoke/1", "passportFingerprint": "<hex>", "revokedBy": "<account address or token id>", "revokedAt": "<ISO 8601 UTC>", "reason": "<short string>"}
```

Rules:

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
| `verify_authority` | `agent` (token address), `action`, optional `amountCcd` | Runs `verifyChain` end to end: registry lookup, chain walk, anchors, signatures, attenuation, revocations, freshness, action check. | Decision (`ALLOW` or a deny reason code), the human readable reason, and the chain trace. |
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

Every assumption the design makes, with whether the research report verifies it or it is still unproven. Unproven items are Day 2 live checks and are listed again in `BUILD_PLAN.md`.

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
| Testnet identity is a mock identity, no government ID, no KYC, no payment, full attribute set | Verified | Research §1 |
| Protocol Level Locks are NOT live (public testnet mid December 2026, mainnet 27 January 2027), so no protocol enforcement or escrow is possible for this deadline | Verified | Research §0, §4 |
| Testnet PLT exists (EURQ live on testnet); no universal PLT faucet, so v1 charges in test CCD | Verified | Research §1 |
| CIS-8 External Key Registry exists on mainnet at `<10081,0>` and binds a Concordium account to Ethereum, Solana, and Cosmos keys | Verified (mainnet) | Research §1 |
| 660,000+ agent transactions by 28 October 2026, six platforms checking the registry | Verified | Research §1 |
| No shipped Concordium product builds delegation chains, incident layers, or portable mandates; x402 Doctor, Warrant, AgentGate, Agent Commerce, Agent OS, XDC AI, and PhysID occupy the badge check, gating, and commerce lanes | Verified | Research §2 |

### 12.2 Unproven: Day 2 live checks

| Assumption | Why it matters | Day 2 check |
|---|---|---|
| Testnet registry contract `<12802,0>` is reachable from the VM and returns the expected token data | Everything resolves agents through it | Query the contract through the node SDK and the hosted MCP |
| CIS-8004 token id format and encoding on testnet (how ids are assigned, what `agent_by_token_address` expects) | Passport `agent.tokenId` must match the registry exactly | Register one demo agent and read back its token id |
| Testnet CIS-8 contract index | Only needed if key binding is pursued; v1 does not depend on it | Look it up in the registry docs or the testnet dashboard |
| RegisterData transaction format, cost on testnet, and the read back path through the node gRPC API | Anchoring and revocation both depend on it | Send one RegisterData transaction, read it back, confirm finalisation |
| Testnet node gRPC endpoint and `@concordium/node-sdk` v9 testnet configuration | All chain reads go through it | Connect from the VM, read account info and a transaction status |
| Testnet CCD faucet amount and claim path | Demo accounts need funds for anchoring | Claim and confirm the balance |
| Testnet account creation and mock identity flow, and whether a local testnet account can sign without the browser wallet | The demo human signs the root passport locally | Create the throwaway human account and sign a test message with its key |
| Whether an Agent Card URL and hash can be updated after registration | Confirms the passport and card separation is the right call; v1 does not need it | Check the registry docs and dashboard |
| Hosted MCP server reachable from this VM (the VM has proxy quirks) | Registry lookups in the verifier may use it | Call `agent_by_token_address` from the VM |
| `@x402/concordium` facilitator setup on testnet (package exists on npm at 2.33.0, verified 2 December) | Day 6 paid service depends on it | Run the package example against testnet |
| Encode portal late registration works (Checkpoint 1 was 22 November, missed) | Without a project page there is no submission | Isaiah creates the project page immediately; this is a human step, not a code check |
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

Full build status (2026-12-03, one-day run): every component is implemented and integrated. `npx tsc --noEmit` is clean (0 errors). The full test suite is 123 passed, 0 failed across 10 files, including 4 live HTTP tests against testnet (token 0 read, token list, balance/nonce, consensus). The Rogue Subagent Test runs end to end in mock mode with the expected decisions at every step. The dashboard serves its pages and the verifier REST routes are mounted on it (smoke tested: POST /verify-authority returns DENY UNKNOWN_AGENT for an unknown agent). The verifier's revocation call passes the signer through when configured and lets the real client throw a clear error when it is absent, instead of refusing before the client is consulted.

Still blocked (all by the same cause: this VM cannot complete POST/PUT requests to Concordium, and several approval prompts for network probes timed out unanswered):
- No chain write has happened from the VM: no RegisterData round trip, no agent registration, no faucet claim, no account creation. The client code for all of them is complete and type-checked; the live run is one command each once POST works or the work runs from a normal network.
- Faucet path documented (PUT https://wallet-proxy.testnet.concordium.com/v0/testnetGTUDrop/<address>, wallet flow gives 20,000 CCD once per account) but the PUT hangs from the VM.
- Mock identity: the identity request is built and saved (scripts/create-identity-request.ts, state/identity-request.json) with the issuance URL from the wallet proxy metadata, but the id-service form was never submitted (its POST hangs from this VM, and the GET probe approvals timed out). The precise next input is the identity object itself: submit the form at the URL in state/identity-issuance-url.txt in a browser and save the returned identity object JSON to state/identity-object.json; then `npx tsx scripts/register-demo-agents.ts` runs all three stages. Headless signing itself is NOT disproven: the SDK signs locally (buildBasicAccountSigner + signTransaction, and the credential digest is signed with the HdWallet-derived key) and only submission needs the network. The blocker is network + identity issuance, not signing.
- Encode portal late registration: still Isaiah's step, unverified inside the portal.

### 12.2b Live run anchors (2026-12-03 evening)

Verified live from the wallet proxy submission status and CCDScan, not from the VM (the VM still cannot send chain writes):

- Procurement (token 1703) RegisterData anchor is DONE and finalised. Transaction `e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67`, block `e0229410e6825ab171bd3d44b90fe3f9e276688fe947eda307c91356a40812b4`, fee 5.222906 CCD, sender facilitator `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`, payload `{"type":"rootline/passport/1","passportId":"rl_14d9c8dee5a14670","passportFingerprint":"14d9c8dee5a14670136f5fbd2d84fd7141e29465c679e70e3927845b150bff64"}`. CCDScan query format link: https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=e89473bac9a670875e9ffe94ed386d26fba76d77e7633061043c2c38f64a9e67. The `/transactions/<hash>` path 404s; the query format is the working link form.
- Research (1704) and price comparison (1705) anchors are NOT done and cannot be done from this machine. Their full 64 hex fingerprints exist only in the live run browser tab sessionStorage on the phone; they are not recoverable from the repo, the indexer (no MetadataSet events for 1704/1705), or any file. Full record in `docs/anchor-results-20261203.json`, including the two unblock options (read the saved chain from the phone tab, or re issue and link the passports as on chain metadata first so the fingerprints become recoverable).
- Provenance, settled: the anchor was sent by the facilitator account, not by the human root wallet, because the wallet cannot send the registerData transaction type over WalletConnect. Section 3.5 states what the anchor proves (the fingerprint is on chain) and what it does not prove (that the human root sent it). The fingerprint metadata entry and the RegisterData anchor are different proofs; only procurement has both.
- Balances after the anchor fee: facilitator 89.215529 CCD, payer 99 CCD, human 19,536.87 CCD. x402 payment settled, transaction `cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910`.

### 12.3 Where the pasted ROOTLINE proposal goes beyond the research

The proposal arrived as pasted material in the main chat. Checked against the research above:

- **Naming.** The draft calls the project COMMAND in its title and ROOTLINE in the body, tables, and pitch. Settled name is ROOTLINE. This document uses ROOTLINE everywhere.
- **IETF drafts and the Agent Authorization Protocol.** The proposal cites three specifications as evidence the delegation problem is real. None of them are in the research report and none have been verified live here. They do not change the design. They are noted in the README as prior art, alongside UCANs, macaroons, and Biscuit tokens, which the proposal does not mention.
- **CIS-8 as a key binding mechanism.** The research verifies the registry exists and what it binds. The proposal's use of it to bind agent delegation keys is a design choice, not a verified pattern. v1 does not depend on it (§4.4).
- **Hosted MCP.** The proposal's table lists the hosted MCP as the thing that makes authority verification accessible. The hosted MCP is Concordium's registry lookup service. ROOTLINE's verifier MCP is new code that may call it. The two are not the same server. This document keeps them separate.
- **"Automatically invalidates."** The proposal says revoking an ancestor automatically invalidates descendants. Its own risk section corrects this: the verifier must traverse the chain and check. This document states the verifier side rule explicitly and never claims chain level propagation.
- **Demo step 3 reason wording.** The proposal shows the purchase denial with the reason `MAKE_PURCHASE exceeds parent authority`. That wording belongs to the escalation check (`PERMISSION_EXCEEDS_PARENT`), not to the action check on a legitimate read only passport (`ACTION_NOT_PERMITTED`). Section 10 keeps the two checks distinct and the demo shows both.
- **Dates.** The proposal's plan starts 2 December with architecture. Day 1 is this document, written on the evening of 2 December. The dated plan in `BUILD_PLAN.md` runs 3 to 9 December.

## 13. Explicitly not in v1

- Spending amounts beyond the optional `maxSpendCcd` constraint. A full portable spending mandate is a separate product (it was the second ranked idea in the research) and is not rebuilt here.
- Multiple root principals per chain, or chains that merge. One chain, one human root.
- Cross chain agents. The design resolves agents through the Concordium registry only. CIS-8 cross chain key binding is noted as future hardening.
- Zero knowledge attribute proofs as part of authority. Verify and Access is a separate primitive and is not needed for delegation attenuation.
- Protocol level enforcement. Impossible before Protocol Level Locks ship. The verifier is off chain logic, and the submission says so.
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
| `src/graph/simulator.ts` | Authority graph derivation and blast radius simulation. |
| `src/dashboard/server.ts` | Dashboard pages, with the verifier REST routes mounted. |
| `src/demo/rogue-subagent.ts` | The Rogue Subagent Test, scripted end to end. |
| `src/x402/service.ts` | Paid dataset service and facilitator wiring. |
| `scripts/create-identity-request.ts` | Builds the mock identity request and issuance URL. |
| `scripts/register-demo-agents.ts` | Three stages: human account, faucet, demo agent registration. |
| `test/` | Unit tests (engine, verifier, client, graph, dashboard, demo, x402). No chain needed except the four live HTTP read tests. |
