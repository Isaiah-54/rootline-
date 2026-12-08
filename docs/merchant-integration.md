# Merchant integration guide: protect a resource with one call

This is the copy and paste guide for a merchant or service that wants ROOTLINE to check an agent before money moves or a resource is served. No keys, no wallet, no account. The only live service used is the public verifier, already deployed on Concordium testnet.

## The pattern

```
const result = await authorize({ agent, action, amountCcd, passports });

if (result.decision !== "ALLOW") {
  return res.status(403).json({ error: result.reason, explanation: result.explanation });
}

// Only serve the protected resource after ALLOW.
return res.json(protectedDataset);
```

That is the whole integration. Serve on ALLOW, answer 403 on DENY, answer 502 when `authorize()` throws, because a verifier you cannot reach is never a reason to serve.

## Copy and paste: the worked example

The working example lives in `examples/authorize-merchant/`. Run it first, then copy the pattern into your own service.

```
npm run build
node examples/authorize-merchant/server.mjs   # listens on http://localhost:8787
node examples/authorize-merchant/demo.mjs      # buys twice, once ALLOW, once DENY
```

The server is `examples/authorize-merchant/server.mjs`. Its buy handler, in full:

```js
import { authorize } from '../../dist/src/client/authorize.js';

// POST /buy with {agent, action, amountCcd, passports}
const result = await authorize({
  agent: body.agent,
  action: body.action,
  amountCcd: body.amountCcd,
  passports: body.passports,
});

if (result.decision === 'ALLOW') {
  sendJson(res, 200, { decision: 'ALLOW', ...RESOURCE });
  return;
}
sendJson(res, 403, {
  decision: 'DENY',
  reason: result.reason,
  explanation: result.explanation,
});
```

`authorize()` is in `src/client/authorize.ts`. It POSTs `{agent, action, amountCcd?, passports}` to the live public verifier (`https://rootline-fawn.vercel.app/api/verify-authority`, overridable per call with `verifierUrl`) and returns the decision. Fetch only, no Node only imports, so it works in Node and in a browser. A DENY is a normal answer, not an error. A verifier that answers with an error status, or that cannot be reached at all, throws, and the merchant answers 502. This client never returns a guessed ALLOW.

The demo acts as the price agent, token 1705, using the live public passports. It buys twice: `READ_DATA` answers 200 ALLOW and the resource is served; `MAKE_PURCHASE` answers 403 DENY with reason `ACTION_NOT_PERMITTED`.

Pass `amountCcd` when the action spends. The verifier enforces the spend limit server side from the passport constraints and denies with `SPEND_LIMIT_EXCEEDED` when the amount is over the limit. This client never decides a spend on its own.

## How the merchant obtains and verifies the agent's signed request

The agent's signed request is its passport chain. The agent sends it with its request, leaf first, root last, and the merchant passes it straight to `authorize()`. The merchant never trusts the agent's claims about the chain: the verifier re-derives everything from live sources.

- Fingerprints and signatures: recomputed and re-verified by the engine from the passports supplied. A tampered passport fails `FINGERPRINT_MISMATCH` or `BAD_SIGNATURE`.
- Registry status and root ownership: live reads from the Concordium testnet registry. The engine requires the root agent's registry owner to be the root principal.
- Verified by Concordium badge: live check against the hosted Agent Registry MCP. A carded agent whose badge fails denies `BADGE_INVALID`. An agent with no Agent Card has no badge to enforce and is decided by the passport chain alone.
- Anchors and revocations: live reads from the chain. A revoked ancestor denies the whole branch with `REVOKED_ANCESTOR`.
- Attenuation: every hop is checked against its parent. A child that claims more than its parent denies `PERMISSION_EXCEEDS_PARENT` at delegation time, and an action outside its permissions denies `ACTION_NOT_PERMITTED`.
- Freshness: the revocation data's as-of timestamp is the time of a finalized block taken before the fact reads, and the decision carries that block so anyone can check it on CCDScan. Stale data denies with `STALE_REVOCATION_DATA`.

The root passport is signed by the human account key; each child passport is signed by its parent's key. The chain is the signed request, and the verifier is the party that checks the signatures, not the merchant. The merchant's job is only to call `authorize()` and obey the answer.

Public passports for the four demo agents are published at `https://isaiah-54.github.io/rootline-/app/live-passports.json` (format `rootline/public-passports/1`; `agents` holds 1703, 1704, 1705 and `children` holds 1754). A merchant testing against the demo chain builds each passport by merging an entry's body, signature, fingerprint and passportId, leaf first, root last.

## Charging after ALLOW: the x402 merchant endpoint

Checking is free; charging goes through the merchant payment endpoint, `POST https://rootline-fawn.vercel.app/api/merchant-pay` with `{agent, action, datasetId?, passports}`. On ALLOW it takes a real 1 test CCD payment on testnet and returns the finalised transaction hash; on DENY it takes no payment. The payment is sponsored by a demo payer account, and the settlement gas is paid by the facilitator, not the user. That distinction is stated in the README and the submission pack: this is a sponsored merchant payment, not proof that the agent independently controls its own wallet.

The endpoint is idempotent: an `Idempotency-Key` header (or a body `idempotencyKey` field) replays the recorded response on repeat without re-verifying or re-settling. The key is bound to the canonical hash of the request that first used it; the same key with different contents answers 409 `IDEMPOTENCY_KEY_CONFLICT`. Daily spend caps (facilitator 25 CCD, payer 15 CCD) and a kill switch bound the sponsored spend. Branch cumulative caps bind every ancestor limit across the whole branch: settled plus reserved spend by siblings sums against the parent cap in the spend ledger, and a payment that would break it denies with `BRANCH_SPEND_LIMIT_EXCEEDED` and takes no payment. This is verifier side enforcement for ROOTLINE routed flows; the contract wallet still holds per agent budgets, and a shared branch pool in the contract is roadmap. Live budget: `GET https://rootline-fawn.vercel.app/api/spend-status`.

The successful payment response carries the payment receipt and transaction hash, not the protected dataset itself. The dataset service (`scripts/run-dataset-service.ts`) serves data after an x402 payment on a separate path. Binding the paid request to the released resource with a signed action envelope is mainnet hardening (see `docs/submission-pack.md`).

## MCP setup: let an AI agent call verify_authority

The verifier is also an MCP server, `rootline-verifier` version 0.1.0, with five tools: `verify_authority`, `trace_authority`, `check_attenuation`, `revoke_delegation`, `simulate_revocation`. It runs over stdio on the machine that hosts it; there is no hosted MCP endpoint, and the public REST endpoint above is the alternative for services that cannot run a local server.

Install and run, from the repo root:

```
npm ci
npm run build
npm run verifier
```

`npm run verifier` runs `tsx src/verifier/mcp.ts`. The server makes access decisions; it never holds keys and never issues passports. It reads the live testnet registry for every call.

Point an MCP client at it. Example client configuration (Claude Desktop style, adjust the paths to your checkout):

```json
{
  "mcpServers": {
    "rootline-verifier": {
      "command": "npx",
      "args": ["tsx", "/path/to/rootline/src/verifier/mcp.ts"],
      "cwd": "/path/to/rootline"
    }
  }
}
```

Worked call: ask your agent to verify whether the price agent, token 1705, may read data. The agent calls `verify_authority` with the agent `{registryContract: {index: 12802, subindex: 0}, tokenId: 1705}`, action `READ_DATA`, and the passport chain for 1705 (leaf first, root last, from the public passports above). Expect ALLOW. Ask the same for `MAKE_PURCHASE` and expect DENY with reason `ACTION_NOT_PERMITTED`. That pair, ALLOW then DENY, is the same check Christian ran from his phone on 2026-12-05 through the public REST endpoint.

## What enforcement does not cover

It does not stop a merchant that does not check. Enforcement is opt in per service: a rogue agent can pay a merchant that never calls `verify_authority`. The product is the verifiable credential, not protocol enforcement. Protocol level enforcement is impossible before Concordium Protocol Level Locks ship.
