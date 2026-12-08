# A2A layer

A2A is how agents find each other and send tasks. ROOTLINE is how you
know whether to trust the agent that found you. This layer adds the
discovery and task surface; the authority check underneath is the
same verifier that guards the merchant and dataset flows. There is
no second verifier.

## Discovery

Agent Cards, A2A format, one per live agent:

- Service card: https://rootline-fawn.vercel.app/.well-known/agent-card.json
- Procurement 1703: https://rootline-fawn.vercel.app/app/a2a/1703.json
- Research 1704: https://rootline-fawn.vercel.app/app/a2a/1704.json
- Price comparison 1705: https://rootline-fawn.vercel.app/app/a2a/1705.json
- Research child 1754: https://rootline-fawn.vercel.app/app/a2a/1754.json

Each card lists the skills the passport permits, the JSON-RPC
endpoint, and two extensions: the Verified by Concordium badge
address with its badge check URL, and the ROOTLINE passport
fingerprint, registry token, permitted and prohibited actions,
delegation depth and spend cap. A caller can check identity before
it sends a task.

The registry cards under agent-cards/ are separate files. Their
SHA-256 is recorded on chain as metadata_hash, so they are never
edited for A2A. The A2A cards are generated from src/a2a/cards.ts
into app/a2a/, and a test asserts the hosted JSON matches the code.

## Sending a task

POST https://rootline-fawn.vercel.app/a2a with JSON-RPC 2.0.
Method SendMessage, or its v0.3 alias message/send. The message
carries a data part with the caller authority claim:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "SendMessage",
  "params": {
    "message": {
      "messageId": "example-1",
      "role": "user",
      "parts": [
        { "kind": "text", "text": "Read the dataset summary." },
        {
          "kind": "data",
          "data": {
            "agent": { "registryContract": { "index": 12802, "subindex": 0 }, "tokenId": "a706000000000000" },
            "action": "READ_DATA",
            "passports": ["leaf passport first, root passport last"]
          }
        }
      ]
    }
  }
}
```

Public passports for the demo agents are at
https://rootline-fawn.vercel.app/app/live-passports.json. Each entry
becomes a passport as {...body, passportId, signature, fingerprint}.

What happens next, in order:

1. The endpoint verifies the passport chain against the live
   registry: signatures and fingerprints recomputed, registry status
   and root ownership read live, badge checked live, anchors and
   revocations read live, freshness from a finalized block.
2. ALLOW: the task completes. The artifact carries the decision,
   the chain trace with depth and permitted actions per hop, and
   the revocation snapshot, so the caller can check the freshness
   claim on chain.
3. DENY: the task is rejected with the reason code. No result, no
   payment. A purchase task sent as token 1705, which was never
   granted MAKE_PURCHASE, returns rejected with
   ACTION_NOT_PERMITTED.
4. Registry unreachable: the task fails closed with
   REGISTRY_UNAVAILABLE. Never a guessed decision.

Tasks are synchronous and terminal on return. GetTask and tasks/get
return a task completed by the same instance; an unknown id answers
task not found, and the caller sends the task again to re-verify.

Copy paste client, from a clone after npm install:

```bash
npx tsx scripts/a2a-task.ts
```

It fetches the public passports, sends an authorised READ_DATA task
as procurement 1703, a delegation task as research 1704, and a
purchase task as price agent 1705, and prints the three task states:
completed, completed, rejected.

## Delegation over A2A

The research child 1754 was delegated live from procurement 1703 on
4 Dec 2026. Its passport sits at depth 1 with maxDepth 2 against the
parent maxDepth 3: same permitted actions, less remaining depth, and
revoking the parent invalidates the child at the next verification.
Research 1704 shows action attenuation as well: it holds every
procurement action except MAKE_PURCHASE. An A2A task carrying either
chain completes only while every ancestor stands.

## Revoked agent over A2A

A task whose ancestor was revoked is rejected with
REVOKED_ANCESTOR, the same denial the verifier and the contract
wallet already prove live: the 5 Dec disposable branch (parent token
1780 revoked, children 1781 and 1782 went from ALLOW to DENY) and
the 7 Dec revocation against spending flow. The A2A surface carries
that denial unchanged because it calls the same verifier. This is
proven in tests with a revocation snapshot fixture
(test/a2a.test.ts); no live agent was revoked to demonstrate it, and
the four live demo agents remain active. A live revoked A2A run
would need a fresh disposable branch, which is a judging week risk
with no new information: the denial path is identical.

## Deployment shape

Vercel Hobby allows 12 serverless functions and ROOTLINE already
uses 12. The A2A endpoint is folded into api/verify-authority.ts:
vercel.json rewrites POST /a2a to that handler, and JSON-RPC bodies
are dispatched by shape. The function count stays at 12 and no
proven flow changes handler. Agent Cards are static files.

## Honest boundary

Testnet pilot. A2A here is the discovery and task layer with
authority checked before acceptance; it is not a general agent
runtime, tasks are synchronous, there is no streaming or push
notification, and the completed artifact is the verifier decision
rather than open ended agent work. Enforcement binds flows that ask
ROOTLINE, as everywhere else in this project. Mainnet hardening
adds signed Agent Cards, durable task storage, streaming, and
mandatory badges for every hop.
