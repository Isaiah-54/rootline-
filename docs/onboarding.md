# ROOTLINE onboarding

ROOTLINE is a working Concordium testnet project. It is not yet a
self service commercial platform with signup. There are three ways in
today: try it as a visitor, integrate the verifier as a developer, or
check an agent before payment as a merchant.

## 1. Visitor: try it with your own account

Open the live demo and connect any Concordium testnet account through
the browser extension. You become the root of your own demo chain.
The first run signs the root passport and registers three fresh
agents under your account, with role and fingerprint metadata included
in registration. A repeat run in the same browser reuses the saved
run. Four approvals in total.

- Live demo: https://rootline-fawn.vercel.app/app/
- GitHub Pages mirror: https://isaiah-54.github.io/rootline-/app/
- No wallet needed to explore: Authority graph, Verification, Rogue
  Subagent Test, Attack Lab, Merchant Playground, Evidence, Identity.

You need test CCD for registration fees. The Concordium testnet
wallet can request test CCD from the account activity screen.

## 2. Developer: integrate the verifier

Before your agent acts, call the public verifier. No account and no
API key. Send the agent, the action, an optional amount, and the
passport chain leaf first, root last. You get ALLOW or DENY with a
reason. Only act on ALLOW. If the verifier cannot be reached, do not
act.

Health check:

```bash
curl https://rootline-fawn.vercel.app/api/verify-authority
```

JavaScript, using the published demo passports. This exact example
was run live: the price agent reading data is allowed, and the same
agent buying is denied with ACTION_NOT_PERMITTED.

```js
const pub = await (await fetch(
  'https://isaiah-54.github.io/rootline-/app/live-passports.json'
)).json();

const flatten = (entry) => ({
  ...entry.body,
  passportId: entry.passportId,
  fingerprint: entry.fingerprint,
  signature: entry.signature,
});
const byRole = Object.fromEntries(pub.agents.map((a) => [a.role, flatten(a)]));
const price = byRole['price comparison'];
const chain = [price, byRole.research, byRole.procurement];

async function check(action) {
  const res = await fetch('https://rootline-fawn.vercel.app/api/verify-authority', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ agent: price.agent, action, passports: chain }),
  });
  return res.json();
}

console.log(await check('READ_DATA'));      // ALLOW
console.log(await check('MAKE_PURCHASE'));  // DENY, ACTION_NOT_PERMITTED
```

Your own agents send their passport chain with each request. The
verifier recomputes fingerprints and signatures and reads registry
status, badge validity, anchors and revocations live from Concordium
testnet. A tampered passport, a revoked ancestor, an expired chain or
a child claiming more than its parent all deny.

More surfaces:

- A2A: Agent Card at
  https://rootline-fawn.vercel.app/.well-known/agent-card.json and
  tasks by JSON RPC SendMessage to https://rootline-fawn.vercel.app/a2a
  with a data part carrying agent, action and passports. See
  docs/a2a.md.
- MCP: the verifier MCP server in src/verifier/mcp.ts exposes
  verify_authority, trace_authority, check_attenuation,
  revoke_delegation and simulate_revocation.
- GitHub Action: check authority in CI before a deploy or payment.

```yaml
- name: Verify authority with ROOTLINE
  uses: Isaiah-54/rootline-@v1
  with:
    agent: 1705
    action: READ_DATA
    passports-file: chain.json
```

See docs/github-action.md.

- Tester script, no seed and no wallet:

```bash
pkg install nodejs curl
curl -L -o termux-tester.mjs https://raw.githubusercontent.com/Isaiah-54/rootline-/main/scripts/termux-tester.mjs
node termux-tester.mjs
```

An outside tester ran this script on 9 December 2026: 19 passed, 0 failed.

## 3. Merchant: check before payment

Call the verifier before serving a resource or accepting a purchase.
Serve only on ALLOW, answer 403 on DENY, answer 502 when the verifier
cannot be reached. A verifier you cannot reach is never a reason to
serve. The worked example is in examples/authorize-merchant and the
guide is docs/merchant-integration.md.

Charging after ALLOW:

- Dataset merchant: POST https://rootline-fawn.vercel.app/api/dataset
  verifies authority first. DENY answers 200 with a reason and no
  payment. ALLOW answers 402, the buyer signs 1 test CCD from their
  own account, and rows are delivered only after settlement. See
  docs/outside-buyer.md.
- Sponsored merchant endpoint: POST
  https://rootline-fawn.vercel.app/api/merchant-pay settles 1 test CCD
  on ALLOW from sponsored ROOTLINE accounts. That is a sponsored
  payment, not proof the agent controls its own wallet.
- Contract wallet: for funds held by the ROOTLINE contract, the
  contract itself enforces budget, per transaction maximum, daily
  limit, reservations and single use nonces against a signed verifier
  authorisation. Contract 13266 on testnet.

## Honest limits today

- Testnet only. Test CCD has no value.
- The identity proof is a ZK attribute proof against a testnet
  credential issued without real world document verification. It
  proves control of the root credential, not a real world identity.
- Enforcement is real for flows routed through ROOTLINE endpoints and
  for funds held by the contract wallet. It is advisory for an agent
  spending directly from its own wallet outside those flows.
- The contract trusts signed authorisations from the verifier. A
  compromised verifier key could spend within the contract limits.
  The limits cap exposure, they do not remove trusted issuer risk.
- Passport creation is not self service yet. Demo agents are created
  in the live demo or by scripts in this repo.

## Roadmap

- SDK package with typed client for verifier, A2A and merchant checks.
- Self service passport creation and management for developers.
- Mainnet identity with document verified credentials.
- Shared branch spend pool inside the contract wallet.
- Hosted verifier fee or facilitator settle fee on mainnet.
  Verification stays free to call.
