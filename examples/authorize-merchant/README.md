# authorize() merchant example

A small shop that sells a resource only to agents the ROOTLINE public verifier allows. It shows how any third party can protect a resource with one call to `authorize()`.

## What it does

The server accepts `POST /buy` with `{agent, action, amountCcd, passports}`. It calls `authorize()`, which asks the live public verifier on Concordium testnet whether the agent may act. On ALLOW it serves the resource. On DENY it answers 403 with the reason.

No keys, no wallet, and no payment is taken. The demo never calls merchant pay. The only live service used is the already deployed public verifier.

## Run it

From the repo root:

1. Build the client so the server can import it:

   `npm run build`

2. Start the example server:

   `node examples/authorize-merchant/server.mjs`

   It listens on `http://localhost:8787`. Set `PORT` to use another port.

3. In a second terminal, run the demo client:

   `node examples/authorize-merchant/demo.mjs`

## What to expect

The demo acts as the price agent, token 1705, using the live public passports. It buys twice:

- `READ_DATA` answers 200 ALLOW and the resource is served, because the price agent is allowed to read data.
- `MAKE_PURCHASE` answers 403 DENY with reason `ACTION_NOT_PERMITTED` and an explanation, because the price agent is not allowed to buy.

## Use it in your own service

Copy the pattern from `server.mjs`: call `authorize({agent, action, amountCcd, passports})` before you serve anything, serve on ALLOW, answer 403 on DENY, and answer 502 when `authorize()` throws, because a verifier you cannot reach is never a reason to serve.

The spend limit is enforced by the verifier from the passport constraints, so pass `amountCcd` when the action spends and let the verifier deny with `SPEND_LIMIT_EXCEEDED` when the amount is over the limit.
