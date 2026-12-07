# Outside buyer: pay for a dataset as an external buyer

Status: endpoint built 7 Dec 2026 and the first outside purchase settled
the same day. Christian created his own testnet account
(4erncWQ74A7F7zobsJoD4FEDGLtRvHSjGoKJs3iJ1yyjfgfKu6, no KYC, seed local only), ran the flow below from his own
machine, paid 1 test CCD, and received the dataset after settlement.
Transaction fede902769f678d1c6e92263020e9d72844b1277699431986f797e4118cfa361, finalised, facilitator sponsored gas.

`POST https://rootline-fawn.vercel.app/api/dataset` is the hosted
dataset merchant. Unlike `/api/merchant-pay` (which settles from
ROOTLINE's own sponsored payer account and returns a receipt), here
the buyer pays from their own Concordium testnet account and the
dataset is delivered only after the payment settles.

## What you need

- A Concordium testnet account holding at least 1 test CCD. The
  payment is 1 CCD; settlement gas is sponsored by the ROOTLINE
  facilitator, so no extra CCD is needed. Faucet:
  https://faucet.testnet.concordium.com/
- Your account address and its 32-byte seed as 64 hex characters.
  The seed is used only to sign locally in the script below. Never
  paste it into chat, an issue, or a commit.
- A clone of this repo with `npm install` done (Node 20+).

## No account yet? No KYC on testnet

Testnet identities are issued without document verification: no KYC,
no passport, no selfie. One command creates your account, claims the
20,000 test CCD faucet drop, and prints the exact buyer command:

```bash
npx tsx scripts/create-testnet-account.ts
```

It generates your seeds locally into `buyer-account-seed.json`
(chmod 600), submits plain test attributes to the mock testnet
identity provider, and never prints the seed. Keep that file private:
never paste it into chat, an issue, or a commit. Then run the buyer
command it prints, which reads the seed from the file.

## Run it

```bash
BUYER_ADDRESS=<your testnet account address> \
BUYER_SEED=<64 hex characters> \
npx tsx scripts/outside-buyer-buy.ts
```

Optional: `DATASET_ID=market-overview` (default `price-history`).

## What happens, step by step

1. The script fetches the public passport chain for the demo
   procurement agent (token 1703, permitted `MAKE_PURCHASE`) from
   `https://rootline-fawn.vercel.app/app/live-passports.json`.
2. It POSTs `/api/dataset` with `{agent, action: "MAKE_PURCHASE",
   datasetId, passports}` and no payment. The endpoint verifies the
   authority chain against the live registry at the 1 CCD price.
   - Authority denied: HTTP 200 `{decision: "DENY", reason,
     explanation}`. No 402, no payment, no dataset. Try token 1705
     with `MAKE_PURCHASE` to see `ACTION_NOT_PERMITTED`.
   - Authority allowed: HTTP 402 with x402 v2 payment requirements
     (`accepts[0]`: exact scheme, Concordium testnet, 1000000
     microCCD, payTo the dataset account). No dataset rows yet.
3. The script signs the payment from your account and repeats the
   POST with the signed payload in the `x-payment` header (base64url
   JSON) and the same `Idempotency-Key`.
4. The endpoint re-verifies authority, reserves 1 CCD against the
   agent's spend ledger, checks the facilitator daily cap, then the
   facilitator verifies and settles your payment, waiting for
   finalisation. Only then does it answer HTTP 200:

```json
{
  "decision": "ALLOW",
  "paid": true,
  "txHash": "<finalised transaction hash>",
  "payer": "<your account address>",
  "payTo": "<dataset account>",
  "amountCcd": 1,
  "datasetId": "price-history",
  "dataset": { "id": "price-history", "title": "Price history", "rows": [ "..." ] }
}
```

Pay per access: each served response follows a fresh settlement. A
settled payload cannot be re-presented to unlock the dataset again,
and one buyer's payment never serves another buyer. Repeating the
same request with the same idempotency key replays the paid response
verbatim without settling twice.

## Failure answers (all fail closed, nothing served)

- `400 INVALID_INPUT` / `DATASET_NOT_FOUND`: malformed body or dataset.
- `409 IDEMPOTENCY_KEY_CONFLICT`: key reused for a different request.
- `429 SPEND_CAP_REACHED`: facilitator daily cap; try tomorrow.
- `502 REGISTRY_UNAVAILABLE` / `LEDGER_UNAVAILABLE` / `PAYMENT_FAILED`:
  a dependency failed; no payment marked paid, dataset not served.
- `503 MERCHANT_DISABLED` / `MERCHANT_NOT_CONFIGURED` /
  `LEDGER_NOT_CONFIGURED`: operator switch or missing config.

## After you run it

Send back the `txHash` and `payer` from the paid response. That is
the first outside purchase evidence: authority verified, buyer paid
from their own account, dataset delivered after settlement.
