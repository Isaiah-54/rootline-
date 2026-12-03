# x402 facilitator — status and remaining steps

Last updated: 2026-12-03 ~19:30 WAT (facilitator + payer accounts DEPLOYED
and VERIFIED on chain; funding is the only remaining step before a live
payment test).

## What the facilitator is

The ROOTLINE paid dataset service (`src/x402/service.ts`) is an x402 merchant.
It issues HTTP 402 Payment Required for 1 test CCD per dataset, and settles
payments through a builder-run facilitator (`@x402/concordium`, exact scheme,
V1 sponsored transactions):

1. A client requests a dataset; the merchant checks authority first.
2. On ALLOW the merchant returns 402 with `PaymentRequirements`
   (scheme `exact`, network `ccd:4221332d34e1694168c2a0c0b3fd0f27` = testnet,
   amount `1000000` microCCD = 1 CCD, `payTo` = the payee account).
3. The client builds a V1 sponsored transfer (sender pays 1 CCD to the
   payee, sponsor = facilitator address), signs as sender, and sends the
   partially-signed payload back in the `x-payment` header.
4. The facilitator verifies the payload against 9 rules, adds its sponsor
   signature (paying the gas), submits via native gRPC, waits for
   finalisation (~10s), and the merchant serves the dataset.

The client never broadcasts; the facilitator handles submission. The
facilitator pays gas (a fraction of a CCD per settlement); the sender pays
the 1 CCD price to the payee.

## What is done (2026-12-03)

- **Facilitator keypair generated** (local only, no chain write):
  `demo-accounts/facilitator-key.json` (chmod 600, gitignored).
  Ed25519, tweetnacl. Public key hex:
  `65c7a9b7a6aaefbb52fd4551fbbef59c783b364ed484c99d2efb08b99eed3cf1`.
  The private key is in that file only. Never print it, never commit it.
- **Merchant + runner**: `src/x402/service.ts` (built, tested 139/139) and
  `scripts/run-dataset-service.ts`. The runner loads the facilitator key
  from the secure file, checks whether the facilitator account exists on
  chain (native gRPC `getAccountInfo`), and only configures the facilitator
  when it does. Until then it starts the merchant with
  `facilitatorConfigured: false` (402s are issued, no payment settles).
- **Payee**: `DATASET_PAY_TO` defaults to the funded human wallet account
  `2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8` (20,000 test CCD).
  It exists on chain and can receive the 1 test CCD. No key needed on the
  server for the payee.
- **Native gRPC works from this VM** (verified 2026-12-03):
  `ConcordiumGRPCNodeClient` to `grpc.testnet.concordium.com:20000` with TLS
  returned consensus status. So the facilitator's submit / finalisation path
  (native gRPC, not HTTP POST) is NOT blocked by the VM egress issue that
  kills grpc-web POSTs, the faucet PUT and the MCP POST. Chain reads (GET)
  also work. Only HTTP POST/PUT to Concordium hosts hang.
- **Service runs**: `npx tsx scripts/run-dataset-service.ts` (default port
  3109). `POST /dataset/request` returns 402 (1 test CCD) or 403;
  `GET /dataset/:id` without a payment returns 402.

## FACILITATOR + PAYER ACCOUNTS — DEPLOYED AND VERIFIED (2026-12-03 ~19:26–19:30 WAT)

Path B (identity object + credential deployment from this VM) is DONE.
Path A (second account in the wallet app) was abandoned: the wallet app
screen goes blank when creating a second account (tried twice).

Identity: the FIRST identity request (identityIndex 0, idCredPub
`a79ed8e9…`) was already submitted to the id-service during its
2026-12-03 ~11:45–12:00 flap, so the id-service rejects it as
"Duplicate idCredPub". A fresh identity request was built from the same
seed with identityIndex 1 (idCredPub `8963c828…`); the mock-IDP form was
submitted with curl (id-verifier POST works from this VM) and the identity
object was saved to `state/identity-object.json` (mock identity "Mira
Lindholm", DK, valid to 203612, maxAccounts 200). Old request backed up
in `state/backup/`.

Credentials were built with `createCredentialPayloadNoSeed` so each
account's key is the role's own keypair (not a seed-derived key), and
deployed via NATIVE gRPC (`ConcordiumGRPCNodeClient.
sendCredentialDeploymentTransaction` with the serialized payload). Script:
`scripts/deploy-facilitator-credential.ts` (`--role facilitator|payer`).
Both deployments finalised and were verified on chain with
`getBlockItemStatus` + `getAccountInfo`.

- **Facilitator account (REAL, verified):**
  `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`
  credId `821d052f8987c578b9d5cfc4e1b7743a85fcaf8dfe51c392244fa1c02f84aaffeb44cb4529f213cc7d0c49a630880228`,
  credential 0 under identityIndex 1, deployment tx
  `3e8ff48aa9a939d7d3385eb438d4ffd225a0ed1880fae6adb1e0352eb88faf73`
  (finalized, accountCreation, energy 54100),
  https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dtransaction=3e8ff48aa9a939d7d3385eb438d4ffd225a0ed1880fae6adb1e0352eb88faf73
  Record: `demo-accounts/facilitator-account.json` (no secrets).
  On-chain credential key IS the facilitator public key (verified in
  the account info). Balance: **0 CCD — UNFUNDED**.
- **Payer account (REAL, verified):**
  `31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j`
  credential 1 under identityIndex 1, keypair in
  `demo-accounts/payer-key.json` (chmod 600, gitignored), deployment tx
  `8db36c797954734ed1ec2387dd9d058f795066fa53591c88836d2e7d6406da7b`
  (finalized), record `demo-accounts/payer-account.json` (no secrets).
  Balance: **0 CCD — UNFUNDED**.
- **Runner updated**: `scripts/run-dataset-service.ts` now reads the
  deployed address from `demo-accounts/facilitator-account.json`
  (the provisional `getAccountAddress(publicKey)` address is NOT real
  and must never be funded) and logs `facilitatorConfigured: true`
  with a 0-balance warning. Verified 2026-12-03 ~19:30: service
  restarted, 402 now carries `facilitatorConfigured: true` and
  `extra.feePayer` = the real facilitator address.
- **V2 client gotcha (fixed)**: `getAccountInfo` needs a typed
  `AccountAddress.fromJSON(address)`, not a bare string (a bare string
  throws "Unsupported account identifier" and the runner's catch then
  wrongly reports the account as missing). Same for
  `getBlockItemStatus`, which needs `TransactionHash.fromJSON(hash)`.
  Balance is `accountAmount.microCcdAmount` (a `CcdAmount`), not
  `accountBalance.total`.

## LIVE PAYMENT VERIFIED — END TO END ON TESTNET (2026-12-03 ~20:40 WAT)

Isaiah funded both accounts with 100 test CCD each (more than the 10 + 5
asked). Balances verified on chain before the test: facilitator 100 CCD,
payer 100 CCD.

End-to-end test (`scripts/test-x402-live-payment.ts`, run 2026-12-03
~20:40 WAT, using the project's own client
`@x402/concordium/exact/client` and the dataset service):
- POST /dataset/request -> 402, facilitatorConfigured: true,
  feePayer = facilitator address, 1 CCD to the human wallet.
- Payer signed the sponsored transfer (nonce 1, 1,000,000 microCCD to
  the human wallet); facilitator verified and settled.
- GET /dataset/price-history with the x-payment header -> **200, paid:
  true**.
- **Settlement tx `cf07bc909ac62f596de48520cde6375d0d6cd905e582af8ee4fc7f4ef9555910`
  — FINALIZED on chain** (verified twice via native gRPC
  getBlockItemStatus): block
  `7abafa65094ec27030898e6da2cc24551430c5d3b17cd8f0fa44da98c6a59ba9`,
  sender payer `31DVK95f…`, sponsor facilitator `3QvppykZ…` (sponsor
  gas cost 5,561,565 microCCD ≈ 5.56 CCD), transfer 1,000,000 microCCD
  to payee `2wp16xFF…`.
- Post-payment balances: payer 99 CCD, facilitator 94.438435 CCD,
  human wallet 19,536.873596 CCD (+1 received). **x402 is live end to
  end on testnet.**

Two bugs found and fixed during the test (both in the wiring, not the
x402 library):
1. **Runner key format** (`scripts/run-dataset-service.ts`): the key
   file stores the tweetnacl 64-byte secret key (128 hex chars), but
   the Concordium SDK's `buildBasicAccountSigner` (noble ed25519)
   accepts only the 32-byte seed (64 hex chars) — the full key fails
   at signing with "Uint8Array expected". The runner now passes
   `privateKey.slice(0, 64)`. The test client uses the seed likewise.
2. **PaymentPayload shape** (`scripts/test-x402-live-payment.ts`):
   the client returns only `{x402Version, payload}`; the full
   `PaymentPayload` must also carry `accepted: requirements`, or the
   facilitator's verify fails reading `payload.accepted.scheme`.
   The test now sends `{x402Version, accepted: requirements, payload}`.

Note: the dataset service is a plain Node process and does NOT survive
a VM restart — the VM restarted after the test and the service is
currently down. Restart it with `npx tsx scripts/run-dataset-service.ts`.
At ~5.56 CCD sponsor gas per settlement, the facilitator's ~94.4 CCD
covers roughly 17 more settlements at this rate.

## Remaining step: FUNDING (Isaiah) — DONE 2026-12-03 ~20:36 WAT

Both accounts exist but hold 0 CCD. From the human wallet account
`2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8` (20,000 test CCD),
send:

1. **10 test CCD** to the facilitator
   `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2`
   (gas for sponsoring settlements; far more than the demo needs).
2. **5 test CCD** to the payer
   `31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j`
   (1 CCD pays for the dataset, the rest covers the payer's gas).

Do NOT fund the provisional address
`3wKKisA34AxwgQrSwaboPDnvHPbGX1wzc1Szh8QnZGb4nNmA49` — it is not a
real account.

After funding, restart the dataset service
(`npx tsx scripts/run-dataset-service.ts`); it will log
`facilitatorConfigured: true` with a funded balance. Then run the
end-to-end x402 payment test (client builds the sponsored transfer as
the payer, facilitator verifies + settles, confirm the tx hash on
CCDScan testnet). Do not claim settlement until the hash is verified
on chain.

## Blockers (resolved)

### 1. ~~The facilitator account does not exist on chain~~ — RESOLVED 2026-12-03 ~19:26 WAT

~~A Concordium account is NOT created by generating a keypair...~~ The
account now exists (see above). The remaining blocker is funding only.

### 2. ~~The payer account (for the end-to-end test)~~ — RESOLVED 2026-12-03 ~19:30 WAT

~~The x402 sender must also be a real on-chain account with ≥1 CCD...~~
The payer account now exists (see above). It needs funding (5 CCD)
before the live payment test.

Shortcut for testing only: the facilitator account itself can act as the
payer if it is funded (sender = sponsor = facilitator account). Whether
the x402 verify rules accept sender == sponsor is unverified — do not
rely on it for the demo; use a separate payer account.

## Running the service

```sh
cd ~/workspace/rootline
npx tsx scripts/run-dataset-service.ts [--port 3109]
```

- If the facilitator account does not exist yet, the runner logs the
  blocker and starts with `facilitatorConfigured: false`.
- Once the account exists and is funded, the runner configures the
  facilitator automatically from the secure key file and logs
  `facilitatorConfigured: true`.

Smoke test (no payment):

```sh
curl -s -X POST localhost:3109/dataset/request \
  -H 'Content-Type: application/json' \
  -d '{"agent":{"registryContract":{"index":12802,"subindex":0},"tokenId":"1703"},"action":"READ_DATA","datasetId":"price-history"}'
# expect HTTP 402, facilitatorConfigured true/false, accepts[0].amount 1000000
curl -s localhost:3109/dataset/price-history
# expect HTTP 402 (no payment header)
```

## Staying online

The service is a plain Node process. It does NOT survive a VM restart or
a VM replacement, and neither does the systemd unit in
`scripts/rootline-x402.service` (the unit lives on this VM only). For a
live facilitator that stays up, deploy the service to a hosted platform
(Vercel / Railway / Fly.io / a VPS) with `CCD_FACILITATOR_PRIVATE_KEY`
in that platform's secret store and `DATASET_PAY_TO` set to the human
wallet account. Until then, restart it with the command above after
each VM restart.

## Env vars (summary)

| Var | Meaning | Current value |
|---|---|---|
| `DATASET_PAY_TO` | Payee for the 1 test CCD | Human wallet `2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8` |
| `CCD_FACILITATOR_ADDRESS` | Facilitator (sponsor) account | `3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2` (deployed credential; the runner reads it from `demo-accounts/facilitator-account.json`) |
| `CCD_FACILITATOR_PRIVATE_KEY` | Facilitator signing key (hex) | Loaded from `demo-accounts/facilitator-key.json` by the runner; never committed |
| `CCD_PAYER_ADDRESS` | Payer (x402 sender) account | `31DVK95f9b2rs8j6hp88vkTuuNoQYU6nBpAeDqkV89BxJbFK6j` (credential 1; key in `demo-accounts/payer-key.json`) |
| `PORT` | Dataset service listen port | 3109 |
