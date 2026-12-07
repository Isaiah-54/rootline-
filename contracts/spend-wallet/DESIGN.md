# ROOTLINE contract wallet — design

**Decision (Isaiah, 2026-12-05 ~22:18 WAT, pasted ChatGPT suggestion): build
the CONTRACT WALLET, not the guarded signing path.** Native CCD only.
Defer multi-token support.

## What it is

A Concordium smart contract (`contracts/spend-wallet/`, Rust,
concordium-std) that HOLDS the funds and enforces the spending rules
ON-CHAIN. The agent never holds the money. The contract is the wallet.

- Owner-defined per-agent budget: total budget, per-transaction maximum,
  daily limit.
- Spent and remaining are contract state, verifiable on-chain.
- Atomic reservations live INSIDE the contract (`reserve` / `settle` /
  `expire` / `release`). A contract state update is atomic per
  transaction, so two simultaneous requests cannot both spend the same
  remaining budget.

## The two layers (honest boundary)

The contract CANNOT read the ROOTLINE passport chain or the RegisterData
revocation record itself. So authority and money are split across two
layers, connected by a signed authorisation:

1. **Off-chain verifier (ROOTLINE, existing engine).** Before any spend,
   the verifier checks the agent's passport chain: delegation,
   attenuation, badge, and CURRENT revocation information (finalized-block
   snapshot freshness rule). If the chain allows, the verifier SIGNS an
   authorisation. If the agent is revoked, the verifier refuses to sign.
   A revocation landing between issuance and execution is bounded by the
   authorisation's short expiry (minutes), and by the contract's own
   on-chain revoked flag, which the owner sets and which blocks settlement
   even for an already-signed authorisation.
2. **On-chain contract.** The contract verifies the verifier's Ed25519
   signature, then enforces its OWN spending limits independently. The
   verifier can NEVER override the budget: an authorisation above the
   remaining budget, above the per-transaction maximum, or above the daily
   limit is rejected by the contract. The signature proves the verifier
   approved the request, not that the chain is independently valid.

**Residual trust, stated plainly:** a compromised verifier key could still
authorise spending up to the budget, to a recipient of its choosing. The
budget caps the loss. The verifier key lives server-side only (Vercel env
var, like the facilitator key). Never in the repo, never in the frontend,
never in a log.

**What is enforced on-chain:** total budget, per-transaction maximum,
daily limit, spent, remaining, atomic reservations, settlement, release,
expiry, replay protection (consumed nonces), the on-chain revoked flag.
**What depends on the verifier:** that the agent's passport chain allows
the action, that the agent is not revoked at issuance time, and that the
authorisation binds the right agent, action, amount, recipient and wallet.

## Signed authorisation (exact binding)

Fixed 248-byte canonical layout, big-endian, signed with Ed25519 by the
verifier key. The contract verifies the signature on-chain (Ed25519 is
supported by the Concordium contract host; confirmed from the
concordium-std crypto primitives used by the CIS-3 permit pattern).

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 8 | agent registry contract index (12802 on testnet) |
| 8 | 8 | agent registry contract subindex (0) |
| 16 | 8 | agent token id |
| 24 | 32 | agent account (wallet) address bytes |
| 56 | 32 | SHA-256 of the action string (e.g. MAKE_PURCHASE) |
| 88 | 8 | amount, microCCD |
| 96 | 32 | recipient (payee) account address bytes |
| 128 | 8 | expiry, unix seconds |
| 136 | 32 | nonce, random |
| 168 | 32 | network id: genesis block hash (testnet `4221332d…f50f796`) |
| 200 | 8 | wallet contract index (the spend-wallet contract itself) |
| 208 | 8 | wallet contract subindex |
| 216 | 32 | SHA-256 of the resource/order identifier (dataset id for a merchant purchase; empty string when none) |

A signature for a 20 CCD purchase does not work for 200 CCD, a different
recipient, another action, another wallet, another network, another
contract, or another order: every field is inside the signed bytes, and
the contract recomputes the action hash and the resource hash from the
values the caller supplies. The contract pays ONLY the authorised
recipient. A standing recipient allowlist is NOT implemented: the
merchant payee varies per dataset, and an allowlist would need owner
management per merchant; the signed recipient binding plus the
contract's budget caps are the demo's protection, and the allowlist
stays a mainnet option. The nonce is recorded as consumed on-chain at
reserve time; a replayed authorisation is rejected. Expiry is checked
against block time; the window is minutes, not hours.

## Contract entrypoints

- `init(owner, verifier_key, network_id, key_rotation_delay_seconds)` — payable; the owner funds the contract.
  Owner is the operator account on the test branch (the facilitator);
  in production it is the human root. The key rotation delay is a
  parameter: 24 hours in production, 60 seconds on the test branch so
  rotation is demonstrable.
- `setBudget(agent, total, per_tx_max, daily_limit)` — owner only.
- `reserve(approval, signature)` — the agent (sender must equal the
  approval's wallet) presents a signed authorisation. Checks, in order:
  contract not paused; agent not revoked on-chain; the signed network
  id matches the contract's network; the signed wallet contract address
  matches this contract; signature valid against the stored verifier
  key; not expired; nonce unused; amount within per-tx max; amount
  within total budget minus spent minus live reservations; amount within
  daily limit minus daily spent minus live reservations. Records the
  nonce as used and creates the reservation (expiry: the earlier of the
  approval expiry and now + 5 minutes).
- `settle(reservation_id)` — the agent. Checks the contract is not
  paused, the reservation is live, unexpired, unsettled, unreleased,
  and the agent is not revoked. Transfers the amount from the contract
  to the recipient and adds it to spent (and daily spent).
- `release(reservation_id)` — the agent or the owner; anyone may release
  an expired reservation. Frees the amount.
- `revoke(agent)` — owner only. Sets the on-chain revoked flag. One-way.
- `pause()` / `unpause()` — owner only. The emergency pause: while
  paused, reserve and settle are rejected. The pause covers the gap
  while a key rotation is delayed.
- `proposeVerifierKey(new_key)` — owner only. Records the proposal and
  its timestamp. `confirmVerifierKey()` — owner only, after the
  rotation delay has passed since the proposal. Replaces the trusted
  verifier public key. The old key stops being trusted the moment the
  replacement lands. Both steps are owner-only, and the proposal is
  visible on-chain before it can be confirmed.
- Views: `getBudget(agent)`, `getReservation(id)`, `isRevoked(agent)`,
  `isPaused()`, `getVerifierKey()`, `getPendingVerifierKey()`,
  `getBalance()`, `getNetworkId()`.

## Owner withdrawal (production specification, not built)

The test contract has no way for the owner to recover funds: its 12
receive functions include no withdrawal, so the 5 CCD it holds is
testnet dust with no way out. That is deliberate for the test branch:
adding a withdrawal means redeploying the contract, about 493 CCD,
and the test funds are worth less than the redeploy. The production
contract specifies the withdrawal below; it is not built or deployed
here.

- `withdraw(amount, recipient)` — owner only. Moves CCD out of the
  contract to a recipient the owner names. It is the owner's recovery
  path: if the verifier key is compromised, the attacker can spend up
  to the agent budgets, and the owner drains the remaining balance to
  safety through this call.
- It works while the contract is paused. The pause stops agent
  spending; it must not stop the owner recovering funds, because the
  pause is the response to the compromise that makes recovery
  necessary.
- It refuses when the amount exceeds the free balance: the contract
  balance minus the sum of all live reservations. A withdrawal must
  never strand a live reservation, or its settle would fail with
  InsufficientBalance. The per agent budgets are untouched: budgets
  cap agent spending, they are not a claim on specific funds, so a
  withdrawal does not reduce any agent's budget.
- `deposit()` — owner only, payable. The production companion: the
  test contract is funded once, on init. A live contract needs a
  top up path that does not redeploy it.
- New error code: the withdrawal refusal is a distinct variant,
  `InsufficientFreeBalance`, after the existing codes, so a failed
  withdrawal reads differently from a failed settle on CCDScan.

## Key rotation (procedure, not the key)

Full procedure in docs/key-rotation.md. In short: suspect a leak, pause
the contract, generate a fresh Ed25519 keypair off-line, propose the new
public key from the owner account, wait the delay, confirm it, rotate
the server-side env var to the new secret key, unpause. The old key is
dead the moment the confirm lands; any authorisation signed with it
afterwards fails on-chain. The pause covers the window between the
suspected leak and the confirm.

## Test branch (disposable, like the 1780-1782 experiment)

- A fresh contract instance, deployed by the facilitator account.
- A fresh test agent: a registry token registered by the facilitator
  account, a passport signed by the facilitator as root (the human seed
  never leaves Isaiah's phone, so the test branch is rooted at the
  operator account, not the human root — stated plainly), anchored with
  RegisterData. No Agent Card is set: the verifier skips the badge step
  for a cardless agent (as in the 1780-1782 branch), and the passport
  chain decides alone.
- The contract is funded by the facilitator. Test amounts are scaled
  10x down from the suggestion's 100/20/70/120 (budget 10 CCD, spend 2,
  spend 12 rejected, two simultaneous 7 reservations, released
  reservation frees) so the funding fits the facilitator's 40 CCD/day
  cap and the live demo keeps working. Ratios and properties are
  identical.
- The four live demo agents (1703/1704/1705/1754) are untouched: their
  funds and keys never move, and the contract holds its own separate
  test funds.

## What the contract does NOT do

- It does not verify passport chains (the verifier does that off-chain).
- It does not check the Verified by Concordium badge (the verifier does that).
- It does not bind the caller beyond the approval's wallet field: the
  approval is bearer-scoped to its payee, amount, action, wallet,
  expiry and nonce. Caller binding to the agent's key beyond the wallet
  address is the key-possession challenge, still mainnet work.
- It does not hold multi-token balances (native CCD only).

## Error codes (as built)

The `Reject` derive maps the `ContractError` enum variants to codes -1, -2,
... in declaration order. A failed transaction's reject reason on CCDScan
carries the code; the mapping is:

| Code | Variant | Meaning |
|---|---|---|
| -1 | NotOwner | caller is not the contract owner |
| -2 | Paused | contract is paused |
| -3 | UnauthorizedSender | caller is not the agent account named in the authorisation |
| -4 | WrongNetwork | signed network id is not this chain's genesis hash |
| -5 | WrongContract | signed wallet contract address is not this contract |
| -6 | ActionMismatch | supplied action hash does not match the signed action hash |
| -7 | BadSignature | verifier signature does not verify |
| -8 | Expired | authorisation expiry is in the past |
| -9 | NonceReused | nonce already consumed |
| -10 | NoBudget | no budget set for the agent |
| -11 | AgentRevoked | agent revoked on chain |
| -12 | ExceedsPerTxMax | amount above the per-transaction maximum |
| -13 | ExceedsBudget | amount above the remaining total budget |
| -14 | ExceedsDailyLimit | amount above the remaining daily limit |
| -15 | InsufficientBalance | contract balance cannot cover the amount |
| -16 | ReservationNotFound | no reservation with this id |
| -17 | AlreadySettled | reservation already settled |
| -18 | AlreadyReleased | reservation already released |
| -19 | ReservationExpired | reservation expired |
| -20 | CannotReleaseLive | only the agent or the owner may release a live reservation |
| -21 | TransferFailed | transfer to the recipient failed |
| -22 | NoPendingKey | no key rotation pending |
| -23 | RotationDelayNotElapsed | rotation delay has not elapsed |
| -24 | InvalidAccount | account bytes in the authorisation are not a valid address |
| -25 | InvalidParameter | a parameter could not be parsed |
| -26 | LogFailed | logging an event failed |

## Reserve check order (as built)

`reserve` checks, in order: not paused; caller is the agent account named
in the authorisation; signed network id matches this chain; signed wallet
contract address matches this contract; supplied action hash matches the
signed action hash; signature verifies against the stored verifier key;
not expired (block time); nonce unused; budget exists; agent not revoked;
amount within the per-transaction maximum; amount within the remaining
total budget (total minus spent minus live reserved); amount within the
remaining daily limit (daily limit minus spent today minus live reserved);
contract balance covers the amount on top of live reservations. Only then
is the nonce consumed and the reservation created, with expiry the earlier
of the authorisation expiry and now plus 5 minutes.

Live reserved is computed, never stored: it sums the reservations for the
agent that are not settled, not released and not expired. An expired
reservation drops out of the sum on its own, so the accounting cannot drift.

## Build (as built)

The contract is built with plain cargo, not cargo-concordium:
`cargo build --release --target wasm32-unknown-unknown` (Rust 1.100.0,
concordium-std 10.1.0). The cargo-concordium 5.0.0 install kept failing
on this VM's network (crates.io index updates timing out with "transfer
too slow"), so the tool was not available; the plain build produces the
same v1 module. The wasm exports were verified directly: `init_spend-wallet`
plus `spend-wallet.<entrypoint>` for all twelve entry points. The driver
deploys it with `version: 1` in the DeployModule payload, because the
plain cargo wasm carries no 8-byte version/length header and the SDK only
prepends one when the version is given explicitly. The schema is not
needed anywhere: the driver and the status endpoint encode parameters as
raw bytes against the fixed layouts in this document.
