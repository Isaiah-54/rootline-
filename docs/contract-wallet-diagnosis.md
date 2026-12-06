# Contract-wallet deploy diagnosis — 2026-12-06

## What happened

Deploy tx `43b5dcca0f67835a03ba5714d66331deaf683ef849e52d7f3d3d0c2ef21a5038`
(finalised, block `d3e5d3989203c21ecf03318599f303ada1291931c85281bf29c0f3f340feb460`)
was **REJECTED** by the Concordium testnet node with reason
**"Typechecking of module failed"**. The fee of **762.800102 CCD** was charged
anyway. No module was deployed; the proof run stopped at the deploy phase.
Facilitator balance after the fee: 259.956272 CCD (spent today 769.502922 of
the 1000 cap; the user has since funded it and raised the cap to 2000).

## Exact cause of the rejection (verified against the node's own validator)

The wasm module `contracts/spend-wallet/spend_wallet.wasm.v1` (65,494 bytes,
now kept as `spend_wallet.wasm.v1.broken-plain-cargo`) contains a **start
section** (section id 9, 23 bytes, at file offset 1226).

The node's validator is the `concordium-wasm` crate. Its parser rejects ANY
start section unconditionally:

```rust
// concordium-wasm 6.0.0, src/parse.rs — Parseable for StartSection
let _idxs: FuncIndex = cursor.next(ctx)?;
bail!(ParseError::StartFunctionsNotSupported); // "Start functions are not supported."
```

(`validate.rs`: "We make sure that there is no content in the start section
during parsing.")

So the module fails node validation at parse time, and the node reports the
generic deploy rejection "Typechecking of module failed".

## Why the module had a start section

It was built with plain `cargo build --release --target wasm32-unknown-unknown`
(the `std` wasm target). That target emits the Rust runtime start function
(TLS init / constructor calls) plus the supporting machinery.

`cargo-concordium` builds for the bare-metal target **`wasm32v1-none`**
(`cargo-concordium-5.0.0/src/build.rs`: `WASM32V1_NONE_TARGET =
"wasm32v1-none"`), runs `wasm-opt`, and validates the module locally with
`validate_module(ValidationConfig::V1, ...)` before writing output. A module
built that way has no start section and would have failed the build locally
instead of costing a deploy fee on chain.

## Things that are NOT the cause (checked)

- All 20 imports are from module `concordium` and match the v1 allowed-import
  list in `concordium-smart-contract-engine` exactly, including
  `verify_ed25519_signature` `(i32,i32,i32,i32) -> i32`.
- All exported functions had the correct type `(i64) -> (i32)`; `memory` is
  exported.
- The 8-byte `[version u32][length u32]` prefix is added by the SDK at deploy
  time (`version: 1`); the tx reached the node and was typechecked, so the
  framing was fine. The wasm file itself has no schema section — a schema is
  optional and its absence does not fail validation.
- No float types appear anywhere in the module.

## The rebuild: four more problems found and fixed

Rebuilding with `cargo-concordium` was not a one-command job on this VM.
Each of these was a real blocker, in order:

1. **`cargo-concordium` was not installed, and the install kept failing.**
   First attempt died in a runtime restart; the retry failed because
   `/tmp` is a 512 MB tmpfs and the build (Binaryen/wasm-opt-sys) filled it
   100% — `c++` died with "No space left on device". Fixed by moving the
   build dir to disk (`~/workspace/cargo-concordium-build`, `TMPDIR`
   `~/workspace/.tmp`). Installed: **cargo-concordium 5.0.0**
   (`~/.cargo/bin/cargo-concordium`, offline from the registry cache).
   `wasm32v1-none` target installed via rustup (network worked for rustup).

2. **The contract pulled `std`.** `concordium-std = "10.0"` enables its
   default `std` feature, which does not exist for `wasm32v1-none`.
   Fix: `concordium-std = { version = "10.0", default-features = false,
   features = ["bump_alloc"] }` in `contracts/spend-wallet/Cargo.toml`, plus
   `#![no_std]` and `extern crate alloc;` in `src/lib.rs`. (`bump_alloc`
   supplies the global allocator that a no-std build otherwise lacks.)

3. **`base64` blocked the build.** `concordium-std` 10.1.0 depends on
   `concordium-contracts-common` **9.2.0**, which depends on `base64` 0.21.7
   **unconditionally** (not optional, unlike 10.0.0 where it is optional and
   behind `derive-serde`). base64's default features include `std`, which
   does not exist for `wasm32v1-none`, so it failed with 196 errors.
   crates.io is 403 from this VM, so no newer concordium-std could be
   fetched (only 10.1.0 is cached). Fix: vendored base64 0.21.7 at
   `contracts/spend-wallet/vendor/base64/` with its default features changed
   to `["alloc"]` (base64 is no-std capable with alloc; contracts-common
   only uses `Engine` encode/decode), wired via `[patch.crates-io]` in the
   contract's `Cargo.toml`. Two Rust-1.100 lints on the old crate
   (`mismatched_lifetime_syntaxes`, `unexpected_cfgs`) are allowed in the
   vendored `src/lib.rs` — style lints only, denied by the crate's
   `#![deny(warnings)]`. Remove the patch if concordium-std is upgraded to
   a version using concordium-contracts-common 10.x.

4. **concordium-std 10.1.0 no-std needs nightly.** Its `lib.rs` line 395:
   `#![cfg_attr(not(feature = "std"), no_std, feature(core_intrinsics))]`
   — `core_intrinsics` is a nightly-only feature. Fix: installed the nightly
   toolchain (`rustc 1.102.0-nightly 2026-12-05`) plus `wasm32v1-none` for
   it, and built with `RUSTUP_TOOLCHAIN=nightly`. The schema build is
   skipped (`--no-schema-embed`): the contract uses fixed-size view layouts
   and needs no schema, and the schema build would have pulled the same
   base64 problem back in.

## Rebuild result — VERIFIED

Command (from `contracts/spend-wallet/`):

```
RUSTUP_TOOLCHAIN=nightly cargo concordium build --no-schema-embed \
  --out spend_wallet.concordium.wasm
```

- Build **succeeded**, 42,378 bytes versioned output
  (`[version=1][length=42370][module]`, length verified to match).
- cargo-concordium validated the module with `validate_module` V1 — the
  node's exact validator — before writing the output.
- The 8-byte header was stripped and the raw 42,370-byte module written to
  `contracts/spend-wallet/spend_wallet.wasm.v1` (the file the driver reads).
  The broken plain-cargo module is kept as
  `spend_wallet.wasm.v1.broken-plain-cargo`.
- Independent inspection of the new raw module (`/tmp/wasm_inspect.py`):
  sections are type, import, function, memory, global, export, code, data
  — **no start section (id 9), no table, no element section**;
  **14 exports** = `memory` + `init_spend-wallet` + **13 receive
  functions**, now including `spend-wallet.release`;
  20 imports, all `concordium.*`, including `verify_ed25519_signature`;
  memory min 17 pages.

## Fixes applied in this diagnosis

1. **Missing `release` entrypoint (source bug).** The design
   (`contracts/spend-wallet/DESIGN.md`) and the driver
   (`scripts/contract-wallet-test-branch.ts`, `releaseReservation`,
   acceptance test 5 and the pause test) all call entrypoint
   `spend-wallet.release`, but `src/lib.rs` defined only 11 receive
   functions and no `release`. Added `release(reservation_id)` after
   `settle` (lib.rs now 956 lines): rejects unknown/settled/released
   reservations; a live reservation may be released only by the agent
   account or the owner (`CannotReleaseLive` otherwise); an expired
   reservation may be released by anyone; marking `released = true` frees
   the amount (the reserved sum is computed live from unsettled/unreleased
   reservations). Release is deliberately NOT blocked by the pause — it
   moves no funds, and blocking it would trap funds while paused. The
   `SpendWalletEvent::Released` variant and `CannotReleaseLive` error
   already existed in the source; only the entrypoint was missing.
2. **Driver secondary bug** — `scripts/contract-wallet-test-branch.ts`
   (deploy phase): the driver read `summary.moduleDeployed.moduleRef`
   without checking the outcome first, so a rejected deploy was misreported
   as "deploy finalised but no module ref readable in the summary". It now
   checks `rejectReasonOf(deploy.summary)` first and throws the real reject
   reason with the tx hash and the fee. `npx tsc --noEmit` passes.
   (The init phase has the same read-without-check pattern for
   `contractInitialized`; not changed here.)
3. **Driver stale comments** — the deploy comment claimed the wasm was
   "built with plain cargo (cargo-concordium's install kept failing)"; now
   says it is built with cargo-concordium and the header is stripped. The
   "wasm module not found" error now gives the correct rebuild command and
   warns NOT to point the driver at the versioned output (it already
   carries the header; `version: 1` would double-prefix it).
4. **Build fixes** — `Cargo.toml` (no-std + bump_alloc + base64 patch),
   `src/lib.rs` (`#![no_std]`, `extern crate alloc;`, `release`), vendored
   base64 with alloc-only defaults. `Cargo.lock` updated (base64 now a path
   dependency, no source/checksum).

## What still needs doing before a retry

1. **Nothing is deployed yet, by design.** The proof driver was NOT run
   (it would spend ~763 CCD). The next step is the parent's retry run of
   `scripts/contract-wallet-test-branch.ts` (default wasm path now points
   at the fixed module). Facilitator funding/cap (2000) is the user's side
   and is already arranged.
2. **Do not re-run the driver against the old module.** The broken file is
   preserved only as evidence (`spend_wallet.wasm.v1.broken-plain-cargo`).
3. **Rebuild recipe for next time** (from `contracts/spend-wallet/`):
   `RUSTUP_TOOLCHAIN=nightly cargo concordium build --no-schema-embed
   --out spend_wallet.concordium.wasm`, then strip the first 8 bytes into
   `spend_wallet.wasm.v1`. Nightly + `wasm32v1-none` are installed on this
   VM; cargo-concordium 5.0.0 is at `~/.cargo/bin/cargo-concordium`.
4. **Cleanup (optional, not blocking):** `~/workspace/cargo-concordium-build`
   (513 MB, the first install's build dir — the successful install used a
   fresh temp dir under `~/workspace/.tmp`) and `~/workspace/.tmp` build
   artefacts can be deleted once the retry deploy succeeds. The vendored
   `vendor/base64/` stays in the repo (it is part of the build).

## Evidence

- Wasm inspection (imports/exports/sections, old and new modules):
  `/tmp/wasm_inspect.py` (rebuilt 2026-12-06 after the VM restart wiped it).
- Tx status (wallet proxy):
  `{"status":"finalized","outcome":"reject","rejectReason":"Typechecking of module failed","cost":"762800102","sender":"3QvppykZSSmV5sXTPUVRVJm3C7CpTueTKDzyfYEUopkCjrcba2"}`
- Validator source: `concordium-wasm-6.0.0` (`~/.cargo/registry/src/*/concordium-wasm-6.0.0/src/parse.rs`,
  `src/validate.rs`); allowed imports:
  `concordium-smart-contract-engine-7.0.0/src/v1/types.rs`.
- cargo-concordium build flow: `cargo-concordium-5.0.0/src/build.rs`
  (`WASM32V1_NONE_TARGET`, `validate_module`, header + length fill-in).
- SDK deploy serialisation: `@concordium/common-sdk/lib/accountTransactions.js`
  (`DeployModuleHandler`: with `version` set it prepends
  `[version u32][length u32]`; with `version` undefined it passes the
  source through as-is).
- Upstream version facts: `concordium-std-10.1.0/Cargo.toml`
  (`default = ["std"]`; `concordium-contracts-common` version `"9.0"`;
  line 395 `feature(core_intrinsics)` under no-std);
  `concordium-contracts-common-9.2.0/Cargo.toml` (base64 unconditional) vs
  `10.0.0` (base64 optional, behind `derive-serde`);
  `base64-0.21.7/src/lib.rs` line 238 (`#![cfg_attr(not(any(feature =
  "std", test)), no_std)]`).
