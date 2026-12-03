# ROOTLINE live-run fallback — written 2026-12-03 ~15:45 WAT

## Where things stand (verified in workspace, 2026-12-03)
- Full scope built, tests 123/123 pass (pending update queued for delivery).
- Wallet account `2wp16xFFyewikpMNy33EdoJfsStRnChKzUCYjnbRKJXRARcyD8` verified
  in-app, funded with 20,000 test CCD, nonce 1
  (`~/workspace/rootline/state/wallet-human-account.json`, verified 12:21 WAT).
- Stage 3 = 3 registers + 6 metadata links + 3 RegisterData anchors
  (12 txs) + 1 message signature = 13 approvals on his phone
  (`.github/workflows/live-run.yml`).
- WalletConnect params, from `src/wallet/wallet-connect.ts` (public, no signup):
  project ID `76324905a70fe5c388bab46d3e0564dc`, namespace `ccd`,
  chain `ccd:testnet`, methods `sign_and_send_transaction` + `sign_message`.
  Pairing proposal lives on the relay 5 minutes; session lasts 7 days.
- Encode project page created 2026-12-03 ~11:14 WAT. Submission closes
  9 Dec 2026 23:59 UTC. Repo `Isaiah-54/rootline-` (private for the run).

## What just failed, in order
1. Pairing URIs expired unconsumed (runs #2–#6, #8): delivery of the URI
   to the phone inside the 5-minute window kept failing.
2. Fixed pairing page (artifact "Pair the Concordium Wallet", re-shared
   14:41 WAT) — reads `?code=` from the link, one tap opens
   `concordiumwallettest://`. User reported "same issue" at 13:52 UTC.
3. GitHub run Summary does NOT show the pairing link (browser-verified
   2026-12-03): it exists only in the job log as plain text + QR.
4. dApp website (artifact "ROOTLINE Live Run", built 15:32 WAT, his idea):
   share refused — relay.walletconnect.com flagged as unsupported external
   storage — so it only opens via the Muse app card. In the app it sticks
   on "Contacting WalletConnect..." / button "Preparing..." since he tapped
   Connect (15:37–15:38 WAT).

## Most likely cause of the stall
SignClient.init() hangs waiting on the WalletConnect CDN/relay. The Muse
app WebView likely cannot reach them — same family of failure as the VM,
where wss to relay.walletconnect.com times out. This is NOT proven: the
test is opening the page in real Chrome (three-dot menu → "Open in
browser"), which is the live instruction already given. If Chrome also
sticks on "Preparing...", the block is his phone network vs the relay,
not the host.

## Fallback order if Chrome also sticks
1. **Host the same dApp on Vercel** (his isaiah-c1e0 Hobby team) — a real
   https URL Chrome can open, no artifact share block. The dApp is ONE
   static file, no rebuild needed:
   `~/workspace/your_files/rootline-live-run/rootline-live-run.html`
   (22.8 KB). It loads SignClient 2.21.0 UMD from
   `https://unpkg.com/@walletconnect/sign-client@2.21.0/dist/index.umd.js`
   and qrcode-generator from cdnjs — so "Preparing..." is consistent with
   unpkg or the relay being unreachable in the Muse WebView. A Vercel
   static deploy of that single file is the whole job. If this also sticks
   on "Preparing..." in Chrome, the relay is unreachable from his phone
   and no browser host fixes it.
2. **GitHub Actions live run + fixed pairing page, timed.** Start the
   run ONLY when he is ready with Chrome open on the pairing page
   (https://muse.ai/s/pair-the-concordium-wallet-xfxe6wxy9xp0nxlx0/T2ZVtKjGt8tsf9OjvpWx9YeakggBJBgiwM9u-ixgFEU).
   Send the `?code=` link the moment the pairing appears; 5-minute clock.
   Do NOT rely on the run Summary page — the link is not there.
3. **Submit with the mock-mode demo if the live run is still blocked.**
   The Rogue Subagent Test runs end to end in mock mode with the right
   decision at every step. Submittable by 9 Dec with the mock demo +
   real testnet code, disclosing that only the procurement anchor is on
   chain and the research and price comparison anchors are pending. Do not present mock as live.

## Do not retry
- Pasting a `wc:` / `concordiumwallettest://` link into Chrome's address
  bar: Chrome treats it as a Google search.
- QR scan from the wallet: its scanner is camera-only, no paste field,
  and he is phone-only (no second screen).
- Re-running the workflow without a delivery method ready: each run
  burns a 5-minute pairing window.
