# ROOTLINE Termux tester

Run the Rogue Test decisions, Attack Lab style tampering, merchant
denial, dataset payment gate, A2A, Agent Cards and identity status
from a phone with Termux. No seed, no wallet, no payment by default.

## Commands for Termux

Install Node and curl once:

```bash
pkg install nodejs curl
```

Download the script. This raw GitHub link works after the script is
pushed to the main branch:

```bash
curl -L -o termux-tester.mjs https://raw.githubusercontent.com/Isaiah-54/rootline-/main/scripts/termux-tester.mjs
```

Run it:

```bash
node termux-tester.mjs
```

Every check prints PASS or FAIL, then a summary. Send Isaiah the
summary line and any FAIL lines.

## Optional sponsored merchant payment

Only if Isaiah asks, this settles one sponsored 1 test CCD merchant
payment from ROOTLINE sponsored accounts. It never uses your wallet
or your money:

```bash
node termux-tester.mjs --pay-merchant
```

## Web versions

Rogue Subagent Test:

```text
https://rootline-fawn.vercel.app/app/rogue-test.html
```

Attack Lab:

```text
https://rootline-fawn.vercel.app/app/attack-lab.html
```
