# ROOTLINE tester script

Run the Rogue Test decisions, Attack Lab style tampering, merchant
denial, dataset payment gate, A2A, Agent Cards and identity status
from a phone or computer with Node. No seed, no wallet, no payment
by default.

## Commands

Install Node and curl once, using your system package manager. On a
phone terminal app:

```bash
pkg install nodejs curl
```

Download the tester script:

```bash
curl -L -o tester.mjs https://raw.githubusercontent.com/Isaiah-54/rootline-/main/scripts/tester.mjs
```

Run it:

```bash
node tester.mjs
```

Every check prints PASS or FAIL, then a summary. An outside tester
ran this script on 9 December 2026: 19 passed, 0 failed.

## Optional sponsored merchant payment

Only if Isaiah asks, this settles one sponsored 1 test CCD merchant
payment from ROOTLINE sponsored accounts. It never uses your wallet
or your money:

```bash
node tester.mjs --pay-merchant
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
