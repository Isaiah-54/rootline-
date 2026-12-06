# ROOTLINE Verify Authority: the GitHub Action

A GitHub Action that checks an agent's authority with the ROOTLINE
public verifier before a deploy or a payment. The step passes when
the verifier allows and fails when it denies, so a CI job never
deploys or pays for an agent that has no authority to act. The
Action calls the live public verifier at
https://rootline-fawn.vercel.app/api/verify-authority, the same
endpoint the flow page and the first outside caller use, and the
decision comes from the live registry, the live badge check and the
live revocation data, not from a stored answer.

## Use it

```yaml
- name: Verify authority with ROOTLINE
  uses: Isaiah-54/rootline-@v1
  with:
    agent: 1705
    action: READ_DATA
    passports-file: chain.json
```

The step exits 0 when the verifier allows. It exits 1 when the
verifier denies and `fail-on-deny` is true (the default), and it
exits 0 on a deny when `fail-on-deny` is false, so a job can log a
deny without failing. It exits 2 for bad input, an unreadable file,
an unexpected verifier status, a malformed verifier answer, or a
verifier that cannot be reached. Every input is validated before any
network call.

## Inputs

| Input | Required | Default | What it is |
|---|---|---|---|
| `agent` | yes | | Agent token number, for example 1705. A 16 character hex token id is also accepted. |
| `action` | yes | | Action to check, for example READ_DATA. |
| `passports` | no | | Passport chain as JSON, leaf first, root last. Give this or `passports-file`, not both. |
| `passports-file` | no | | Path to a file holding the passport chain JSON. Give this or `passports`, not both. |
| `verifier-url` | no | https://rootline-fawn.vercel.app/api/verify-authority | Public verifier endpoint. |
| `fail-on-deny` | no | `true` | Fail the step when the verifier denies. |

## Outputs

| Output | What it is |
|---|---|
| `decision` | The verifier decision, ALLOW or DENY. |
| `reason` | The reason code for the decision. |

Use the outputs in a later step, for example to post the decision
as a comment:

```yaml
- name: Show the decision
  run: echo "Verifier said ${{ steps.verify.outputs.decision }} (${{ steps.verify.outputs.reason }})"
```

## The passport chain

The verifier takes the passport chain as flat merged objects, leaf
first, root last: each passport is its body plus `passportId`,
`fingerprint` and `signature`. A wrapped shape returns
INVALID_INPUT. The public passports file on this site holds the four
demo agents in the wrapped form (body, fingerprint, passportId,
signature, tokenId, tokenNumber), so the chain for one agent is
built by flattening its entry and then flattening each parent, found
by `parentPassportHash`, until the root.

## Example workflow

Do NOT push this workflow from the agent environment: the GitHub App
used for pushes lacks the Workflows permission, and any push
containing `.github/workflows/*` returns 403. Isaiah pastes this
file himself in the GitHub web UI, the same pattern as
`docs/ci-workflow.yml`:

1. Open https://github.com/Isaiah-54/rootline-/actions/new (or repo
   > Actions > New workflow > "set up a workflow yourself").
2. Name the file `.github/workflows/verify-agent.yml`.
3. Paste the whole file below (from `name: Verify agent authority`
   to the end).
4. Commit directly to main with the message "CI: verify agent
   authority before deploy".

```yaml
name: Verify agent authority

on:
  push:
    branches: [main]

jobs:
  verify-agent:
    runs-on: ubuntu-latest
    steps:
      - name: Check out
        uses: actions/checkout@v4

      - name: Build the passport chain for token 1705
        env:
          TOKEN: '1705'
        run: |
          curl -s https://isaiah-54.github.io/rootline-/app/live-passports.json -o live-passports.json
          jq --argjson TOKEN "$TOKEN" '
          def flat: .body + {passportId: .passportId, fingerprint: .fingerprint, signature: .signature};
          def by_fp($doc; $fp): ($doc.agents + $doc.children | map(select(.fingerprint == $fp)) | first);
          def chain($doc; $e): [$e | flat] + (if $e.body.parentPassportHash then (by_fp($doc; $e.body.parentPassportHash) | chain($doc; .)) else [] end);
          . as $doc
          | (($doc.agents + $doc.children) | map(select(.tokenNumber == $TOKEN)) | first) as $leaf
          | chain($doc; $leaf)
          ' live-passports.json > chain.json

      - name: Verify authority with ROOTLINE
        id: verify
        uses: Isaiah-54/rootline-@v1
        with:
          agent: 1705
          action: READ_DATA
          passports-file: chain.json

      - name: Show the decision
        run: echo "Verifier said ${{ steps.verify.outputs.decision }} (${{ steps.verify.outputs.reason }})"
```

The `jq` chain builder was verified locally against the real
`app/live-passports.json` on 6 Dec 2026: token 1705 builds 3 hops
(1705, 1704, 1703), token 1754 builds 2 hops (1754, 1703), token
1703 builds 1 hop, each leaf first and root last. Change the token
in one place, the `TOKEN` env value and the `agent` input, to check
another agent.

## Live verification

The runner was checked live against the public verifier on 6 Dec
2026 with the real public passports and the chain built by the `jq`
above. Token 1705 READ_DATA returned ALLOW. Token 1705
MAKE_PURCHASE returned DENY ACTION_NOT_PERMITTED. Both answers came
from the live endpoint reading the registry live. The unit tests in
`test/github-action.test.ts` cover the same runner against a local
mock verifier: ALLOW exits 0, DENY exits 1, DENY with fail on deny
false exits 0, and a down verifier, a bad input, an unreadable file
and a malformed chain all exit 2.

## Publish to the Marketplace

The Action is published from this repo, which is public. The
release is created in the GitHub web UI (the push tool cannot create
releases):

1. Open https://github.com/Isaiah-54/rootline-/releases/new.
2. Tag: `v1.0.0`. Title: `v1.0.0`. Describe the Action in one line
   (see the listing below).
3. Check "Publish this Action to the GitHub Marketplace".
4. Listing name: ROOTLINE Verify Authority.
5. One line description: Check an agent's authority with the
   ROOTLINE public verifier before a deploy or payment.
6. Category: Continuous integration. Icon: shield. Color: green.
7. Publish the release, then move the `v1` tag to the same commit so
   users on `@v1` track the latest v1 release: `git tag -f v1
   v1.0.0` and push the tag.

Marketplace listing details, recorded here so the release uses them
exactly: tag `v1.0.0`, listing name "ROOTLINE Verify Authority",
one line description "Check an agent's authority with the ROOTLINE
public verifier before a deploy or payment.", category
"Continuous integration", icon shield, color green.
