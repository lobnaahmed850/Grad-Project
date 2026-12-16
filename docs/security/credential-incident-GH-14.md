# Credential incident GH-14 (open)

**Status: open.** This incident stays open until every required item below has a written confirmation
in [issue #14](https://github.com/lobnaahmed850/Grad-Project/issues/14). This page lists locations only.
It never contains secret values.

## What was exposed

| Item | Where | Exposure |
|---|---|---|
| GitHub personal access token | A notebook restored by #10. #15 redacts it in the current tree | Public Git history of this repository |
| Lab CA private key (`ca.key`) | `Net-Guard` and `Security` branch history | Public Git history |
| Lab web server private key (`web.key`) | Same | Public Git history |
| Lab SSH private key (`lab_key`) | Same | Public Git history |

Removing a secret from the current files does **not** remediate it, because anyone can still read the
history. The only fix is revocation or rotation.

## Required actions

| # | Action | Who | Evidence to post in #14 |
|---|---|---|---|
| S1 | Revoke the token: GitHub → Settings → Developer settings → Personal access tokens → find the token → **Delete** | The token owner (the notebook author) | "Token revoked on <date>" from the owner |
| S2 | Review the account's security log (Settings → Security log) for use after the exposure date | Token owner | "No unexpected use", or the list of events |
| S3 | Treat `ca.key`, `web.key` and `lab_key` as compromised. Remove them from everything that trusts them (`authorized_keys` on VMs, trusted CA stores, GNS3 images) | `lobnaahmed850`, `monawalied` | The list of hosts cleaned |
| S4 | Generate new lab keys locally with `network-anomaly-detection/lab/certs/generate.sh` (after #22). Never commit them | Whoever runs the lab | Not needed |
| S5 | Turn on secret scanning and push protection (Settings → Code security) | `lobnaahmed850` (Admin) | `gh api repos/lobnaahmed850/Grad-Project --jq .security_and_analysis` output |
| S6 | Decide whether to rewrite history. This is **not recommended**: revocation already makes the values useless, and a rewrite forces every clone and fork to re-sync | Team, coordinated by the owner | Decision recorded in #14 |

## Scans performed

- gitleaks on the exported combined tree (all six PRs): 0 findings.
- The keys exist only in `Net-Guard` and `Security` history, which is deliberately left unchanged. The
  integration branches do not track them.

## Closing criteria

S1, S3 and S5 are confirmed in #14 by the responsible people, and S6 has a recorded decision. An agent or
a scan cannot close this incident on its own.
