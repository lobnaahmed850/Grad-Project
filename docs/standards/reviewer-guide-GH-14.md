# Reviewer guide for the GH-14 integration PRs

This guide is for the teammates who approve the six open pull requests. ENG-SCM-001 requires one
independent approval per PR into `develop`. The author (`orcalinux`) cannot approve their own PRs.

## Merge order and why

| Step | PR | Branch | Depends on | Size against #15 |
|---|---|---|---|---|
| 1 | [#15](https://github.com/lobnaahmed850/Grad-Project/pull/15) | `fix/GH-14-restore-reverted-integration` → `develop` | nothing | 215 files (restore) |
| 2 | [#22](https://github.com/lobnaahmed850/Grad-Project/pull/22) | `feature/GH-14-integrate-netguard-lab` | #15 | 87 files, 17 commits |
| 3 | [#18](https://github.com/lobnaahmed850/Grad-Project/pull/18) | `fix/GH-14-isolate-unseen-evaluation` | #15 | 41 files, 10 commits |
| 4 | [#17](https://github.com/lobnaahmed850/Grad-Project/pull/17) | the syslog collector branch (`gh pr view 17 --json headRefName`) | #15 | 23 files, 7 commits |
| 5 | [#16](https://github.com/lobnaahmed850/Grad-Project/pull/16) | `docs/GH-14-adopt-workflow-standard` | #15; its index links files from #17, #18 and #22 | documentation and CI only |
| 6 | [#23](https://github.com/lobnaahmed850/Grad-Project/pull/23) | `chore/GH-14-ruff-safe-fixes` | #15; it avoids files that the other PRs change | 34 files, 2 commits |

PRs #22, #18, #17, #16 and #23 are stacked on #15, so GitHub shows only their own changes. After each
squash merge, the next branch is synchronized with
[`.github/scripts/sync_stacked_pr.sh`](../../.github/scripts/sync_stacked_pr.sh), pushed, retargeted to
`develop` and re-checked. The changed head needs a **fresh** approval.

**Rehearsal (2026-12-16):** starting from `origin/develop`, the script simulated squashing #15, then
synchronized and squashed #22, #18, #17, #16 and #23 in order. Every step succeeded with no conflicts
and no file changed outside the PR's own set. The final tree was identical to the combined preview.

## Per-PR review notes

Test counts are `make test` on the exact PR head on 2026-12-16 (`IF_MODEL_PATH` set to the original
Isolation Forest). The single skip is the legacy candidate-model test, because those models are not in Git.

### #15: restore the work reverted by #11

- **What:** re-applies the PR #10 tree that #11 reverted (ML pipeline, lab, reports, tests, the `netguard`
  service package). A separate commit redacts a GitHub token that was embedded in a notebook.
- **Evidence:** head `37c57c6`, 117 passed and 1 skipped, CI green. The tree matches the original #10
  merge tree except for the redaction.
- **Risks:** large diff, but it is a restore of reviewed work. The token is still in public history (see
  the [credential incident](../security/credential-incident-GH-14.md)).
- **Review:** confirm the file list matches #10 and check the redaction commit on its own.

### #22: Net-Guard and Security lab work

- **What:** the multi-LAN FRR lab, attack scripts and configs from `Net-Guard`, plus Security's unique
  content (local CSVs, GNS3 topology doc, Drive link). Committed private keys are removed, and
  `lab/certs/generate.sh` creates new ones for each checkout. Net-Guard's model is archived as
  `models/archive/netguard-lab-v3/` and is **not** the serving default.
- **Evidence:** head `b93ad79`, 117 passed and 1 skipped, CI green. Both Compose files validate.
- **Risks:** lab containers need `NET_ADMIN` (documented in the lab README). Anyone who used the old
  committed keys must rotate them.
- **Review:** `network-anomaly-detection/lab/` and its docs. Check that no `*.key` file is tracked
  (`git ls-files '*.key'`).

### #18: unknown-attack evaluation

- **What:** `eval/unknown-attack-eval`, including Mariam's seven later commits. Unseen-attack labels are
  kept out of training and calibration and used only for testing. Six release records are archived without
  `model.joblib`, which was never committed.
- **Evidence:** head `2f6f498`, 126 passed and 1 skipped, CI green.
- **Risks:** the manifests are large. The archived records cannot be served without their model files.
- **Review:** the schedule merger and trainer changes, and the manifest test that proves no unseen label
  reaches training.

### #17: syslog collector integration

- **What:** Lobna's and Shahinda's parsers (Cisco, Linux, NXLog and Snare), parser version 2.1.0, a
  non-blocking UDP receiver that no longer drops messages under bursts, and real lab fixtures (2,938 and
  540 events, 0 quarantined). It also adds a VM load-test tool,
  `network-anomaly-detection/tools/syslog_vm_loadtest.py`, and its runbook
  [docs/siem/gns3-vm-load-test.md](../siem/gns3-vm-load-test.md).
- **Evidence:** head `0da4fa9`, 153 passed and 1 skipped, CI green. A loopback smoke test of the load tool
  against a running `netguard.service` lost 0 messages.
- **Risks:** the load results so far are loopback only. The GNS3/VM run (criteria L1–L6) is still
  required before a release.
- **Review:** the `netguard/` parser changes and their regression fixtures, and the receiver queue and drop
  metric.

### #16: workflow standard and documentation

- **What:** the approved ENG-SCM-001 v1.2 (Word original and Markdown rendering), CONTRIBUTING, the PR
  template, the `pr-policy` check and its tests, disabled ruleset templates, `validate.yml` triggers, the
  documentation index, this guide, the security checklist, the proposed CODEOWNERS, release readiness and
  the stacked-PR sync script.
- **Evidence:** 117 passed and 1 skipped. The policy unittest and actionlint pass. Internal links were
  checked on the combined preview.
- **Risks:** documentation and CI only. No runtime code changes.
- **Review:** that the policy check enforces the approved standard and nothing more, and that the ruleset
  JSON matches section 9 of the standard.

### #23: behavior-preserving Ruff fixes

- **What:** adds `ruff.toml` and applies only safe autofixes (unused imports, import order, the `UTC`
  alias, and similar) in 31 files. Triage: [code-quality/ruff-triage.md](../code-quality/ruff-triage.md).
  It deliberately excludes files changed by the other PRs, notebooks, and the three source files whose
  SHA-256 is pinned in the `lab-v3` manifest. Editing those files would stop the model from loading.
- **Evidence:** head `e2ff2d9`, 117 passed and 1 skipped. With the full stack it gives 155 passed and
  1 skipped, and `lab-v3` still loads.
- **Risks:** low. Re-exports in `logic.py` are kept with `# noqa: F401` because tests import through it.
- **Review:** skim the diff for anything that is not import or alias cleanup.
