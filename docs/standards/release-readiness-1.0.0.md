# Release readiness: 1.0.0

**Status: not ready. No release branch has been created.** Following ENG-SCM-001 sections 7 and 8,
`release/1.0.0` is cut from `develop` and merged into `main` with a merge commit. The tag `v1.0.0` is then
created on `main`, and the release branch is back-merged into `develop`.

**Why 1.0.0:** `main` has no version tags, and this is the first stable release of the integrated system.

## Gates

| # | Gate | Evidence required | Status (2026-12-16) |
|---|---|---|---|
| R1 | #15, #22, #18, #17, #16 and #23 squash-merged into `develop`, each with an independent approval | Merged PR links | Open: no approvals yet |
| R2 | CI green on `develop` after the last merge | Actions run link | Open |
| R3 | Full suite on `release/1.0.0`: `make test`, policy unittest, actionlint, `pip check`, `pip-audit`, gitleaks | Logs in the release PR | Open. Combined preview: 155 passed and 1 skipped, the other checks clean |
| R4 | Live lab demo (`network-anomaly-detection/tools/demo_integration.py`) passes on the release branch | Report JSON | Open. Passed on the preview |
| R5 | GNS3/VM syslog load test meets L1–L6 ([runbook](../siem/gns3-vm-load-test.md)) | `evaluate` output | Open. Loopback only so far |
| R6 | Credential incident S1, S3 and S5 confirmed ([checklist](../security/credential-incident-GH-14.md)) | Comments in #14 | Open |
| R7 | Model owner confirms `lab-v3` as the default, or names a retrained replacement | Comment in #14 | Open. `lab-v3` stays the tested default |
| R8 | Owner settings applied: default branch `develop`, rulesets, CODEOWNERS ([checklist](repository-settings-checklist.md)) | Settings or API output | Open |
| R9 | Release PR `release/1.0.0` → `main` with 2 approvals and green checks | PR link | Not started |
| R10 | Back-merge PR `release/1.0.0` → `develop` (merge commit) | PR link | Not started |

## Release notes draft (complete when the branch is cut)

- Restored and integrated ML pipeline: verified CICFlowMeter-compatible extractor, feature contract,
  session-based evaluation and the `lab-v3` release bundle.
- Live sensor, ML inference service and SIEM collector sharing one alert schema.
- Team collector parsers (Cisco, Linux, Windows NXLog and Snare), parser version 2.1.0.
- Multi-LAN Docker lab and unknown-attack evaluation.

## Known limitations to state in the release

- The models are validated on synthetic Docker-lab traffic, not on a production network.
- Syslog capacity on real VMs is unmeasured until R5 passes.
- UDP syslog has no acknowledgement, and a sensor crash loses in-memory flows.
- The full list is in [project-status-and-roadmap.md](../project-status-and-roadmap.md).

## Rollback

`main` changes only through merge commits from release or hotfix branches. To roll back, open a
`hotfix/INC-<n>-revert-1-0-0` PR that reverts the release merge (`git revert -m 1 <merge-sha>`), get it
reviewed, and tag `v1.0.1`. Never force-push `main` or move a published tag.
