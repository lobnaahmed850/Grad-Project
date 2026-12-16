# Grad-Project workflow migration

December 16, 2026 · Tracking issue #14 · **Conditional GO for review. Production release remains blocked.**

## Repository state and recoverability

GitHub's default branch is `main`. The `main` and `develop` trees at `19ef815` contain `README.md` and `logic.py`. PR #10 brought in the integrated application and PR #11 reverted it. PR #11's recorded explanation is that it reverts #10. The first commit in #15 (`191752f`) has the same tree hash as PR #10's merge commit `b44ebfb`, `16393d5ae06287b7d9bf559761853c1756488b5d`. The follow-up commit `37c57c6` changes one notebook line to remove a PAT-shaped credential. The six stacked PRs incorporate the same removal.

The original refs in the table remain recovery points. The five new task branches isolate specific contributions. The local `backup/before-agent-file-removal` branch remains at `0f15f08`, and the detached `grad-project-ml-fix` worktree remains at `0c4d86c` with its existing edits and data.

| Remote branch before this pass | Starting tip | Common ancestor with `develop` | Migration result |
|---|---|---|---|
| `main` | `19ef815c64e01dad9c2ea86617727daf9ccb73c8` | `19ef815` | Stable branch |
| `develop` | `19ef815c64e01dad9c2ea86617727daf9ccb73c8` | `19ef815` | Proposed restoration in #15 |
| `AI` | `0c4d86c81eb03d68e98f3e9324230e1ac4239363` | `0c4d86c` | Historical base for extraction, models and notebooks |
| `RF` | `48a3b3e38db8f2dbfe3f9abe984389a2462b14e6` | `48a3b3e` | Historical base for classification and notebook work |
| `engineering/integrated-netguard` | `60b7d67813d9a4d9e2aab0fcb5c20d1df4c83636` | `60b7d67` | Integrated runtime and documentation represented in #15 |
| `fix/GH-14-restore-reverted-integration` | `191752faef79dccd16260aca5a8942b006314087` | `19ef815` | #15, updated to `37c57c6`, independent approval pending |
| `docs/GH-14-adopt-workflow-standard` | `28e6e4726e13e157ed8aacaacb72f407ed4f4581` | `19ef815` | #16, updated workflow, tests, ruleset templates and this report |
| `Lobna` | `9afe8ff5a226521ca41db9e0cf30c98a7d1aeef9` | `ccc9f1b` | #17, routing syslog |
| `eval/unknown-attack-eval` | `ac60c8c377e2f871e5f4583c508f8eaeec24d504` | `d4eaed9` | #18, `fix/GH-14-isolate-unseen-evaluation` |
| `Net-Guard` | `7296671bb8da4ed928f6e6d09d0ff0b27745749f` | `100cb88` | #19, capture provenance |
| `Shahinda` | `04883fbc5a142909444b92bf741c42be02d974ba` | `666e89b` | #20, Windows forwarding |
| `Security` | `ff58bf0e2b46c6b4a637d19260d15069ceb7a6de` | `c0d47c3` | #21, GNS3 handoff |

The local `../backups/` folder holds the original 16-ref bundle and `grad-project-migration-20261216T120416Z.bundle`, which records 36 entries including fetched pull-request head refs and worktree heads. Both bundles passed checksum and bundle verification. The newer bundle was cloned into a separate mirror, its named refs matched the bundle listing and `git fsck --full --no-dangling` passed. The associated `.remote-refs`, `.worktree-status` and `.worktree.patch` files record the pre-change remote state and local edits. The bundle contains Git objects. Untracked and ignored dataset files remain in the original worktree.

During the audit, `eval/unknown-attack-eval` independently fast-forwarded to `b39cb2b689d9789629314d4de2a74f87cb45b9c7`. The four changed files are generated evaluation manifests and reports for an updated session filter. The original tip remains reachable. PR #18 still contains only the reviewed code and regression tests. The new research output needs the same capture verification and independent replay described below.

## Conflict decisions

| Source | Resolution | Evidence still needed |
|---|---|---|
| `Lobna` | Preserve the maintained README and shared collector. Port the previously unsupported Cisco RIP debug path, preserving router identity and validating the reported peer IP. Keep the existing unified Linux, Windows and Cisco classification paths. | Review historical routing samples before using them as fixtures. Standalone collectors and historical JSONL remain on the source ref. |
| `Shahinda` | Preserve the maintained receiver and document the NXLog integration. Existing tests exercise NXLog JSON, MSWinEventLog and PowerShell inputs. The deleted Windows directory included duplicate listeners and historical logs. | Windows VM smoke test and review of the legacy latency tools. |
| `Security` | Keep the integration README and preserve GNS3 provenance in a handoff. The legacy Docker tree is separate, contains capture output and contains checked-in private keys. | Owner confirms where the keys were trusted, rotates any trusted keys, and verifies capture provenance. |
| `Net-Guard` | Keep the evaluated serving bundle and document the run index and model conflict. Three PR #13 tests fail with `BundleError: Feature/serving implementation differs from the evaluated release`. The legacy tree contains a lab backup, generated output and private keys. | Capture access, verified drop statistics and hashes, model training with the serving extractor, independent evaluation and a model-owner decision on candidate promotion. |
| `eval/unknown-attack-eval` | Transfer the valid session-schema correction and reject duplicate PCAP checksums. Keep the closed-set training default. Opt-in unseen labels must be absent from training and calibration, present in the independent test set and excluded from default promotion. | Replay the team's captures to reproduce research metrics. The legacy manifest builder hardcodes actor subnets and a zero drop count, so its generated manifests are insufficient provenance by themselves. |

The draft PRs are stacked on #15 to keep their diffs independently reviewable. PR #13 stays open for its author and model owners. No PR was merged during this audit.

## Verification

| Check | Result |
|---|---|
| PR #15 and drafts #17–#21 | GitHub `tests` passed. The manual isolated demo job was skipped. |
| Combined candidate | 122 application tests passed and one legacy-candidate test skipped when run with the local original Isolation Forest. The standalone worktree without that artifact gave 120 passed and three skips. |
| PR policy, Actions and rulesets | 11 policy tests passed. `actionlint` passed. Seven disabled ruleset templates passed validation against the official REST create-ruleset request schema. |
| Post-squash rehearsal | Verified the exact task patch for all six stacked branches using #15's restore commit as the explicit merge base. A plain merge of the simulated squash produced false conflicts in #16. |
| Build and dependency checks | `pip check`, Python compilation, Docker Compose configuration validation and the runtime Docker build passed. `pip-audit` reported no known vulnerabilities for the pinned Python requirements. |
| Isolated runtime smoke | The sensor reported `capturing`, benign HTTP returned 200 and the API showed stored `ml` and `syslog` events using the rebuilt runtime. No production endpoints were involved. |
| Secret and artifact checks | Gitleaks flagged a PAT-shaped notebook value twice across remote history, six private-key findings on the legacy lab lines, and an `asttokens` Conda pin that was verified as a false positive. Gitleaks found no leaks in the exported tracked tree of the sanitized combined candidate. Credential owners must confirm revocation or rotation. Historical refs and backups retain the original evidence. |
| Model research and release | Independent replay of the legacy captures, Staging acceptance and production promotion remain pending. |

Commands used for the audit include `git fetch --prune --tags origin '+refs/pull/*/head:refs/audit/origin/pull/*'`, `git ls-remote --symref origin`, `git bundle create … --all`, `git bundle verify`, `git clone --mirror`, `git merge-base`, `git merge-tree --write-tree --name-only`, `git diff --quiet b44ebfb origin/fix/GH-14-restore-reverted-integration`, `gh pr view`, and `gh api` for repository and failed job logs. Validation used `make test PYTHON=.venv/bin/python`, `pytest -q -rs -p no:cacheprovider` with `IF_MODEL_PATH`, `python3 -I -m unittest discover -s .github/scripts`, `actionlint .github/workflows/*.yml`, `python -m compileall`, `python -m pip check`, and `docker build -t netguard-runtime:gh14-migration-review -f Dockerfile .`. The smoke used a separate Compose project, the integration Compose file and a local override pointing to the rebuilt runtime.

For the full file inventory, `git diff --name-status origin/fix/GH-14-restore-reverted-integration...<task-branch>` lists the exact paths for each stacked PR. #17 changes the syslog parser and its regression suite. #18 changes the schedule merger, trainer and manifest test. #19–#21 add three handoff files. #16 contains the approved Word file, Markdown rendering and figures, contributor guide, PR template, rulesets, policy code and tests, Actions workflows, README, rollout checklist, migration guide and report. #15 restores the PR #10 inventory with one notebook credential redacted.

## Rollout and release gates

1. Confirm the notebook credential has been revoked or is already invalid. Obtain independent approval on #15 and squash-merge it with green checks. Follow the tested [stacked-branch synchronization procedure](repository-settings-checklist.md#synchronize-a-stacked-branch-after-15) before retargeting #16. Verify the resulting PR diff, rerun checks and obtain independent approval.
2. Retarget and review #17 and #20 for the collector, #21 and #19 for capture provenance, and #18 for evaluation. Keep the source refs throughout. Revalidate the combined `develop` head after merging.
3. Have the repository owner apply the [settings checklist](repository-settings-checklist.md). The active account has Write access. Rulesets, CODEOWNERS, default branch, merge options, head cleanup, environments and scanning settings remain pending.
4. Confirm credentials and capture provenance, independently rerun the evaluation, and record QA acceptance, the immutable artifact digest and the approved version. Cut a release branch from validated `develop`. A release PR to `main` requires the standard's release approvals, checks and staging sign-off.
