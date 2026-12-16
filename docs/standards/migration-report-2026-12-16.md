# Grad-Project workflow migration

December 16, 2026 · Tracking issue #14 · **Conditional GO for review. Production release remains blocked.**

> The first four sections record the first migration pass. Where they differ from
> [Final reconciliation](#final-reconciliation) at the end of this file (for example
> the status of #13 and #19–#21), the final section is authoritative.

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

## Final reconciliation

Second pass on December 16, 2026, started after a report that a team member had uploaded more work.

### Remote state

All remote refs were fetched again and compared with `grad-project-reconcile-20261216T131254Z.remote-refs`. Every developer branch (`AI`, `RF`, `Lobna`, `Shahinda`, `Security`, `Net-Guard`, `eval/unknown-attack-eval`, `engineering/integrated-netguard`) is at the same commit as in that backup. The only changed or new refs are the integration branches pushed in this pass. **No new teammate upload was found on GitHub.** If more work exists, it has not been pushed to this repository.

Final backup: `../backups/grad-project-final-20261216T140129Z.bundle`, with a `.sha256` and an `ls-remote` listing. `git bundle verify` passed, and it contains every branch and pull-request head. The only refs it omits are GitHub's synthetic `refs/pull/*/merge` commits. All earlier bundles remain, and the earlier reconcile bundle still passes its checksum.

### Pull requests

| PR | Branch → base | Final state | Contents |
|---|---|---|---|
| #15 | `fix/GH-14-restore-reverted-integration` → `develop` | Open, ready, CI green, **needs approval** | Restores PR #10's tree, with one notebook credential redacted |
| #22 | `feature/GH-14-integrate-netguard-lab` → #15 | Open, draft, CI green | Net-Guard lab rework and Security's unique work. Lab private keys are removed and generated per checkout |
| #18 | `fix/GH-14-isolate-unseen-evaluation` → #15 | Open, draft, CI green | Unknown-attack evaluation, including Mariam's seven later commits. Unseen labels are kept test-only |
| #17 | `fix/GH-14-preserve-routing-syslog` → #15 | Open, draft, CI green | Lobna's and Shahinda's collector work: parser 2.1.0 and a non-blocking UDP receiver |
| #16 | `docs/GH-14-adopt-workflow-standard` → #15 | Open, ready, CI and pr-policy green | Workflow standard, policy checks, documentation index, this report, reviewer guide, security checklist, release readiness, sync script |
| #23 | `chore/GH-14-ruff-safe-fixes` → #15 | Open, draft, CI green | Behavior-preserving Ruff fixes only; see [ruff triage](../code-quality/ruff-triage.md) |
| #13 | `Net-Guard` → `main` | Closed, superseded by #22 | |
| #19, #21 | Security and Net-Guard notes | Closed, superseded by #22 | |
| #20 | Windows forwarding | Closed, superseded by #17 | |

Merge order: **#15 → #22 → #18 → #17 → #16 → #23**. After each squash merge, synchronize the next PR with the [stacked-branch procedure](repository-settings-checklist.md#synchronize-a-stacked-branch-after-15), then retarget it to `develop`. The [reviewer guide](reviewer-guide-GH-14.md) has the per-PR evidence and risks.

### Standard version (v1.1 or v1.2)

The migration instructions referred to "ENG-SCM-001 v1.1". The approved Word file
(`ENG-SCM-001_v1.2_Approved.docx`, SHA-256 `2651c5dd…`) shows "Version: 1.2 · Status: Approved
(supersedes v1.1)". Its version table lists 1.1 as the original and 1.2 as the restructured approved
edition. The only "1.1" elsewhere is the generic `cp:version` property in the document metadata, left over
from its 2013 template. v1.2 is therefore authoritative. No policy text was changed.

### Preservation of developer work

| Source branch | How it is preserved in the combined tree |
|---|---|
| `AI`, `RF`, `engineering/integrated-netguard`, `eval/unknown-attack-eval` (`b39cb2b`) | Ancestors of the combined tree, so every commit is included |
| `Net-Guard` | Merged in #22. Its `lab-v3` bundle is archived as `models/archive/netguard-lab-v3/` |
| `Security` | Ported by content in #22: `localdata/*.csv` (`Benign-P1` checked by name; line endings renormalized), the GNS3 topology doc and the Drive link. Its older `lab/` snapshot is superseded by Net-Guard's |
| `Lobna` | Ported by content in #17: parsers, 2,938 real lab events (0 quarantined), the load generator report and attack scenarios |
| `Shahinda` | Ported by content in #17: NXLog/Snare parsing, Windows forwarding doc, 540 real events (0 quarantined) |

Some content is intentionally left out of the tree: raw historical logs, standalone duplicate collectors, the committed private keys and empty pcaps. These remain unchanged on their original branches and in the backups.

### Combined preview

The local preview applies #15, then merges #22, #18, #17 and #16, with 0 conflicts:

| Check | Result |
|---|---|
| `make test` (original Isolation Forest supplied) | 155 passed, 1 skipped (legacy candidate models absent) |
| PR-policy unit tests | OK |
| `compileall`, `pip check` | OK |
| `actionlint` | exit 0 |
| `pip-audit` | no known vulnerabilities |
| gitleaks on the exported tree | 0 findings |
| Both Compose configs | valid |
| Live `demo_integration.py` in the isolated lab | Passed. Benign FPR 0 (61 flows); recall: scan 1.0, flood 0.994, slow HTTP 1.0. ML and syslog shared ingestion, a 200-event outage drained, sensor restart OK, model `lab-v3` |

The `NETGUARD_TOKEN` value in `validate.yml` is a fixed CI placeholder for the isolated job, not a credential.

### Decisions that need an owner

- **Default model:** develop's `lab-v3` (`72b8156d`, the evaluated default) vs Net-Guard's `netguard-lab-v3` (`0973256c`, archived) vs `repro-v1` (`758bc9c1`, archived; cannot be served by the current `release.py`). Promoting an archived bundle requires retraining with the serving extractor and an independent evaluation.
- **Unknown-attack evaluation:** none of the six release records has a committed `model.joblib`. Mariam must say whether the files still exist.
- **Credential incident (open):** revocation of the notebook PAT is unconfirmed, and the private keys in `Net-Guard`/`Security` history must be treated as compromised and rotated wherever they were trusted. History has not been rewritten.
- **Repository settings (owner, Admin):** set the default branch to `develop`, plus rulesets, CODEOWNERS, merge methods and head-branch cleanup. See the [checklist](repository-settings-checklist.md).

### Branch cleanup inventory (nothing deleted)

| Branch | Status |
|---|---|
| Branches of closed #19, #20, #21 | Superseded; candidates for deletion after the merges, with owner approval |
| PR branches #15–#18, #22 | Delete after merge (auto-delete once enabled) |
| `AI`, `RF`, `Lobna`, `Shahinda`, `Security`, `Net-Guard`, `eval/unknown-attack-eval`, `engineering/integrated-netguard` | Keep until the owners confirm. All are recoverable from the backups |
| Local `backup/before-agent-file-removal`, `grad-project-ml-fix` worktree, `../backups/` | Keep |

### Release

`release/1.0.0` has not been cut. It needs a validated `develop` holding all six merges (#15, #22, #18, #17, #16, #23), the credential incident closed and the owner settings applied. The syslog load results come from loopback only, so a run on GNS3 or VMs is still needed. Status: **Conditional GO** for review and merge into `develop`. **No-go** for a production release.
