# Branch cleanup inventory (2026-12-16)

**Nothing has been deleted.** A branch is deleted only when the repository owner approves it in
[#14](https://github.com/lobnaahmed850/Grad-Project/issues/14) and its content is shown as preserved
here. Every ref below is also stored in the local bundle backups under `../backups/`.

| Branch | SHA | Content preserved in | Recommendation |
|---|---|---|---|
| `main`, `develop` | `19ef815` | Permanent | Keep |
| `fix/GH-14-restore-reverted-integration` (#15) | `37c57c6` | Itself until merged | Delete after merge |
| `feature/GH-14-integrate-netguard-lab` (#22) | `b93ad79` | Itself until merged | Delete after merge |
| `fix/GH-14-isolate-unseen-evaluation` (#18) | `2f6f498` | Itself until merged | Delete after merge |
| #17's syslog branch | `0da4fa9` | Itself until merged | Delete after merge |
| `docs/GH-14-adopt-workflow-standard` (#16) | latest head | Itself until merged | Delete after merge |
| `chore/GH-14-ruff-safe-fixes` (#23) | `e2ff2d9` | Itself until merged | Delete after merge |
| Branches of closed PRs #19, #20 and #21 | `2c1aef8`, `ff2a19c`, `c1fb64b` | #22 and #17 | Delete after #22 and #17 merge, with owner approval |
| `AI` | `0c4d86c` | Ancestor of #15 | Delete after owner approval |
| `RF` | `48a3b3e` | Ancestor of #15 | Delete after owner approval |
| `engineering/integrated-netguard` | `60b7d67` | Ancestor of #15 | Delete after owner approval |
| `eval/unknown-attack-eval` | `b39cb2b` | Ancestor of #18 | Delete after #18 merges and Mariam confirms |
| `Net-Guard` | `7296671` | Merged by #22 (keys excluded) | **Keep**: incident record for the leaked keys |
| `Security` | `ff58bf0` | Ported by content in #22 | **Keep** for the same reason |
| `Lobna` | `9afe8ff` | Ported by content in #17 (raw logs not ported) | Keep until Lobna confirms |
| `Shahinda` | `04883fb` | Ported by content in #17 | Keep until Shahinda confirms |

Local only, always keep: `backup/before-agent-file-removal`, the `grad-project-ml-fix` worktree and
`../backups/`.

To delete an approved branch, first record its SHA in #14, then run `git push origin --delete <branch>`.
It can be restored with `git push origin <sha>:refs/heads/<branch>`.
