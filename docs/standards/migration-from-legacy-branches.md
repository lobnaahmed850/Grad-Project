# Migration from legacy branches

Every branch that existed before ENG-SCM-001 was **kept exactly as it was**: nothing was renamed,
rewritten or deleted. A full backup bundle of all 16 refs was taken on 2026-12-16 before any change
(kept locally, outside the repository). Branch owners move their work over at their own pace.

Counts below were measured with `git rev-list --count origin/main..origin/<branch>`. The conflict column
comes from a dry run (`git merge-tree --write-tree`) of each branch into `develop` plus PR #15, which
writes nothing to any branch.

| Legacy branch | Commits not in `main` | Dry-run merge into `develop` + #15 | Recommended action |
|---------------|----------------------:|------------------------------------|--------------------|
| `AI` | 0 | n/a | History retained. Relevant content is part of the restoration. |
| `RF` | 0 | n/a | History retained. Relevant content is part of the restoration. |
| `engineering/integrated-netguard` | 0 | n/a | Its content is the base of the restoration. |
| `eval/unknown-attack-eval` | 6 | Merges cleanly | PR #18 integrates the manifest schema fix and guarded unseen-label evaluation. Generated research artifacts stay on the original branch pending replay. |
| `Security` | 5 | Conflicts in `README.md` | PR #21 preserves the GNS3 handoff in separate documentation. The legacy lab needs credential and capture review. |
| `Shahinda` | 10 | Conflicts in `windows/` (NXLog integration and load test) | PR #20 adapts Windows forwarding to the shared normalizer. Historical logs and load testing stay on the original branch pending review. |
| `Lobna` | 15 | Conflicts in `README.md`, `logic.py` | PR #17 ports RIP debug support into the shared normalizer and covers it with regression tests. |
| `Net-Guard` | 14 | Conflicts in `models/releases/lab-v3/*`, `reports/lab-v3/*`, `tools/train_release.py` | PR #19 records capture provenance. PR #13 remains open on its original branch. Candidate promotion requires a compatible independently validated bundle. |

The original branches remain as recovery references. A squash merge transfers a reviewed patch and does not make the source commits ancestors of `develop`.

## How an owner moves a branch (safe, nothing lost)

1. Open an issue for the work and note its number, for example `#31`, so the ticket is `GH-31`.
2. Pick the standard name, `type/GH-31-short-description` (see the table in the standard, section 4).
3. Cut a task branch from `develop`. Inspect the legacy diff before staging individual contributions:

   ```bash
   git fetch origin
   git switch -c feature/GH-31-review-legacy-work origin/develop
   git log --oneline origin/develop..origin/Lobna
   git diff origin/develop...origin/Lobna
   ```

4. Port the reviewed changes into the maintained implementation. Check for credentials, generated files, and runtime compatibility before staging and running tests.

5. Open a PR with **base: develop**, title `type(scope): summary [GH-31]`, fill in the template.
6. Get one independent approval and green checks, then **Squash and merge**.
7. Record the original SHA and the PR in #14. Keep the original branch and backups through the migration.

## Rules while migrating

- Keep all legacy branch refs during this migration.
- Do not merge another person's unfinished branch into yours.
- Large files (pcaps, datasets, big models) are not added to Git; list them in
  [`../large-files.md`](../large-files.md).
- Local-only branches that contain files kept off GitHub (for example agent instruction files) must never be pushed.
