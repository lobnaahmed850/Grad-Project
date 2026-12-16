# Migration from legacy branches

Every branch that existed before ENG-SCM-001 was **kept exactly as it was**: nothing was renamed,
rewritten or deleted. A full backup bundle of all 16 refs was taken on 2026-12-16 before any change
(kept locally, outside the repository). Branch owners move their work over at their own pace.

Counts below were measured with `git rev-list --count origin/main..origin/<branch>`. The conflict column
comes from a dry run (`git merge-tree --write-tree`) of each branch into `develop` plus PR #15, which
writes nothing to any branch.

| Legacy branch | Commits not in `main` | Dry-run merge into `develop` + #15 | Recommended action |
|---------------|----------------------:|------------------------------------|--------------------|
| `AI` | 0 | n/a | Fully contained in history. Retire after #15 is merged. |
| `RF` | 0 | n/a | Fully contained in history. Retire after #15 is merged. |
| `engineering/integrated-netguard` | 0 | n/a | Its content is the base of the restore in #15. Retire after #15 is merged. |
| `eval/unknown-attack-eval` | 6 | Merges cleanly | Rename or open a PR into `develop`. PR #10 content is restored by #15. |
| `Security` | 5 | Conflicts in `README.md` | Owner resolves on a `merge/` branch, then opens a PR. |
| `Shahinda` | 10 | Conflicts in `windows/` (NXLog integration and load test) | Owner resolves, then opens a PR. Those files were deleted on `main` earlier. |
| `Lobna` | 15 | Conflicts in `README.md`, `logic.py` | Owner resolves, then opens a PR. |
| `Net-Guard` | 14 | Conflicts in `models/releases/lab-v3/*`, `reports/lab-v3/*`, `tools/train_release.py` | Owner resolves. Open PR #13 targets `main`; retarget it to `develop`. |

"Retire" means: delete only after the owner confirms and after `git merge-base --is-ancestor origin/<branch> origin/develop`
prints success. Never delete a branch that still has commits not reachable from `develop`.

## How an owner moves a branch (safe, nothing lost)

1. Open an issue for the work and note its number, for example `#31`, so the ticket is `GH-31`.
2. Pick the standard name, `type/GH-31-short-description` (see the table in the standard, section 4).
3. Create the new name at the **same commit**. The old branch stays until step 7:

   ```bash
   git fetch origin
   git push origin origin/Lobna:refs/heads/feature/GH-31-lobna-work
   git switch -c feature/GH-31-lobna-work origin/feature/GH-31-lobna-work
   ```

4. Bring it up to date with `develop` **on your own branch** and resolve conflicts by combining both sides
   (standard, section 11.3). For a large conflict, do it on a temporary `merge/<topic>` branch:

   ```bash
   git fetch origin
   git merge origin/develop
   git status && git diff --name-only --diff-filter=U
   # edit the files, remove conflict markers
   git add <files> && git commit
   make test
   git push
   ```

5. Open a PR with **base: develop**, title `type(scope): summary [GH-31]`, fill in the template.
6. Get one independent approval and green checks, then **Squash and merge**.
7. Only after the PR shows **Merged**, delete the old branch name:
   `git push origin --delete Lobna` (the new name and `develop` still hold every commit).

## Rules while migrating

- Do not force-push, rebase and force-push, or delete a legacy branch before step 7.
- Do not merge another person's unfinished branch into yours.
- Large files (pcaps, datasets, big models) are not added to Git; list them in
  [`../large-files.md`](../large-files.md).
- Local-only branches that contain files kept off GitHub (for example agent instruction files) must never be pushed.
