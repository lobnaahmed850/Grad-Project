# Repository settings checklist (ENG-SCM-001 section 9)

The standard says approving the document does not configure GitHub: repository owners must apply and
verify the settings. This page records what was **measured on 2026-12-16** and what is still open.

Everything below that needs the **Admin** role could not be applied by the engineer who prepared this
change, who has only **Write** access (`viewerPermission: WRITE`). Nothing here was applied; the commands
are ready to run by an owner.

## Current state versus the standard

| Area | Standard | Measured 2026-12-16 | Status |
|------|----------|---------------------|--------|
| `develop` branch | Permanent, cut once from `main` | Created from `main` at `19ef815` | Done |
| Default branch | `develop` | `main` | **Admin needed** |
| Rebase merging | Disabled | Enabled | **Admin needed** |
| Squash merging | Allowed, message = PR title | Allowed, commit or PR title plus commit messages | **Admin needed** (message) |
| Merge commits | Allowed | Allowed | OK |
| Delete head branches on merge | On | Off | **Admin needed** |
| Ruleset: `main` | PR, 2 approvals, code owner, checks, no force push, no delete, merge commit only | None (`main` is not protected) | **Admin needed** |
| Ruleset: `develop` | Same, 1 approval, squash and merge commit | None | **Admin needed** |
| Ruleset: `release/*` | PR, 2 approvals, checks, no force push | None | **Admin needed** |
| Ruleset: `hotfix/*` | No force push, restricted create and delete | None | **Admin needed** |
| Tag ruleset: `v*` | Release managers only; no update or delete | None | **Admin needed** |
| CODEOWNERS | Critical paths | None | Owner decision (names needed) |
| Environments | Development, Staging, Production | REST API returned an empty list | **Admin needed** |
| Secret scanning, push protection, Dependabot, code scanning | On where available | Not visible without Admin | Open |
| PR template | Section 6 template | Added in `.github/pull_request_template.md` | Done |
| CI on PRs | Lint, build, unit tests | `validate.yml` scoped to `develop`, `main`, `release/**`, `hotfix/**`; `pr-policy.yml` added | Done, first run pending |

## Order to follow (so nothing breaks)

1. Obtain independent approval and passing checks before squash-merging #15. Synchronize each stacked branch using the procedure below, push, then retarget it to `develop`. Verify each diff and get fresh reviews for changed heads.
2. In **Settings → General → Pull Requests**, disable automatic deletion during the migration so stacked PR bases remain reachable. Keep squash and merge commits available. Set the squash title to PR title and the message to blank.
3. In **Settings → General → Default branch**, select `develop` after the restoration. Closing keywords take effect only on the default branch.
4. Have the repository owner confirm the maintainers in [`CODEOWNERS.proposed`](CODEOWNERS.proposed), which was derived from commit authorship, and copy it to `.github/CODEOWNERS` through a reviewed PR. Every path lists at least two owners, so no author has to wait on themselves.
5. Import each disabled ruleset in **Settings → Rules → Rulesets → New ruleset → Import a ruleset**. Add the named actors to the scoped release and hotfix controls. Check the actual GitHub Actions `tests` and `pr-policy` contexts, approvals and review settings before activation. Keep ownership and merge-method checks anchored in rulesets and reviews. GitHub allows both squash and merge commits on `develop` so reviewers select the method based on the PR type.
6. Create **Development**, **Staging**, and **Production** under **Settings → Environments**. Assign Production reviewers, restrict its deployment refs to the approved branch and version tags, and configure environment credentials and deployment concurrency once deployment automation exists.
7. Turn on automatic head-branch deletion after migrating stacked PRs and confirming that release and hotfix branches survive until their back-merges. Record results in #14.

## Synchronize a stacked branch after #15

A squash keeps #15's tree but changes its ancestry. A plain merge of `develop` into a stacked branch can
then produce false add/add conflicts in files that #15 reintroduced.
[`.github/scripts/sync_stacked_pr.sh`](../../.github/scripts/sync_stacked_pr.sh) merges with the reviewed
restore commit `37c57c6` as the explicit merge base. This also works after later stacked PRs have been
merged. The script refuses to run when the tree is dirty, the branch is not stacked on #15, the merge
conflicts, or the result would differ from `develop` outside the branch's own files. It never pushes.
It needs Git 2.40 or later for `merge-tree --merge-base`.

```bash
git switch <task-branch> && git pull --ff-only
# The script is added by #16, so branches merged before it do not contain it yet:
git show origin/docs/GH-14-adopt-workflow-standard:.github/scripts/sync_stacked_pr.sh > /tmp/sync_stacked_pr.sh
bash /tmp/sync_stacked_pr.sh                  # optional argument: the develop ref, default origin/develop
git diff --stat origin/develop...HEAD         # must list only the PR's files
git push origin HEAD
gh api -X PATCH repos/lobnaahmed850/Grad-Project/pulls/<number> -f base=develop
gh pr ready <number>                          # if it is a draft
```

The full chain (#15 → #22 → #18 → #17 → #16 → #23) was rehearsed on 2026-12-16 against simulated
squashes. Every step succeeded, and the final tree equalled the combined preview. If the script reports
conflicts, integrate the intervening changes through a normal reviewed merge instead.

## Commands for a repository admin

```bash
REPO=lobnaahmed850/Grad-Project

# Default branch, merge options, branch cleanup
gh repo edit "$REPO" --default-branch develop --enable-rebase-merge=false \
  --enable-squash-merge --enable-merge-commit

# Squash commit message = pull request title
gh api -X PATCH "repos/$REPO" -f squash_merge_commit_title=PR_TITLE -f squash_merge_commit_message=BLANK

# Import each disabled ruleset once; review existing names and IDs before creating.
gh api "repos/$REPO/rulesets" --jq '.[] | [.id, .name, .enforcement] | @tsv'
for f in main develop release release-deletion hotfix tags tag-creation; do
  gh api -X POST "repos/$REPO/rulesets" --input ".github/rulesets/$f.json"
done

# After owner assignment and successful migration checks, activate each reviewed ruleset by ID.
gh api -X PUT "repos/$REPO/rulesets/$RULESET_ID" -f enforcement=active

# After stacked PRs are retargeted and release/hotfix cleanup controls are verified.
gh repo edit "$REPO" --delete-branch-on-merge

# Secret scanning and push protection
gh api -X PATCH "repos/$REPO" \
  -F 'security_and_analysis[secret_scanning][status]=enabled' \
  -F 'security_and_analysis[secret_scanning_push_protection][status]=enabled'
```

The same rulesets can be imported in the web UI: **Settings, Rules, Rulesets, New ruleset, Import a ruleset**.

## Caveats about the ruleset files

- The templates are validated against GitHub's REST request schema and start disabled. The account has Write access. Server-side acceptance and enforcement require an owner.
- Set named release actors before activating `release-deletion`, `hotfix` and `tag-creation`. Keep the `release` and `tags` bypass lists empty. Ruleset bypass applies to the entire ruleset, so separate scopes preserve release review gates and version tag immutability.
- `require_code_owner_review` has no effect until a `CODEOWNERS` file exists. With a 2-approval rule on
  `main`, the team needs at least three people able to review.
- The templates stage `tests` (the job in `validate.yml`). Add `pr-policy` after the legacy branches are migrated and the actual check context is verified. Confirm a release and hotfix can pass the allowed integration paths before activation.
- The optional merge queue for `develop` is not enabled.

## Why `main` looks empty today

PR #10 merged the integration work into `main` and PR #11 reverted it, leaving two tracked files. PR #15 restores the original tree and removes an embedded credential from a notebook in a separate commit. The checked repository has no published version tags. Treat `main` as the stable ref while restoration and release validation proceed.
