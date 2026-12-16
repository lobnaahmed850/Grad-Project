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
| Squash merging | Allowed, message = PR title | Allowed, default message | **Admin needed** (message) |
| Merge commits | Allowed | Allowed | OK |
| Delete head branches on merge | On | Off | **Admin needed** |
| Ruleset: `main` | PR, 2 approvals, code owner, checks, no force push, no delete, merge commit only | None (`main` is not protected) | **Admin needed** |
| Ruleset: `develop` | Same, 1 approval, squash and merge commit | None | **Admin needed** |
| Ruleset: `release/*` | PR, 2 approvals, checks, no force push | None | **Admin needed** |
| Ruleset: `hotfix/*` | No force push, restricted create and delete | None | **Admin needed** |
| Tag ruleset: `v*` | Release managers only; no update or delete | None | **Admin needed** |
| CODEOWNERS | Critical paths | None | Owner decision (names needed) |
| Environments | Development, Staging, Production | Not checked (needs Admin) | Open |
| Secret scanning, push protection, Dependabot, code scanning | On where available | Not visible without Admin | Open |
| PR template | Section 6 template | Added in `.github/pull_request_template.md` | Done |
| CI on PRs | Lint, build, unit tests | `validate.yml` scoped to `develop`, `main`, `release/**`, `hotfix/**`; `pr-policy.yml` added | Done, first run pending |

## Order to follow (so nothing breaks)

1. Merge PR #15 (restore of the reverted work) and the docs PR into `develop` with a reviewer who is not the author.
2. Confirm the `tests` check passes on `develop`. The rulesets below require a check named `tests`.
3. Set the default branch to `develop` **before** enabling the rulesets. Closing keywords (`Closes #n`) only work on the default branch.
4. Apply the repository options.
5. Add CODEOWNERS, then import the rulesets.
6. Ask each branch owner to follow [`migration-from-legacy-branches.md`](migration-from-legacy-branches.md).

## Commands for a repository admin

```bash
REPO=lobnaahmed850/Grad-Project

# Default branch, merge options, branch cleanup
gh repo edit "$REPO" --default-branch develop --enable-rebase-merge=false \
  --enable-squash-merge --enable-merge-commit --delete-branch-on-merge

# Squash commit message = pull request title
gh api -X PATCH "repos/$REPO" -f squash_merge_commit_title=PR_TITLE -f squash_merge_commit_message=BLANK

# Rulesets (files are in .github/rulesets/)
for f in main develop release hotfix tags; do
  gh api -X POST "repos/$REPO/rulesets" --input ".github/rulesets/$f.json"
done

# Secret scanning and push protection
gh api -X PATCH "repos/$REPO" \
  -F 'security_and_analysis[secret_scanning][status]=enabled' \
  -F 'security_and_analysis[secret_scanning_push_protection][status]=enabled'
```

The same rulesets can be imported in the web UI: **Settings, Rules, Rulesets, New ruleset, Import a ruleset**.

## Caveats about the ruleset files

- They were written from the standard's section 9 table and checked only as valid JSON. They were **not
  applied or tested against GitHub**, because that needs Admin. Import them and check the result in the UI.
- `bypass_actors` is empty on purpose. The standard limits bypass to *named* release and platform admins,
  so an owner has to add those people or teams. Until then, nobody can delete `release/*`, create `hotfix/*`
  or create `v*` tags except through a bypass entry.
- `require_code_owner_review` has no effect until a `CODEOWNERS` file exists. With a 2-approval rule on
  `main`, the team needs at least three people able to review.
- The required check is `tests` (the job in `validate.yml`). Add `pr-policy` after the legacy branches are
  migrated, because legacy names such as `Net-Guard` fail it by design.
- The optional merge queue for `develop` is not enabled.

## Why `main` looks empty today

PR #10 merged the integration work into `main` and PR #11 reverted it, leaving 2 files. The work was not
lost: PR #15 restores it into `develop` by reverting the revert, as section 8 of the standard advises. Until
it is merged and a first release is cut, `main` correctly holds nothing but the last released state.
