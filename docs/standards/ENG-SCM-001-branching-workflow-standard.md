> **Source of truth:** this is a Markdown rendering of the approved Word document [`ENG-SCM-001_v1.2_Approved.docx`](ENG-SCM-001_v1.2_Approved.docx). If the two ever differ, the `.docx` wins. Repository-specific adaptations (ticket IDs, CI checks, current GitHub settings) are in [`../../CONTRIBUTING.md`](../../CONTRIBUTING.md) and [`repository-settings-checklist.md`](repository-settings-checklist.md).

**Branching Strategy & Development Workflow Standard**

Document ID: ENG-SCM-001 \| Version: 1.2 \| Status: Approved (supersedes v1.1)

Owner: Engineering / DevOps \| Applies to: every GitHub repository that uses this workflow

# 1. Purpose and scope

This standard defines how we create, review, integrate, release and maintain code in GitHub. It applies to developers, reviewers, QA, release managers and platform engineers.

We use a **GitFlow-based model** with two protected long-lived branches, main and develop. This is our internal convention, not a GitHub requirement. Teams practicing continuous delivery may adopt trunk-based development through a documented exception (Section 13).

| If you are a…             | Read first                                                            |
|---------------------------|-----------------------------------------------------------------------|
| Developer                 | 4 Naming · 5 Daily workflow · 11 Worked examples · 12 Quick reference |
| Reviewer / code owner     | 6 Pull requests and reviews                                           |
| QA / release manager      | 7 Releases · 8 Hotfixes and rollback                                  |
| Repository admin / DevOps | 9 Repository setup                                                    |

**MUST** means required, **SHOULD** means recommended unless there is a good reason, **MAY** means optional.

# 2. Core rules

Every change follows the same auditable path from ticket to production:

![Chevron flow: ticket, branch, commit, pull request, CI checks, review, merge, release and tag, deploy](img/fig01.png)

**Figure 1.** *Change lifecycle at a glance — every change follows the same auditable path*

- Every change to main, develop or release/\* **MUST** go through a pull request (PR).

- Every change **MUST** be linked to a work item (PROJ-…) or an incident (INC-…).

- Required CI checks and an independent approval **MUST** pass before merge. Authors never approve their own work.

- Never force-push, reset or delete main or develop, and never bypass branch protection — urgency included.

- Production releases **MUST** carry a semantic version tag, be built once, and be promoted as the same artifact.

- Secrets **MUST NOT** be committed. If one is committed, treat it as leaked: rotate it first, then remove it. Deleting it from Git history does not make it safe again.

# 3. Branch model

| Branch                                         | Purpose                                                     | Created from | Merges into                               | Lifetime                   |
|------------------------------------------------|-------------------------------------------------------------|--------------|-------------------------------------------|----------------------------|
| main                                           | Released code. Every commit is a tagged release or hotfix.  | —            | —                                         | Permanent                  |
| develop                                        | Integration of the next release. Repository default branch. | main (once)  | Cut into release/\*                       | Permanent                  |
| feature/\* fix/\* refactor/\* docs/\* chore/\* | One task each                                               | develop      | develop                                   | Until merged               |
| release/x.y.z                                  | Stabilize one release for QA                                | develop      | main, then develop                        | Until both merges are done |
| hotfix/\*                                      | Urgent production fix                                       | main         | main, then develop and any active release | Until merged               |

![Git graph with lanes for main, hotfix, release, develop and feature branches and tags v1.3.2, v1.4.0, v1.4.1](img/fig02.png)

**Figure 2.** *Branch model over time — permanent main and develop, temporary task, release and hotfix branches*

> **Note:** Environments (Development, Staging, Production) are deployment targets, not branches. There is no permanent staging branch.

## Allowed integration paths

![Diagram of branches and the PRs and cuts allowed between them](img/fig03.png)

**Figure 3.** *Allowed integration paths between branch types*

- Task branches → develop: PR, squash merge.

- develop → release/x.y.z: cut a new branch (no PR).

- release/x.y.z → main: PR, merge commit. Then release/x.y.z → develop: back-merge PR, merge commit.

- main → hotfix/\*: cut a new branch. hotfix/\* → main: PR, merge commit. Then back-merge into develop and any active release/\*.

> **Do not:** merge develop directly into main, merge unfinished work into main or a release, or merge another developer’s unfinished branch into yours. If a back-merge conflicts, resolve it on a temporary branch (for example merge/release-1.4.0-into-develop) and open the PR from there.

# 4. Naming conventions

## Branch names

Format: type/TICKET-short-description in lowercase kebab-case. The ticket ID may keep its tracker’s uppercase format. No spaces, personal names or vague names such as test2 or fix-stuff.

| Type     | Use for                             | Example                        |
|----------|-------------------------------------|--------------------------------|
| feature  | New functionality                   | feature/PROJ-123-user-login    |
| fix      | A defect that is not in production  | fix/PROJ-124-email-validation  |
| refactor | Code change with no behavior change | refactor/PROJ-125-auth-service |
| docs     | Documentation only                  | docs/PROJ-126-api-guide        |
| chore    | Build, CI, dependencies, tooling    | chore/PROJ-127-update-pipeline |
| release  | Release stabilization               | release/1.4.0                  |
| hotfix   | Production incident                 | hotfix/INC-42-token-expiry     |

## Commit messages

Use **Conventional Commits**: type(scope): summary — the summary is imperative (“add”, not “added”), lowercase, with no trailing period.

![Commit message feat(api)!: change response schema annotated with type, scope, breaking marker and summary](img/fig04.png)

**Figure 4.** *Anatomy of a Conventional Commit message*

```text
feat(auth): add login endpoint
fix(api): handle expired token
refactor(core): simplify validation
docs(readme): update setup instructions
feat(api)!: change response schema
```

Other types: test, chore, build, ci, perf, revert. Mark breaking changes with ! or a BREAKING CHANGE: footer.

> **Note:** Task PRs are squash-merged, so the **PR title becomes the commit on develop**. PR titles MUST follow the same format, for example feat(auth): add login endpoint \[PROJ-123\]. Commits on your own branch should still be clear, but only the PR title is kept.

# 5. Daily development workflow

This is the complete loop for every task, from an up-to-date develop to a merged pull request.

![Eight-step developer workflow with a loop back when CI fails or changes are requested](img/fig05.png)

**Figure 5.** *Daily development workflow — eight steps from an up-to-date develop to a squash-merged PR*

### Step 1 · Update develop

```bash
git switch develop
git pull --ff-only origin develop
```

### Step 2 · Create your task branch

```bash
git switch -c feature/PROJ-123-user-login
```

### Step 3 · Implement and test

Make the change and add or update tests. Run the project’s lint, build and tests locally before every push.

### Step 4 · Commit and push

```bash
git status
git diff
git add <specific-files>
git diff --cached
git commit -m "feat(auth): add login endpoint"
git push -u origin feature/PROJ-123-user-login
```

Stage specific files rather than everything. Never stage credentials, build output or unrelated files — use .gitignore. After the first push, a plain git push is enough. Push only to your own task branch.

### Step 5 · Stay in sync with develop

```bash
git fetch origin
git merge origin/develop
# resolve any conflicts, then run lint, build and tests again
git push
```

Merging develop into your branch is the default. You **MAY** rebase a branch that only you work on; if it was already pushed, use git push --force-with-lease, never --force.

### Step 6 · Open a pull request

On GitHub choose **base: develop** and **compare: your branch**. Fill in the PR template (Section 6), link the ticket and request reviewers. Open a **draft PR** if you want early feedback.

### Step 7 · Pass CI and review

If CI fails or a reviewer requests changes, push fixes to the **same branch** — the PR updates automatically. Do not open a second PR for the same change. New commits dismiss earlier approvals, so get a fresh approval before merging.

### Step 8 · Squash merge and clean up

With approval and green checks, click **Squash and merge**. GitHub deletes the remote branch automatically (Section 9). Then clean up locally:

```bash
git switch develop
git pull --ff-only origin develop
git branch -d feature/PROJ-123-user-login
git fetch --prune
```

> **Note:** After a squash merge, git branch -d may refuse because your original commits are not in develop. Confirm the PR shows **Merged**, then use git branch -D.

# 6. Pull requests and reviews

## PR template

```text
Title: feat(auth): add login endpoint [PROJ-123]
Summary: what changed and why
Linked: Closes #123 / PROJ-123
Changes: components affected
Tests: what was run; screenshots for UI changes
Risk: security, data migration and deployment impact
Rollback: how to undo it, if applicable
```

> **Note:** Closing keywords such as Closes \#123 close the issue automatically only when the PR merges into the repository’s **default branch**. Set develop as the default branch (Section 9).

## Merge requirements

| Target branch | Approvals                 | Also required                                                                      |
|---------------|---------------------------|------------------------------------------------------------------------------------|
| develop       | 1 independent approval    | Required checks pass · conversations resolved · branch up to date (or merge queue) |
| release/\*    | 2, including a code owner | Same as develop · stabilization fixes only                                         |
| main          | 2, including a code owner | Same as develop · release and hotfix PRs only                                      |

![Sequence of PR gates and two cards explaining squash versus merge commit](img/fig06.png)

**Figure 6.** *Pull request merge gates and merge-method rules*

## What reviewers check

- **Correctness** — does it do what the ticket asks, with tests that prove it?

- **Security** — input handling, authentication, secrets, new dependencies.

- **Maintainability** — readable, focused, no unrelated changes.

- **Compatibility** — API contracts and database migrations.

- **Operations** — configuration, monitoring and how to roll it back.

## Merge methods

**Task PRs → Squash and merge.** One clean commit per task on develop.

**Release, hotfix and back-merge PRs → Create a merge commit.** This preserves shared history between long-lived branches. Squashing or rebasing these PRs makes main and develop drift apart and causes the same conflicts again and again. Enforce this per branch with the ruleset “allowed merge methods” setting (Section 9).

# 7. CI/CD and releases

## What runs when

| Trigger              | Pipeline                                                            | Environment                                            |
|----------------------|---------------------------------------------------------------------|--------------------------------------------------------|
| Task PR              | Lint, build, unit tests, security scans, relevant integration tests | None — checks only                                     |
| Merge to develop     | Build an immutable artifact and record its digest                   | Development · smoke tests                              |
| Update to release/\* | Build the release candidate                                         | Staging · regression and acceptance tests              |
| Merge to main + tag  | Promote the verified candidate by digest (no rebuild)               | Production after approval · smoke tests and monitoring |

![Triggers mapped to pipelines and Development, Staging and Production environments](img/fig07.png)

**Figure 7.** *CI/CD triggers, pipelines and environment promotion*

- **Build once, promote the same artifact.** If the merge to main changes the code that was tested (for example, a hotfix landed on main in the meantime), rebuild and re-validate before production.

- Production deployments require approval through a protected GitHub environment.

- Store secrets per environment, use least-privilege credentials, and allow only one production deployment at a time.

## Release procedure

![Git graph of release 1.4.0 with a staging fix, merge to main, tag, back-merge and branch deletion](img/fig08.png)

**Figure 8.** *Release lifecycle for v1.4.0 — the six numbered steps below*

### 1 · Cut the release branch (release manager)

```bash
git switch develop
git pull --ff-only origin develop
git switch -c release/1.4.0
git push -u origin release/1.4.0
```

The release scope is now frozen. Only stabilization fixes enter this branch; new features keep going to develop.

### 2 · Fix staging defects on the release branch (developer)

```bash
git fetch origin
git switch -c fix/PROJ-301-checkout-timeout origin/release/1.4.0
# implement and test the fix
git commit -m "fix(checkout): handle request timeout"
git push -u origin fix/PROJ-301-checkout-timeout
```

Open the PR with **base: release/1.4.0**. Each merged fix rebuilds the candidate and QA re-tests Staging.

### 3 · QA sign-off

QA accepts the candidate on Staging. Record the approved commit SHA and artifact digest.

### 4 · Merge to main, tag and deploy (release manager)

Open PR release/1.4.0 → main and merge it with a **merge commit**. Then tag that exact merge commit:

```bash
git fetch origin
git log -1 origin/main # confirm this is the release merge commit
git tag -a v1.4.0 <release-merge-sha> -m "Release 1.4.0"
git push origin v1.4.0
```

The pipeline promotes the validated artifact to Production after approval. Publish a GitHub Release with notes, the artifact digest, known issues and migration steps.

### 5 · Back-merge into develop

Open PR release/1.4.0 → develop and merge it with a merge commit, so the release fixes are not lost.

### 6 · Delete the release branch

Delete release/1.4.0 only after both merges (steps 4 and 5) are complete.

> **Do not:** move, delete or reuse a published tag. If a release is wrong, publish a new version.

## Version numbers

![Version v1.4.0 split into MAJOR, MINOR and PATCH with examples](img/fig09.png)

**Figure 9.** *Semantic Versioning — which number changes and when*

Tags use vMAJOR.MINOR.PATCH. Increase **MAJOR** for incompatible API changes, **MINOR** for backward-compatible features and **PATCH** for backward-compatible fixes. Pre-releases add a suffix, for example v1.5.0-rc.1.

# 8. Hotfixes and rollback

Production incidents still require traceability, independent review and a controlled deployment. Urgency never authorizes bypassing branch protection.

## Hotfix

![Decision tree: if main matches the deployed tag use the normal hotfix path, otherwise the emergency candidate path](img/fig10.png)

**Figure 10.** *Hotfix decision path*

### Normal case — main matches production

```bash
git switch main
git pull --ff-only origin main
git switch -c hotfix/INC-42-token-expiry
# implement the minimal fix and a regression test
git commit -m "fix(auth): correct token expiry"
git push -u origin hotfix/INC-42-token-expiry
```

- Open a PR to main; get expedited independent approvals and passing checks; merge with a merge commit.

- Tag the merge commit with the next patch version (v1.4.1) and deploy through the pipeline.

- Back-merge the hotfix into develop and any active release/\* branch through PRs, so the fix is not lost in the next release.

- Delete the hotfix branch and record the incident and verification results.

### Main is ahead of production

If main already contains changes that are not deployed, do not branch from main. The release manager branches from the deployed tag instead:

```bash
git fetch origin --tags
git switch -c hotfix/INC-42-token-expiry v1.4.0
```

Build, validate and deploy that candidate through the approved emergency pipeline, tag it v1.4.1, then bring the fix into main, develop and affected release branches through reviewed PRs. Never ship unreleased main changes as part of a hotfix.

## Rollback

![Two swimlanes: pipeline redeploys known-good artifact; Git restores source with a revert PR](img/fig11.png)

**Figure 11.** *Rollback — restore the running system first, then restore the source*

- **Stop promotion** of the bad version.

- **Check database migrations.** If the new version made changes the old version cannot run against, roll forward with a fix instead of rolling back.

- **Redeploy the last known-good artifact** through the authorized pipeline. Rolling back is a deployment action, not a Git action.

- **Restore the source** with a reviewed revert PR to main, then synchronize develop and active releases. Release a new version (for example v1.4.2) once corrected.

```bash
git fetch origin
git switch -c hotfix/INC-43-revert-token-fix origin/main
git show --no-patch --pretty=raw <merge-sha> # confirm parent 1 is main
git revert -m 1 <merge-sha>
git push -u origin hotfix/INC-43-revert-token-fix
```

> **Note:** -m 1 is only for merge commits; revert a squash commit with plain git revert \<sha\>. To re-apply a reverted merge later, revert the revert — merging the original branch again will not bring the changes back.

> **Do not:** reset or force-push main, or move the v1.4.1 tag.

# 9. Repository setup

Approving this document does not configure GitHub. Repository owners **MUST** apply and verify these settings in each repository. Some features depend on the GitHub plan and repository visibility.

| Area                | Setting                                                                                                                                                                                                                                                                |
|---------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Default branch      | develop                                                                                                                                                                                                                                                                |
| Merge options       | Allow **squash** and **merge commits**; disable rebase merging. Squash commit message: default to the **pull request title**.                                                                                                                                          |
| Branch cleanup      | Turn on **Automatically delete head branches**. Release and hotfix branches whose rules block deletion are not deleted automatically; the release manager deletes them after the back-merge.                                                                           |
| Ruleset: main       | Require PR · 2 approvals · require code owner review · dismiss stale approvals · require approval of the most recent push · require conversation resolution · required status checks · block force pushes · restrict deletion · allowed merge method: **merge commit** |
| Ruleset: develop    | Same as main, but 1 approval · allowed merge methods: **squash** (task PRs) and **merge commit** (back-merges) · optional merge queue                                                                                                                                  |
| Ruleset: release/\* | Require PR · 2 approvals incl. code owner · required status checks · block force pushes · squash and merge commit allowed · deletion limited to release managers                                                                                                       |
| Ruleset: hotfix/\*  | Block force pushes · creation and deletion limited to authorized engineers                                                                                                                                                                                             |
| Tag ruleset: v\*    | Only release managers may create tags · block updates and deletions                                                                                                                                                                                                    |
| Code owners         | Maintain a CODEOWNERS file for critical paths                                                                                                                                                                                                                          |
| Environments        | Development, Staging, Production. Production requires reviewers and accepts deployments only from main / release tags.                                                                                                                                                 |
| Security            | Secret scanning with push protection, Dependabot alerts and code scanning, where available                                                                                                                                                                             |
| Access              | Least privilege. Bypass lists limited to named release and platform admins; review bypass use.                                                                                                                                                                         |

# 10. Roles and responsibilities

| Role                  | Responsible for                                                                  |
|-----------------------|----------------------------------------------------------------------------------|
| Developer             | Task branch, tests, commit messages, PR, resolving conflicts and review feedback |
| Reviewer / code owner | Independent technical approval                                                   |
| QA                    | Regression testing and release acceptance on Staging                             |
| DevOps / platform     | CI/CD pipelines, repository settings and rulesets, artifacts, rollback mechanism |
| Release manager       | Cutting releases, approvals, tagging, hotfix and rollback coordination           |

# 11. Worked examples

These scenarios use sample tickets and versions. Replace them with your real values.

## 11.1 New feature — user login

```bash
git switch develop
git pull --ff-only origin develop
git switch -c feature/PROJ-123-user-login
# implement and test login
git add src/auth tests/auth
git commit -m "feat(auth): add user login"
git push -u origin feature/PROJ-123-user-login
```

> **Expected outcome:** PR feature/PROJ-123-user-login → develop, one independent approval and all checks, squash merge. Development deploys automatically.

## 11.2 Bug found in Development

QA reports PROJ-124 in Development. It is not a production incident, so branch from develop, not main.

```bash
git switch develop
git pull --ff-only origin develop
git switch -c fix/PROJ-124-email-validation
# fix the validation and add a regression test
git add src/auth tests/auth
git commit -m "fix(auth): reject invalid email"
git push -u origin fix/PROJ-124-email-validation
```

> **Expected outcome:** PR to develop; QA verifies the fix in Development. It ships with the next release.

## 11.3 Two developers working in parallel

![Git graph showing developer A merging first and developer B syncing develop and resolving a conflict](img/fig12.png)

**Figure 12.** *Two developers working in parallel, including a merge conflict*

Developer A owns feature/PROJ-201-search; Developer B owns feature/PROJ-202-filters. A merges first. B then updates their own branch from develop:

```bash
git switch feature/PROJ-202-filters
git fetch origin
git merge origin/develop
```

If Git reports a conflict (here in src/search.ts), read both versions and combine them — do not blindly keep one side:

```bash
git status
git diff --name-only --diff-filter=U # list conflicted files
# edit src/search.ts and remove the conflict markers
git add src/search.ts
git commit # completes the merge
# run lint, build and tests
git push
```

> **Expected outcome:** B’s PR now tests search and filters together; CI and review run again. To give up on an unfinished merge, run git merge --abort before committing.

## 11.4 CI fails or a reviewer requests changes

```bash
git switch feature/PROJ-123-user-login
# fix the failing test or implementation
git add src/auth tests/auth
git commit -m "fix(auth): handle empty credentials"
git push
```

> **Expected outcome:** The existing PR updates automatically, checks rerun and stale approvals are dismissed. Get a fresh approval, then merge.

## 11.5 A complete pull request

```text
Base: develop | Compare: feature/PROJ-123-user-login
```

```text
Title: feat(auth): add user login [PROJ-123]
Summary: Add login endpoint and token validation.
Linked: Closes #123
Tests: Unit and integration tests pass.
Risk: No secrets added; invalid tokens rejected. No migration.
Rollback: Revert the squash commit via a PR.
```

# 12. Quick reference

## Which branch do I need?

![Decision table mapping situations to branch names and base branches](img/fig13.png)

**Figure 13.** *Choosing the right branch*

## Checklists

### Before opening a PR

- Correct base branch and linked ticket.

- Lint, build and relevant tests pass locally.

- No secrets, debug code or unrelated files.

- PR title in Conventional Commit format; summary, test evidence, risk and rollback filled in.

### Before merging

- Required approvals, green checks and all conversations resolved.

- Correct merge method: squash for task PRs; merge commit for release, hotfix and back-merge PRs.

### Before releasing

- QA accepted the candidate on Staging.

- Version number chosen; release notes, known issues and migration steps ready.

- Production deployment approved; version, commit SHA, artifact digest and verification results recorded.

## Command cheat sheet

| Task                                   | Command                                                   |
|----------------------------------------|-----------------------------------------------------------|
| Update develop                         | git switch develop then git pull --ff-only origin develop |
| Create a task branch                   | git switch -c feature/PROJ-123-short-name                 |
| Sync your branch with develop          | git fetch origin then git merge origin/develop            |
| First push of a branch                 | git push -u origin \<branch\>                             |
| Discard local changes to a file        | git restore \<file\>                                      |
| Unstage a file                         | git restore --staged \<file\>                             |
| Abort an unfinished merge              | git merge --abort                                         |
| Fix the last commit (not yet pushed)   | git commit --amend                                        |
| Delete a merged local branch           | git branch -d \<branch\>                                  |
| Remove deleted remote branches locally | git fetch --prune                                         |

## Never

- Commit directly to main, develop or release/\*.

- Force-push, reset or delete a protected branch.

- Commit secrets, credentials or build output.

- Squash a release, hotfix or back-merge PR.

- Move or reuse a published tag.

- Ship unreleased changes inside a hotfix.

# 13. Exceptions, references and history

## Exceptions

Exceptions require documented approval from an engineering lead, with scope, expiry date and compensating controls. Review this standard after any major workflow change.

## Glossary

| Term            | Meaning                                                                                                 |
|-----------------|---------------------------------------------------------------------------------------------------------|
| Cut             | Create a new branch from another branch’s latest commit (for example a release branch from develop).    |
| Back-merge      | Merge a release or hotfix branch back into develop so its fixes are not lost.                           |
| Squash merge    | Combine all commits of a PR into a single commit on the target branch.                                  |
| Merge commit    | A commit that joins two histories and keeps both, preserving ancestry.                                  |
| Artifact digest | A unique fingerprint (hash) of a built artifact, used to prove the tested build is the one deployed.    |
| Ruleset         | GitHub rules that protect branches or tags (required reviews, checks, allowed merge methods, and more). |
| Merge queue     | GitHub feature that tests PRs against the latest target branch before merging them in order.            |

## References

- GitHub pull requests — https://docs.github.com/en/pull-requests

- GitHub rulesets — https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets

- Git reference — https://git-scm.com/docs

- Conventional Commits — https://www.conventionalcommits.org/en/v1.0.0/

- Semantic Versioning — https://semver.org/

## Version history

| Version | Status   | Changes                                                                                                                                                                                                                                               |
|---------|----------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 1.1     | Approved | Original standard.                                                                                                                                                                                                                                    |
| 1.2     | Approved | Restructured around one end-to-end workflow; added diagrams, repository setup, glossary and cheat sheet; corrected merge-method enforcement, branch deletion rules, default branch and issue closing, emergency hotfix branching and revert guidance. |

*Governance: this standard is for internal distribution. Repository owners must configure and verify the required controls in each repository.*
