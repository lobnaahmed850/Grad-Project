# Contributing to AI-NetGuard

This repository follows **ENG-SCM-001 v1.2, Branching Strategy & Development Workflow Standard**
(GitFlow-based). The full text is in
[`docs/standards/ENG-SCM-001-branching-workflow-standard.md`](docs/standards/ENG-SCM-001-branching-workflow-standard.md)
(approved Word original: [`.docx`](docs/standards/ENG-SCM-001_v1.2_Approved.docx)).
This page lists only what is specific to this repository.

## The short version

| Rule | Detail |
|------|--------|
| Permanent branches | `main` (released code) and `develop` (integration). Nobody commits to them directly. |
| Task branches | Cut from `develop`. Name: `type/GH-<issue>-short-description`, lowercase kebab-case. |
| Types | `feature`, `fix`, `refactor`, `docs`, `chore`; `release/x.y.z`; `hotfix/INC-<n>-description`. |
| Commits and PR titles | Conventional Commits, for example `feat(pipeline): add rolling source rate [GH-21]`. |
| Merging | Task PR to `develop`: **squash**. Release, hotfix and back-merge PRs: **merge commit**. |
| Reviews | One independent approval for `develop`; two (including a code owner) for `main` and `release/*`. Never approve your own PR. |
| Never | Force-push or delete `main`, `develop`, `release/*`; commit secrets; move or reuse a published tag. |

## Repository-specific adaptations

- **Ticket IDs** are GitHub issues written as `GH-<number>`. Open an issue before you start. Hotfixes use `INC-<number>`.
- **Every change needs an issue.** Use the issue number in the branch name, in the PR title and in `Closes #<number>`.
- **Tests:** run `make test` before every push. Lab and demo commands are in
  [`docs/validation-commands.md`](docs/validation-commands.md).
- **CI:** `.github/workflows/validate.yml` runs the tests on PRs and on pushes to `develop`, `main`,
  `release/*` and `hotfix/*`. `.github/workflows/pr-policy.yml` checks the PR title and branch name.
- **Large files** (pcaps, datasets, models above a few MB) never go to Git. List them with a SHA-256 in
  [`docs/large-files.md`](docs/large-files.md).
- **Provenance:** every new capture records date, machine, tool versions, attack command and SHA-256.
- **Model selection:** never choose a threshold or a model using the final test sessions.
- **Assistant and agent instruction files** (`AGENTS.md`, `CLAUDE.md`) stay local and are git-ignored. Do not commit them.

## Daily loop

```bash
git switch develop && git pull --ff-only origin develop
git switch -c feature/GH-123-short-description
# implement, add tests, run: make test
git add <specific-files>
git commit -m "feat(scope): summary"
git push -u origin feature/GH-123-short-description
# open a PR with base: develop, fill in the template, get one independent approval, squash and merge
```

To stay in sync, run `git fetch origin && git merge origin/develop` on your branch (do not merge another
person's unfinished branch into yours). After a squash merge, `git branch -d` may refuse; confirm the PR
shows **Merged**, then use `git branch -D`.

## Moving existing work onto this workflow

Branches created before the standard (`AI`, `RF`, `Lobna`, `Security`, `Shahinda`, `Net-Guard`,
`eval/unknown-attack-eval`) are **kept untouched** so nothing is lost. See
[`docs/standards/migration-from-legacy-branches.md`](docs/standards/migration-from-legacy-branches.md)
for what each owner should do.

## Repository settings

Branch rules, merge options and the default branch are configured by a repository admin. The current state
and the exact steps are in
[`docs/standards/repository-settings-checklist.md`](docs/standards/repository-settings-checklist.md).
The [migration report](docs/standards/migration-report-2026-12-16.md) records branch decisions and verification.
