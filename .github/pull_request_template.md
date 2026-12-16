<!--
Standard: docs/standards/ENG-SCM-001-branching-workflow-standard.md (section 6).
PR title MUST follow Conventional Commits and end with the ticket, for example:
  feat(auth): add login endpoint [GH-123]
Task PRs are squash-merged, so this title becomes the commit on develop.
Base branch: develop (task PRs), main (release and hotfix PRs only).
-->

## Summary
What changed and why.

## Linked
Closes #

## Changes
Components affected.

## Tests
What was run (`make test`, lab commands). Screenshots for UI changes.

## Risk
Security, data migration and deployment impact. Confirm no secrets, pcaps, datasets or large models were added.

## Rollback
How to undo it (for a squash commit: revert it through a PR).

## Checklist
- [ ] Correct base branch and linked ticket
- [ ] Lint, build and relevant tests pass locally
- [ ] No secrets, debug code, build output or unrelated files
- [ ] PR title is in Conventional Commit format with the ticket
