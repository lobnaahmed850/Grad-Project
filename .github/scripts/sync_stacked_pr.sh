#!/usr/bin/env bash
# Synchronize a task branch that was stacked on #15 with develop after earlier
# stacked PRs were squash-merged. Usage, from a clean checkout of the task branch:
#   .github/scripts/sync_stacked_pr.sh [develop-ref]
# The script only creates a local fast-forward commit; it never pushes.
set -euo pipefail

develop=${1:-origin/develop}
restore=37c57c69940f93044ecfb58ec2512071c7d13368

if [ -z "${NO_FETCH:-}" ]; then git fetch -q origin; fi
if [ -n "$(git status --porcelain)" ]; then echo "error: working tree is not clean" >&2; exit 1; fi
git rev-parse -q --verify "$develop^{commit}" >/dev/null || { echo "error: unknown ref $develop" >&2; exit 1; }
if ! git merge-base --is-ancestor "$restore" HEAD; then
  echo "error: HEAD is not stacked on the #15 restore commit; use a normal reviewed merge" >&2; exit 1
fi
if git merge-base --is-ancestor "$develop" HEAD; then echo "already contains $develop"; exit 0; fi

task_files=$(git diff --name-only "$restore" HEAD | sort)
if ! tree=$(git merge-tree --write-tree --merge-base="$restore" HEAD "$develop"); then
  echo "error: conflicts against $develop; resolve them in a reviewed merge:" >&2
  printf '%s\n' "$tree" | sed -n '2,$p' >&2
  exit 1
fi
bridge=$(git commit-tree "$tree" -p HEAD -p "$develop" -m "chore(github): synchronize with develop [GH-14]")
changed=$(git diff --name-only "$develop" "$bridge" | sort)
extra=$(comm -13 <(printf '%s\n' "$task_files") <(printf '%s\n' "$changed") | sed '/^$/d')
if [ -n "$extra" ]; then
  echo "error: the synchronized branch would differ from $develop outside its own files:" >&2
  printf '%s\n' "$extra" >&2
  exit 1
fi
git merge -q --ff-only "$bridge"
echo "synchronized: $(git rev-parse --short HEAD); task diff against $develop:"
git diff --stat "$develop" HEAD | tail -1
