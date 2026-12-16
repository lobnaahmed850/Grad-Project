"""Check a pull request against ENG-SCM-001 v1.2 (naming and merge direction).

Inputs come from the environment (never interpolated into a shell):
PR_TITLE, PR_HEAD_REF, PR_BASE_REF. Exit code 1 lists every violation.
"""
import os
import re
import sys

TYPES = r"(?:feat|fix|refactor|docs|chore|test|build|ci|perf|revert)"
TICKET = r"(?:GH|PROJ|INC)-[0-9]+"
TITLE_WITH_TICKET = re.compile(rf"^{TYPES}(?:\([a-z0-9._/-]+\))?!?: \S.*\s\[{TICKET}\]$")
TITLE_NO_TICKET = re.compile(rf"^{TYPES}(?:\([a-z0-9._/-]+\))?!?: \S.*$")

TASK_BRANCH = re.compile(r"^(?:feature|fix|refactor|docs|chore)/[A-Za-z]+-[0-9]+-[a-z0-9]+(?:-[a-z0-9]+)*$")
RELEASE_BRANCH = re.compile(r"^release/[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+)?$")
HOTFIX_BRANCH = re.compile(r"^hotfix/INC-[0-9]+-[a-z0-9]+(?:-[a-z0-9]+)*$")
MERGE_BRANCH = re.compile(r"^merge/[a-z0-9][a-z0-9.-]*$")


def check(title: str, head: str, base: str) -> list[str]:
    problems = []
    is_release = bool(RELEASE_BRANCH.match(head))
    is_hotfix = bool(HOTFIX_BRANCH.match(head))
    is_task = bool(TASK_BRANCH.match(head))
    is_merge = bool(MERGE_BRANCH.match(head))

    if not (is_task or is_release or is_hotfix or is_merge):
        problems.append(
            f"Branch '{head}' does not follow type/TICKET-short-description "
            "(feature|fix|refactor|docs|chore), release/x.y.z or hotfix/INC-n-description."
        )

    title_ok = TITLE_WITH_TICKET.match(title) or (
        (is_release or is_hotfix or is_merge) and TITLE_NO_TICKET.match(title)
    )
    if not title_ok:
        problems.append(
            f"PR title '{title}' must be a Conventional Commit ending with the ticket, "
            "for example: feat(auth): add login endpoint [GH-123]"
        )

    if base == "develop" and not (is_task or is_release or is_hotfix or is_merge):
        problems.append("PRs into develop must come from a task, release, hotfix or merge/ branch.")
    if base == "main" and not (is_release or is_hotfix):
        problems.append("main accepts release/* and hotfix/* PRs only.")
    if base.startswith("release/") and not (title.startswith("fix") or is_merge):
        problems.append("release/* accepts stabilization fixes only (fix(...) titles).")
    return problems


def main() -> int:
    title = os.environ.get("PR_TITLE", "")
    head = os.environ.get("PR_HEAD_REF", "")
    base = os.environ.get("PR_BASE_REF", "")
    problems = check(title, head, base)
    for problem in problems:
        print(f"::error::{problem}")
    if not problems:
        print(f"PR policy OK: '{head}' -> '{base}'")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
