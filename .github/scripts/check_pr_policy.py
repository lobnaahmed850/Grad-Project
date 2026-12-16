"""Check a pull request against ENG-SCM-001 v1.2 (naming and merge direction).

Inputs come from the environment (never interpolated into a shell):
PR_TITLE, PR_HEAD_REF, PR_BASE_REF. Exit code 1 lists every violation.
"""
import os
import re
import sys

TYPES = r"(?:feat|fix|refactor|docs|chore|test|build|ci|perf|revert)"
TICKET = r"(?:GH|PROJ|INC)-[0-9]+"
TITLE_WITH_TICKET = re.compile(
    rf"(?P<type>{TYPES})(?:\([a-z0-9._/-]+\))?!?: (?P<summary>\S.*) \[(?P<ticket>{TICKET})\]"
)

TASK_BRANCH = re.compile(r"(?:feature|fix|refactor|docs|chore)/(?P<ticket>(?:GH|PROJ)-[0-9]+)-[a-z0-9]+(?:-[a-z0-9]+)*")
RELEASE_BRANCH = re.compile(r"release/(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
HOTFIX_BRANCH = re.compile(r"hotfix/(?P<ticket>INC-[0-9]+)-[a-z0-9]+(?:-[a-z0-9]+)*")
MERGE_BRANCH = re.compile(r"merge/[a-z0-9][a-z0-9.-]*")


def check(title: str, head: str, base: str) -> list[str]:
    problems = []
    is_release = RELEASE_BRANCH.fullmatch(head)
    is_hotfix = HOTFIX_BRANCH.fullmatch(head)
    is_task = TASK_BRANCH.fullmatch(head)
    is_merge = MERGE_BRANCH.fullmatch(head)

    if not (is_task or is_release or is_hotfix or is_merge):
        problems.append(
            "Branch does not follow type/TICKET-short-description "
            "(feature|fix|refactor|docs|chore), release/x.y.z or hotfix/INC-n-description."
        )

    title_parts = TITLE_WITH_TICKET.fullmatch(title)
    if not title_parts or not title_parts["summary"][0].islower() or title_parts["summary"].endswith("."):
        problems.append(
            "PR title must be a Conventional Commit ending with the ticket, "
            "for example: feat(auth): add login endpoint [GH-123]"
        )
    source_ticket = is_task or is_hotfix
    if title_parts and source_ticket and title_parts["ticket"] != source_ticket["ticket"]:
        problems.append("The PR title ticket must match the source branch ticket.")

    if base == "main" and not (is_release or is_hotfix):
        problems.append("main accepts release/* and hotfix/* PRs only.")
    if base.startswith("release/") and not (head.startswith("fix/") and title_parts and title_parts["type"] == "fix"
                                            or is_hotfix or is_merge):
        problems.append("release/* accepts stabilization fixes and hotfix back-merges only.")
    return problems


def main() -> int:
    title = os.environ.get("PR_TITLE", "")
    head = os.environ.get("PR_HEAD_REF", "")
    base = os.environ.get("PR_BASE_REF", "")
    problems = check(title, head, base)
    for problem in problems:
        print(f"::error::{problem}")
    if not problems:
        print("PR policy passed.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
