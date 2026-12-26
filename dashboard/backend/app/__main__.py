"""Command line.

    python -m app                                  start the server (127.0.0.1:8091)
    python -m app create-user USERNAME [--name "Full Name"] [--tier 1|2|3] [--admin]
    python -m app reset-password USERNAME          also signs the user out everywhere, re-enables them
    python -m app list-users
    python -m app import-results CAPTURE_ID --flows flows.csv [--predictions predictions.csv] [--meta meta.json]
                                                   store the AI pipeline's results for a capture (docs/RESULTS_FORMAT.md)

Passwords are typed at a hidden prompt (twice). For scripts, add --password-stdin and pipe it in.
"""
from __future__ import annotations

import argparse
import getpass
import sys

from .config import get_settings

SHUTDOWN_WAIT_S = 3


def _serve() -> None:
    import uvicorn

    from .main import create_app
    settings = get_settings()
    # log_config=None: keep our rotating log files instead of uvicorn's own logging setup.
    # timeout_graceful_shutdown: live-update streams never end by themselves, so on Ctrl+C don't wait for them
    # longer than this (the browsers reconnect when the server is back).
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port, log_config=None,
                timeout_graceful_shutdown=SHUTDOWN_WAIT_S)


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    first = getpass.getpass("Password: ")
    if getpass.getpass("Repeat password: ") != first:
        raise SystemExit("The two passwords are different. Nothing was changed.")
    return first


def _db():
    """A database session on the real database, migrated to the latest schema."""
    from .db import make_engine, make_session_factory, session_scope
    from .migrations import upgrade_to_head
    settings = get_settings()
    settings.ensure_dirs()
    upgrade_to_head(settings)
    return session_scope(make_session_factory(make_engine(settings)))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app", description="NetGuard offline-analysis backend")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="start the server (default)")
    create = sub.add_parser("create-user", help="create an account")
    create.add_argument("username")
    create.add_argument("--name", help="full name shown in the dashboard")
    create.add_argument("--tier", type=int, choices=(1, 2, 3), default=1)
    create.add_argument("--admin", action="store_true", help="may manage user accounts")
    create.add_argument("--password-stdin", action="store_true")
    reset = sub.add_parser("reset-password", help="set a new password")
    reset.add_argument("username")
    reset.add_argument("--password-stdin", action="store_true")
    sub.add_parser("list-users", help="show all accounts")
    imp = sub.add_parser("import-results", help="store classified flows for a capture (replaces its earlier results)")
    imp.add_argument("capture_id", type=int)
    imp.add_argument("--flows", required=True, help="flows CSV")
    imp.add_argument("--predictions", help="predictions CSV (flow id, label, confidence)")
    imp.add_argument("--meta", help="meta JSON (extractor_version, model_name, model_version)")
    args = parser.parse_args(argv)

    if args.command in (None, "serve"):
        _serve()
        return 0

    from sqlalchemy import select

    from .errors import ApiError
    from .models import User
    from .services import accounts

    if args.command == "import-results":
        return _import_results(args)

    try:
        if args.command == "create-user":
            password = _read_password(args.password_stdin)
            for db in _db():
                user = accounts.create_user(db, args.username, password, args.name, args.tier, args.admin)
                print(f"Created {user.username} (Tier {user.tier}{', administrator' if user.is_admin else ''}).")
        elif args.command == "reset-password":
            password = _read_password(args.password_stdin)
            for db in _db():
                user = db.scalar(select(User).where(User.username == args.username.strip().lower()))
                if user is None:
                    raise SystemExit(f"No user called {args.username!r}.")
                accounts.set_password(db, user, password)
                user.disabled = False
                print(f"Password of {user.username} changed; their sessions were ended.")
        elif args.command == "list-users":
            for db in _db():
                users = list(db.scalars(select(User).order_by(User.username)))
                if not users:
                    print("No users yet. Create the first administrator with:\n"
                          "  python -m app create-user <username> --tier 3 --admin")
                for u in users:
                    flags = ", ".join(f for f in ("admin" if u.is_admin else "", "disabled" if u.disabled else "") if f)
                    print(f"{u.username:<20} Tier {u.tier}  {u.name}{f'  [{flags}]' if flags else ''}")
    except ApiError as exc:
        print(f"Error: {exc.message}", file=sys.stderr)
        return 1
    return 0


def _import_results(args) -> int:
    from .errors import ApiError
    from .results.reader import ResultsError, read_results
    from .results.store import check_labels, job_for_import, store_results

    settings = get_settings()
    try:
        results = read_results(args.flows, args.predictions, args.meta)
        check_labels(results, settings.known_label_set)
        for db in _db():
            job = job_for_import(db, args.capture_id)
            summary = store_results(db, job, results)
    except ResultsError as exc:
        print(f"Error: {exc.message}", file=sys.stderr)
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    except ApiError as exc:
        print(f"Error: {exc.message}", file=sys.stderr)
        return 1
    s = summary
    print(f"Stored run {s.run_id} for capture {s.capture_id} (job {s.job_id}): {s.flows:,} flows, "
          f"{s.benign:,} benign, {s.malicious:,} malicious.")
    for label, count in sorted(s.labels.items(), key=lambda item: -item[1]):
        print(f"  {label:<30} {count:>10,}")
    print(f"Alerts: {s.alerts_new} new, {s.alerts_updated} updated, {s.alerts_reopened} reopened, "
          f"{s.alerts_deleted} removed." + (f" Replaced {s.replaced_runs} earlier run(s)." if s.replaced_runs else ""))
    for warning in s.warnings:
        print(f"Note: {warning}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
