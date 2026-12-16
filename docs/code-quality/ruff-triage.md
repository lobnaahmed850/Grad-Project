# Ruff triage (GH-14)

Measured on 2026-12-16 with `ruff 0.17.7` (`ghcr.io/astral-sh/ruff:latest`). The tree is the combined integration preview (#15, #22, #18, #17, #16).

```bash
docker run --rm -v "$PWD":/repo:ro -w /repo ghcr.io/astral-sh/ruff:latest check --no-cache --statistics .
```

Ruff is not run in CI yet. The repository had no Ruff configuration, so findings came from Ruff's default rule set, which changes between Ruff versions. `ruff.toml` now pins `target-version = "py311"` and declares `netguard` and `src` as first-party imports.

**Result:** 290 findings before, 230 after this PR. Of the 230, 88 are in notebooks and 142 in Python files.

## Fixed in this PR (behavior-preserving autofixes only)

| Rule | What changed |
|---|---|
| F401 | Unused imports removed. `logic.py` keeps its re-exports with `noqa: F401`, because `tests/test_syslog.py` uses `logic.parse_gns3_event` |
| I001 | Import blocks sorted |
| UP017 | `timezone.utc` replaced with `datetime.UTC` (the same object on Python 3.11) |
| UP037, PLR0402, RUF046, FURB188 | Quoted annotation, `from x import y`, redundant `int(len())`, `str.removesuffix` (same result for the fixed suffixes) |

Verification: `make test` gave 117 passed / 1 skipped on this branch and 155 passed / 1 skipped merged with the full stack. `compileall` passed, and the default `lab-v3` bundle still loads.

## Deliberately not changed

| Category | Findings | Reason |
|---|---|---|
| Model-hashed files: `src/flow_extractor.py`, `src/streaming.py`, `src/release.py` | UP035, I001, RUF023, PLR1730, TRY004 | Their SHA-256 is pinned in the `lab-v3` manifest. Any edit makes `ReleaseModel` refuse the default model; this is the cause of #13's failures. Change them only together with a retrained, re-evaluated release. PLR1730 (`min`/`max`) also differs from the `if` form for NaN. |
| Files changed by open PRs #16, #17, #18, #22 | 12 safe-fixable | Fix in a follow-up PR after the stack merges, to avoid conflicts. |
| RUF100: unused `noqa: E402` | 64 | E402 is off in Ruff 0.17's defaults but on in older Ruff and flake8. The scripts insert `sys.path` before importing, so the suppressions are kept. |
| Notebooks | 88 (F811, F821, F541, …) | Research history, run out of cell order. F821 names come from deleted cells. Not part of the runtime. |
| C408 `dict()` calls, RUF059, RUF012, RUF023 | 45 | Style only; no defect. |
| N999 module names (`Comparing.py`, `IF_preprocess.py`, `scalingCheck.py`) | 3 | Renaming breaks imports in notebooks; this needs the owners' decision. |
| B023 loop variable in closure | 2 | False positives: the lambda runs inside the same iteration (`tools/benchmark_system.py`, `tools/collect_sessions.py`). |
| BLE001, PLW1510, SIM115, PERF102, FURB162 (unsafe fix) | 12 | Changing exception handling, `check=`, file handling or timestamp parsing changes behavior; each needs a reviewed, tested fix. |
| TRY004 | 1 | Switching `ValueError` to `TypeError` changes the API. The finding is also in a hashed file. |

## Recommended next steps

1. After the stack merges, open `chore/GH-14-ruff-followup` for the 12 safe fixes in the files listed above. This excludes the hashed files.
2. Add Ruff to CI once the team agrees on a rule set, starting with `E4,E7,E9,F` with notebooks excluded.
