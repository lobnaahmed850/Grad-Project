"""Unknown-attack experiment on the lab sessions.

For each attack category: remove it from training and calibration, fit the same candidates
that tools/train_release.py builds (RandomForest with 32 trees; the parallel design adds an
Isolation Forest on the portable features), then measure how often each design raises an
alert on the held-out attack, which it has never seen.

Arms
  RF only (conf 0.5)    the released recipe's decision rule
  RF only (conf 0.9)    the RF half of the parallel design, on its own
  IF only               the Isolation Forest half, on its own
  Parallel RF(0.9)+IF   alert if either half alerts (the parallel design)

"RF only (conf 0.9)" and the parallel arm share the same classifier, so every extra alert of
the parallel arm comes from the Isolation Forest alone ("unknown_rescued_by_IF").

Nothing here writes a release or touches models/releases/current.json.
Run from anywhere:
  python network-anomaly-detection/tools/unknown_attack_eval.py --manifest artifacts/sessions/manifest.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.feature_contract import PORTABLE_FEATURES, PORTABLE_WITH_TIMING
from src.release import ReleaseModel
from src.sessions import exclude_overlap, load_role, read_manifest
from src.streaming import FlowConfig

ROOT = Path(__file__).resolve().parents[2]
FEATURES = PORTABLE_WITH_TIMING + ["source flow rate"]
IF_QUANTILE = 0.995          # same as train_release.py: threshold from benign calibration scores


def matrix(frame, features):
    values = frame[features].to_numpy(dtype=np.float64, copy=True)
    values[~np.isfinite(values)] = np.nan
    return values


def alert_mask(verdicts):
    """True where the model raised an alert. Fails loudly if the verdict columns differ."""
    if "decision" in verdicts.columns:
        return verdicts["decision"].astype(str).str.lower().eq("alert").to_numpy()
    if "attack_type" in verdicts.columns:
        return verdicts["attack_type"].astype(str).str.upper().ne("BENIGN").to_numpy()
    raise KeyError(f"Cannot find the verdict columns; predict() returned {list(verdicts.columns)}")


def fit_arms(train, cal_benign, config, name="unknown-eval"):
    classifier = Pipeline([
        ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
        ("forest", RandomForestClassifier(n_estimators=32, max_depth=12, min_samples_leaf=2,
                                          class_weight="balanced_subsample", random_state=42, n_jobs=1)),
    ]).fit(matrix(train, FEATURES), train["label"].to_numpy())

    benign = train[train["label"].eq("BENIGN")]
    detector = Pipeline([
        ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
        ("forest", IsolationForest(n_estimators=32, max_samples=min(256, len(benign)),
                                   random_state=42, n_jobs=1)),
    ]).fit(matrix(benign, FEATURES))
    threshold = float(np.quantile(-detector.score_samples(matrix(cal_benign, FEATURES)), IF_QUANTILE))

    arms = {
        "RF only (conf 0.5)": ReleaseModel(classifier, FEATURES, name, config, 0.5),
        "RF only (conf 0.9)": ReleaseModel(classifier, FEATURES, name, config, 0.9),
        "Parallel RF(0.9)+IF": ReleaseModel(classifier, FEATURES, name, config, 0.9,
                                            detector, FEATURES, threshold),
    }
    return arms, detector, threshold


def if_alerts(detector, threshold, frame):
    return -detector.score_samples(matrix(frame, FEATURES)) >= threshold


def summarize(alerts_test, labels_test, alerts_unknown, known):
    benign = labels_test == "BENIGN"
    row = {"benign_false_alarm_rate": float(alerts_test[benign].mean()) if benign.any() else float("nan")}
    per = {lab: float(alerts_test[labels_test == lab].mean()) for lab in known if (labels_test == lab).any()}
    row.update({f"known_detect_{lab}": value for lab, value in per.items()})
    row["known_macro_detection"] = float(np.mean(list(per.values()))) if per else float("nan")
    row["unknown_detection"] = float(alerts_unknown.mean())
    return row

#3 folds, each holding out one attack category at a time, then evaluating the arms on the held-out attack and the test set.
def run_fold(held_out, frames, config):
    keep = lambda frame: frame[frame["label"].ne(held_out)].reset_index(drop=True)

    train = keep(frames["train"])
    cal_all = keep(frames["calibration"])
    cal, _ = exclude_overlap(train, cal_all, FEATURES)
    reference = pd.concat([train, cal_all], ignore_index=True)
    test, _ = exclude_overlap(reference, keep(frames["test"]), FEATURES)

    # The held-out attack was never used for training or calibration, so its flows from every
    # role can serve as the unknown-attack test set.
    unknown = pd.concat([f[f["label"].eq(held_out)] for f in frames.values()], ignore_index=True)
    if unknown.empty:
        raise ValueError(f"No flows labelled {held_out!r} were found")

    known = sorted(set(train["label"]) - {"BENIGN"})
    cal_benign = cal[cal["label"].eq("BENIGN")]
    arms, detector, threshold = fit_arms(train, cal_benign, config)

    labels_test = test["label"].to_numpy()
    results, unknown_verdicts = {}, {}
    for name, model in arms.items():
        unknown_verdicts[name] = model.predict(unknown)
        results[name] = summarize(alert_mask(model.predict(test)), labels_test,
                                  alert_mask(unknown_verdicts[name]), known)
    results["IF only"] = summarize(if_alerts(detector, threshold, test), labels_test,
                                   if_alerts(detector, threshold, unknown), known)

    rf09 = alert_mask(unknown_verdicts["RF only (conf 0.9)"])
    parallel = alert_mask(unknown_verdicts["Parallel RF(0.9)+IF"])
    info = {
        "held_out": held_out, "known_attacks": known,
        "train_rows": len(train), "calibration_benign_rows": len(cal_benign),
        "test_rows": len(test), "test_benign_rows": int((labels_test == "BENIGN").sum()),
        "unknown_rows": len(unknown), "if_threshold": threshold,
        "unknown_rescued_by_IF": float((parallel & ~rf09).mean()),
        "unknown_missed_by_parallel": float((~parallel).mean()),
    }
    verdicts = unknown_verdicts["RF only (conf 0.5)"]
    if "attack_type" in verdicts.columns:
        info["unknown_labelled_by_RF_0.5_as"] = verdicts["attack_type"].value_counts().to_dict()

    session_col = next((c for c in ("session_id", "session") if c in unknown.columns), None)
    if session_col:
        sessions = unknown[session_col].to_numpy()
        per_session = {name: pd.Series(alert_mask(v)).groupby(sessions).mean().round(4).to_dict()
                       for name, v in unknown_verdicts.items()}
        per_session["IF only"] = pd.Series(if_alerts(detector, threshold, unknown)).groupby(sessions).mean().round(4).to_dict()
        info["unknown_detection_per_session"] = per_session
    return results, info


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--holdout", nargs="*", help="attack labels to hold out one at a time (default: all)")
    parser.add_argument("--reports", type=Path, default=ROOT / "network-anomaly-detection/reports/unknown-attack")
    args = parser.parse_args()

    config = FlowConfig(idle_seconds=1.0, active_seconds=8.0, rate_window_seconds=1.0)
    manifest = read_manifest(args.manifest, ROOT)
    frames = {}
    for role in ("train", "calibration", "test"):
        print(f"Extracting {role} sessions", flush=True)
        frames[role], _ = load_role(manifest, role, ROOT, config)

    attacks = sorted(set(frames["train"]["label"]) - {"BENIGN"})
    folds = args.holdout or attacks
    unknown_labels = [label for label in folds if label not in attacks]
    if unknown_labels:
        raise SystemExit(f"Not attack labels in the training sessions: {unknown_labels}. Available: {attacks}")

    args.reports.mkdir(parents=True, exist_ok=True)
    summary_rows, details = [], {}
    for held_out in folds:
        print(f"\n=== Holding out {held_out} ===", flush=True)
        results, info = run_fold(held_out, frames, config)
        table = pd.DataFrame(results).T
        print(table[["benign_false_alarm_rate", "known_macro_detection", "unknown_detection"]].round(4).to_string())
        print(f"rescued by IF only: {info['unknown_rescued_by_IF']:.4f} | "
              f"missed by parallel: {info['unknown_missed_by_parallel']:.4f} | "
              f"unknown flows: {info['unknown_rows']} | test benign flows: {info['test_benign_rows']}", flush=True)
        for arm, row in results.items():
            summary_rows.append({"held_out": held_out, "arm": arm, **row})
        details[held_out] = info

    pd.DataFrame(summary_rows).to_csv(args.reports / "summary.csv", index=False)
    (args.reports / "details.json").write_text(json.dumps(details, indent=2, default=float) + "\n")
    print(f"\nSaved {args.reports / 'summary.csv'} and details.json")


if __name__ == "__main__":
    main()