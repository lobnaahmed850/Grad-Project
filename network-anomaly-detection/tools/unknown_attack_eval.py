"""Unknown-attack experiment on the lab sessions.

For each attack category: remove it from training and calibration, fit the candidates, then
measure how often each design raises an alert on the held-out attack, which it has never seen.
"Alert" means any alert (any attack name, or the detector's flag); no "unknown" label exists.

Arms (Isolation Forest = IF, trained on benign flows only; threshold = 0.995 quantile of
benign calibration scores). The number after RF / IF is the feature set:
  23 = portable (sizes, counts, flags)   24 = portable + source flow rate (no timing)
  40 = portable + timing                 41 = 40 + source flow rate
  RF<n> only (conf c)           Random Forest alone, alert if its top class is an attack with vote share >= c
  IF<n> only                    detector alone
  Parallel RF<n>(c)+IF<m>       alert if either half alerts

Each parallel arm shares its classifier with the matching "RF only" arm, so its extra alerts come
from the Isolation Forest alone ("unknown_rescued_by_IF").

Per arm and fold it reports: benign false alarm rate, known-attack detection, unknown-attack
detection, single-flow and batch latency, and false alarms / known detection when the lab flows are
replayed on a faster or slower network (--speed-factors; recorded flows are time-scaled, not
re-captured). Per score (RF: 1 - P(benign); IF anomaly score) it reports the threshold-free AUC for
unknown vs benign and the detection at matched false-alarm budgets taken from calibration data.

Results are MERGED into reports/unknown-attack/summary.csv, scores.csv and details.json (rows keyed
by tag, fold and arm/score), so separate runs accumulate and a re-run replaces only its own rows.
Use --tag to keep different settings apart. Nothing here writes a release or touches
models/releases/current.json.

  python network-anomaly-detection/tools/unknown_attack_eval.py --manifest artifacts/sessions/manifest.json --n-estimators 64 --tag lab-v3-rf64
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import Pipeline

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.feature_contract import PORTABLE_FEATURES, PORTABLE_WITH_TIMING
from src.release import ReleaseModel
from src.sessions import exclude_overlap, load_role, read_manifest
from src.streaming import FlowConfig

ROOT = Path(__file__).resolve().parents[2]
FEATURES = PORTABLE_WITH_TIMING + ["source flow rate"]
FEATURE_SETS = {
    "23": PORTABLE_FEATURES,
    "24": PORTABLE_FEATURES + ["source flow rate"],
    "40": PORTABLE_WITH_TIMING,
    "41": FEATURES,
}
IF_QUANTILE = 0.995           # same as train_release.py: threshold from benign calibration scores
FPR_BUDGETS = (0.005, 0.01)   # matched false-alarm budgets for the score comparison
TIME_LIKE = ("duration", "iat", "active", "idle")      # stretch when the network is slower
RATE_LIKE = ("/s", "bulk rate")                        # shrink when the network is slower
ARM_KEYS = ["tag", "held_out", "arm"]
SCORE_KEYS = ["tag", "held_out", "score"]


# ----------------------------------------------------------------------------- basics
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


def fit_classifier(train, features, n_estimators=32):
    return Pipeline([
        ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
        ("forest", RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=12,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=1,
        )),
    ]).fit(matrix(train, features), train["label"].to_numpy())


def fit_detector(benign_train, cal_benign, features, n_estimators=32):
    model = Pipeline([
        ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
        ("forest", IsolationForest(
            n_estimators=n_estimators,
            max_samples=min(256, len(benign_train)),
            random_state=42,
            n_jobs=1,
        )),
    ]).fit(matrix(benign_train, features))
    threshold = float(np.quantile(-model.score_samples(matrix(cal_benign, features)), IF_QUANTILE))
    return {"model": model, "features": features, "threshold": threshold}


def if_score(detector, frame):
    return -detector["model"].score_samples(matrix(frame, detector["features"]))


def rf_score(classifier, features, frame):
    proba = classifier.predict_proba(matrix(frame, features))
    return 1.0 - proba[:, list(classifier.classes_).index("BENIGN")]


class IFOnly:
    """The detector alone, with the same predict() interface as ReleaseModel."""

    def __init__(self, detector):
        self.detector = detector

    def predict(self, frame):
        flagged = if_score(self.detector, frame) >= self.detector["threshold"]
        return pd.DataFrame({"decision": np.where(flagged, "alert", "benign")}, index=frame.index)

class RFScoreRule:
    """RF-only with 1 - P(BENIGN) fallback:
    - If top attack class >= conf_threshold -> alert with that attack_type
    - Else if 1 - P(BENIGN) >= attack_score_threshold -> alert as 'Unknown anomaly'
    - Else -> benign
    """

    def __init__(self, classifier, features, conf_threshold=0.5, attack_score_threshold=0.5):
        self.classifier = classifier
        self.features = features
        self.conf_threshold = conf_threshold
        self.attack_score_threshold = attack_score_threshold

    def predict(self, frame):
        proba = self.classifier.predict_proba(matrix(frame, self.features))
        classes = list(self.classifier.classes_)
        benign_idx = classes.index("BENIGN")

        non_benign_score = 1.0 - proba[:, benign_idx]
        top_idx = np.argmax(proba, axis=1)
        top_class = np.array([classes[i] for i in top_idx], dtype=object)
        top_conf = proba[np.arange(len(proba)), top_idx]

        known_attack = (top_class != "BENIGN") & (top_conf >= self.conf_threshold)
        unknown_attack = (~known_attack) & (non_benign_score >= self.attack_score_threshold)
        alert = known_attack | unknown_attack

        attack_type = np.where(
            known_attack,
            top_class,
            np.where(unknown_attack, "Unknown anomaly", "BENIGN"),
        )
        return pd.DataFrame(
            {
                "decision": np.where(alert, "alert", "benign"),
                "attack_type": attack_type,
                "confidence": np.where(known_attack, top_conf, non_benign_score),
            },
            index=frame.index,
        )

def build_arms(train, cal_benign, config, rf_sets, if_sets, confidences, score_thresholds=(0.3, 0.4, 0.5), n_estimators=32, name="unknown-eval"):
    benign = train[train["label"].eq("BENIGN")]
    classifiers = {n: fit_classifier(train, FEATURE_SETS[n], n_estimators=n_estimators) for n in rf_sets}
    detectors = {n: fit_detector(benign, cal_benign, FEATURE_SETS[n], n_estimators=n_estimators) for n in if_sets}

    arms, pairs = {}, {}
    for r, clf in classifiers.items():
        for c in confidences:
            arms[f"RF{r} only (conf {c})"] = ReleaseModel(clf, FEATURE_SETS[r], name, config, c)
    for i, det in detectors.items():
        arms[f"IF{i} only"] = IFOnly(det)
    for r, clf in classifiers.items():
        for i, det in detectors.items():
            for c in confidences:
                arm = f"Parallel RF{r}({c})+IF{i}"
                arms[arm] = ReleaseModel(
                    clf,
                    FEATURE_SETS[r],
                    name,
                    config,
                    c,
                    det["model"],
                    det["features"],
                    det["threshold"],
                )
                pairs[arm] = f"RF{r} only (conf {c})"      # the RF-only arm that differs only by the IF

    scores = {}
    for r, clf in classifiers.items():
        scores[f"RF{r} score (1-P(benign))"] = lambda f, clf=clf, r=r: rf_score(clf, FEATURE_SETS[r], f)
    for i, det in detectors.items():
        scores[f"IF{i} score"] = lambda f, det=det: if_score(det, f)
    for r, clf in classifiers.items():
        cal_non_benign = rf_score(clf, FEATURE_SETS[r], cal_benign)
        thresh_05pct = float(np.quantile(cal_non_benign, 0.995))
        for t in score_thresholds:
            arms[f"RF{r} score-rule (t={t:g})"] = RFScoreRule(
                clf, FEATURE_SETS[r], conf_threshold=0.5, attack_score_threshold=t
            )
            arms[f"RF{r} score-rule (cal@0.5%FPR)"] = RFScoreRule(
                clf, FEATURE_SETS[r], conf_threshold=0.5, attack_score_threshold=thresh_05pct
            )
    return arms, pairs, scores, detectors


# ----------------------------------------------------------------------------- metrics
def far_and_known(alerts, labels, known):
    benign = labels == "BENIGN"
    far = float(alerts[benign].mean()) if benign.any() else float("nan")
    per = [alerts[labels == lab].mean() for lab in known if (labels == lab).any()]
    return far, (float(np.mean(per)) if per else float("nan"))


def summarize(alerts_test, labels_test, alerts_unknown, known):
    benign = labels_test == "BENIGN"
    n_benign, n_false = int(benign.sum()), int(alerts_test[benign].sum())
    row = {
        "benign_flows": n_benign,
        "benign_false_alarms": n_false,
        "benign_false_alarm_rate": n_false / n_benign if n_benign else float("nan"),
    }
    per = {lab: float(alerts_test[labels_test == lab].mean()) for lab in known if (labels_test == lab).any()}
    row.update({f"known_detect_{lab}": value for lab, value in per.items()})
    row["known_macro_detection"] = float(np.mean(list(per.values()))) if per else float("nan")
    row["unknown_flows"] = int(len(alerts_unknown))
    row["unknown_alerted"] = int(alerts_unknown.sum())
    row["unknown_detection"] = float(alerts_unknown.mean())
    return row


def time_model(model, frame, repeats):
    """Single-flow latency (median, p95) and batch cost per flow, on this machine."""
    one = frame.iloc[:1]
    model.predict(one)                                   # warm-up
    timings = []
    for _ in range(repeats):
        started = time.perf_counter_ns()
        model.predict(one)
        timings.append((time.perf_counter_ns() - started) / 1e6)
    batch = frame.iloc[:1000]
    started = time.perf_counter_ns()
    model.predict(batch)
    per_flow = (time.perf_counter_ns() - started) / 1e6 / len(batch)
    return {
        "latency_p50_ms": float(np.median(timings)),
        "latency_p95_ms": float(np.quantile(timings, 0.95)),
        "batch_ms_per_flow": float(per_flow),
    }


def scale_time(frame, factor):
    """Replay flows as if the network were `factor` times slower (>1) or faster (<1):
    durations/gaps are multiplied, rates divided; counts, sizes and flags are unchanged."""
    out = frame.copy()
    for column in FEATURES:
        low = column.lower()
        if column == "source flow rate" or any(k in low for k in RATE_LIKE):
            out[column] = frame[column] / factor
        elif any(k in low for k in TIME_LIKE):
            out[column] = frame[column] * factor
    return out


def score_row(score_fn, cal_benign, test_benign, unknown):
    """Threshold-free AUC (unknown vs benign) and detection at false-alarm budgets set on calibration."""
    s_cal, s_ben, s_unk = score_fn(cal_benign), score_fn(test_benign), score_fn(unknown)
    labels = np.r_[np.zeros(len(s_ben)), np.ones(len(s_unk))]
    row = {"auc_unknown_vs_benign": float(roc_auc_score(labels, np.r_[s_ben, s_unk]))}
    for budget in FPR_BUDGETS:
        threshold = np.quantile(s_cal, 1 - budget)
        tag = f"{budget * 100:g}pct"
        row[f"detection_at_{tag}"] = float((s_unk > threshold).mean())
        row[f"actual_fpr_at_{tag}"] = float((s_ben > threshold).mean())
    return row


# ----------------------------------------------------------------------------- one fold
def run_fold(held_out, frames, config, opts):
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
    arms, pairs, scores, detectors = build_arms(
        train,
        cal_benign,
        config,
        opts.rf_sets,
        opts.if_sets,
        opts.confidences,
        n_estimators=opts.n_estimators,
        name=f"unknown-eval-t{opts.n_estimators}",
    )

    labels_test = test["label"].to_numpy()
    test_benign = test[test["label"].eq("BENIGN")]
    slow_fast = {f: scale_time(test, f) for f in opts.speed_factors}

    results, unknown_alerts, unknown_verdicts = {}, {}, {}
    for name, model in arms.items():
        unknown_verdicts[name] = model.predict(unknown)
        unknown_alerts[name] = alert_mask(unknown_verdicts[name])
        row = summarize(alert_mask(model.predict(test)), labels_test, unknown_alerts[name], known)
        row["n_estimators"] = opts.n_estimators
        row.update(time_model(model, test, opts.latency_repeats))
        for factor, scaled in slow_fast.items():
            far, known_macro = far_and_known(alert_mask(model.predict(scaled)), labels_test, known)
            row[f"far_x{factor:g}"], row[f"known_macro_x{factor:g}"] = far, known_macro
        results[name] = row

    score_rows = {name: score_row(fn, cal_benign, test_benign, unknown) for name, fn in scores.items()}

    info = {
        "held_out": held_out,
        "n_estimators": opts.n_estimators,
        "known_attacks": known,
        "train_rows": len(train),
        "calibration_benign_rows": len(cal_benign),
        "test_rows": len(test),
        "test_benign_rows": len(test_benign),
        "unknown_rows": len(unknown),
        "if_thresholds": {f"IF{n}": d["threshold"] for n, d in detectors.items()},
        "unknown_rescued_by_IF": {
            arm: float((unknown_alerts[arm] & ~unknown_alerts[rf]).mean())
            for arm, rf in pairs.items()
        },
    }
    ref_arm = next((a for a in arms if a.startswith("RF") and a.endswith("only (conf 0.5)")), None)
    if ref_arm and "attack_type" in unknown_verdicts[ref_arm].columns:
        info["unknown_labelled_by_RF_0.5_as"] = unknown_verdicts[ref_arm]["attack_type"].value_counts().to_dict()
    session_col = next((c for c in ("session_id", "session") if c in unknown.columns), None)
    if session_col:
        sessions = unknown[session_col].to_numpy()
        info["unknown_detection_per_session"] = {
            arm: pd.Series(alerts).groupby(sessions).mean().round(4).to_dict()
            for arm, alerts in unknown_alerts.items()
        }
    return results, score_rows, info


# ----------------------------------------------------------------------------- merging results
def upsert_csv(path, new_rows, keys):
    """Add rows to a CSV; rows with the same keys are replaced, all others are kept."""
    new = pd.DataFrame(new_rows)
    if path.exists():
        old = pd.read_csv(path)
        if "tag" not in old.columns:                 # file written by an earlier version
            old["tag"] = "legacy"
        old = old.merge(new[keys].drop_duplicates(), on=keys, how="left", indicator=True)
        old = old[old["_merge"] == "left_only"].drop(columns="_merge")
        new = pd.concat([old, new], ignore_index=True)
    new.to_csv(path, index=False)
    return new


def upsert_json(path, new):
    data = json.loads(path.read_text()) if path.exists() else {}
    data.update(new)
    path.write_text(json.dumps(data, indent=2, default=float) + "\n")


def decision_table(view):
    """One row per arm, averaged over the stored folds."""
    g = view.groupby("arm")
    table = pd.DataFrame({
        "folds": g["held_out"].nunique(),
        "trees": g["n_estimators"].first() if "n_estimators" in view else np.nan,
        "unknown_mean": g["unknown_detection"].mean(),
        "unknown_worst": g["unknown_detection"].min(),
        "false_alarms_per_1000": g["benign_false_alarm_rate"].mean() * 1000,
        "known_macro": g["known_macro_detection"].mean(),
        "latency_p95_ms": g["latency_p95_ms"].median() if "latency_p95_ms" in view else np.nan,
    })
    for column in sorted(c for c in view.columns if c.startswith("far_x")):
        table[f"alarms_per_1000_{column[4:]}"] = g[column].mean() * 1000
    return table.sort_values("unknown_mean", ascending=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--holdout", nargs="*", help="attack labels to hold out one at a time (default: all)")
    parser.add_argument("--tag", default="default", help="name of this experiment setting; different tags never overwrite each other")
    parser.add_argument("--n-estimators", type=int, choices=[32, 64], default=32,
                        help="number of trees for Random Forest and Isolation Forest (32 or 64)")
    parser.add_argument("--rf-sets", nargs="+", choices=list(FEATURE_SETS), default=["24", "41"],
                        help="RF feature sets (23, 24, 40, 41)")
    parser.add_argument("--if-sets", nargs="+", choices=["24", "41"], default=["24", "41"],
                        help="IF feature sets (24 = portable + source flow rate, 41 = full with timing)")
    parser.add_argument("--confidences", nargs="+", type=float, default=[0.5, 0.9], help="RF vote-share thresholds")
    parser.add_argument("--score-thresholds", nargs="+", type=float, default=[0.3, 0.4, 0.5], help="1 - P(BENIGN) fallback thresholds for RFScoreRule")
    parser.add_argument("--speed-factors", nargs="*", type=float, default=[0.5, 2.0],
                        help="time-scale factors for the speed check (pass none to disable)")
    parser.add_argument("--latency-repeats", type=int, default=30)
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
    bad = [label for label in folds if label not in attacks]
    if bad:
        raise SystemExit(f"Not attack labels in the training sessions: {bad}. Available: {attacks}")

    args.reports.mkdir(parents=True, exist_ok=True)
    run_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    arm_rows, score_rows, details = [], [], {}
    for held_out in folds:
        print(f"\n=== Holding out {held_out} (n_estimators={args.n_estimators}) ===", flush=True)
        results, scores, info = run_fold(held_out, frames, config, args)
        shown = ["benign_false_alarm_rate", "known_macro_detection", "unknown_detection", "latency_p95_ms"]
        print(pd.DataFrame(results).T[shown].astype(float).round(4).to_string())
        print("-- score quality (unknown vs benign)")
        print(pd.DataFrame(scores).T.astype(float).round(4).to_string())
        print(f"  unknown flows: {info['unknown_rows']} | test benign flows: {info['test_benign_rows']}", flush=True)
        for arm, row in results.items():
            arm_rows.append({"tag": args.tag, "held_out": held_out, "arm": arm, "run_at": run_at, **row})
        for name, row in scores.items():
            score_rows.append({"tag": args.tag, "held_out": held_out, "score": name, "run_at": run_at, **row})
        details[f"{args.tag}/{held_out}"] = info

    merged = upsert_csv(args.reports / "summary.csv", arm_rows, ARM_KEYS)
    merged_scores = upsert_csv(args.reports / "scores.csv", score_rows, SCORE_KEYS)
    upsert_json(args.reports / "details.json", details)

    view = merged[merged["tag"] == args.tag].dropna(axis=1, how="all")   # hide columns this tag never produced
    print(f"\n##### Decision table for tag {args.tag!r}: folds stored = {sorted(view['held_out'].unique())}")
    print(decision_table(view).round(4).to_string())
    sv = merged_scores[merged_scores["tag"] == args.tag].dropna(axis=1, how="all")
    print("\n##### Score quality, mean over folds (threshold-free AUC, detection at matched false-alarm budgets)")
    print(sv.groupby("score").mean(numeric_only=True).round(4).to_string())
    print(f"\nSaved summary.csv, scores.csv and details.json in {args.reports}")


if __name__ == "__main__":
    main()