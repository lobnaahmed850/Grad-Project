"""Train on complete runs, select/calibrate without test access, then evaluate once."""
from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.feature_contract import PORTABLE_FEATURES, PORTABLE_WITH_TIMING
from src.metrics import evaluate
from src.release import RELEASES, ReleaseModel, environment, sha256
from src.sessions import exclude_overlap, load_role, read_manifest
from src.streaming import FEATURE_VERSION, FlowConfig

ROOT = Path(__file__).resolve().parents[2]
FEATURES_24 = PORTABLE_FEATURES + ["source flow rate"]
FEATURES_41 = PORTABLE_WITH_TIMING + ["source flow rate"]


def matrix(frame, features):
    values = frame[features].to_numpy(dtype=np.float64, copy=True)
    values[~np.isfinite(values)] = np.nan
    return values


def latency(model, sample, repeats=100):
    timings = []
    row = sample.iloc[:1]
    model.predict(row)
    for _ in range(repeats):
        started = time.perf_counter_ns()
        model.predict(row)
        timings.append((time.perf_counter_ns() - started) / 1e6)
    return {
        "mean_ms": float(np.mean(timings)),
        "p50_ms": float(np.median(timings)),
        "p95_ms": float(np.quantile(timings, 0.95)),
        "p99_ms": float(np.quantile(timings, 0.99)),
        "max_ms": max(timings),
    }


def unknown_candidates(unknown_threshold, require_unknown_gate=False):
    gated = tuple(dict.fromkeys((unknown_threshold, 0.5)))
    return gated if require_unknown_gate else gated + (None,)


def train(
    manifest_path,
    release_dir,
    reports,
    unknown_threshold=0.4,
    max_p95_ms=15.0,
    *,
    unseen_labels=(),
    require_unknown_gate=False,
):
    if release_dir.exists():
        raise ValueError("Release directory exists; never overwrite an evaluated model")
    reports.mkdir(parents=True, exist_ok=True)
    config = FlowConfig(idle_seconds=1.0, active_seconds=8.0, rate_window_seconds=1.0)
    manifest = read_manifest(manifest_path, ROOT)
    print("Extracting training and calibration sessions", flush=True)
    training, train_excluded = load_role(manifest, "train", ROOT, config)
    calibration_all, cal_excluded = load_role(manifest, "calibration", ROOT, config)
    calibration, cal_overlap = exclude_overlap(training, calibration_all, FEATURES_41)
    expected = set(training["label"])
    unseen = set(unseen_labels)
    if unseen & (expected | set(calibration_all["label"])):
        raise ValueError("Declared unseen labels must be absent from training and calibration")
    if set(calibration["label"]) != expected or "BENIGN" not in expected or len(expected) < 2:
        raise ValueError("Independent calibration must retain benign and every training attack category after overlap removal")

    candidates = []
    all_metrics = {}

    # Chosen lab-v3 recipe: RF-only, 24 features (portable + source flow rate), 32 trees, depth 12, conf 0.5
    clf24_t32 = Pipeline([
        ("imputer", SimpleImputer(strategy="median", keep_empty_features=True)),
        ("forest", RandomForestClassifier(
            n_estimators=32,
            max_depth=12,
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=1,
        )),
    ]).fit(matrix(training, FEATURES_24), training["label"].to_numpy())

    for unk_thresh in unknown_candidates(unknown_threshold, require_unknown_gate):
        tag_label = "none" if unk_thresh is None else f"{unk_thresh:g}"
        identifier = f"rf24-t32-d12-conf-0.5-unk-{tag_label}"
        model = ReleaseModel(
            clf24_t32,
            FEATURES_24,
            release_dir.name,
            config,
            confidence=0.5,
            unknown_score_threshold=unk_thresh,
        )
        metrics = evaluate(model, calibration)
        speed = latency(model, calibration, repeats=30)
        all_metrics[identifier] = {"calibration": metrics, "latency": speed}
        candidates.append((identifier, model, metrics, speed))

    eligible = [
        item for item in candidates
        if item[2]["false_positive_rate"] <= 0.03
        and item[2]["macro_detection_rate"] >= 0.7
        and item[3]["p95_ms"] <= max_p95_ms
    ]
    if not eligible:
        (reports / "candidate-selection-failed.json").write_text(json.dumps(all_metrics, indent=2))
        raise ValueError(
            f"No candidate satisfies calibration FPR <=3%, macro detection >=70% and single-flow P95 <={max_p95_ms:g} ms"
        )
    chosen = max(
        eligible,
        key=lambda item: (item[2]["category_macro_f1"], item[2]["macro_detection_rate"], -item[3]["mean_ms"]),
    )
    identifier, model, calibration_metrics, speed = chosen
    selection = {
        "chosen": identifier,
        "policy": f"calibration FPR<=3%, macro detection>=70%, P95 single-flow<={max_p95_ms:g}ms; maximize category macro F1",
        "feature_version": FEATURE_VERSION,
        "flow_config": asdict(config),
        "candidates": all_metrics,
        "calibration_overlap": cal_overlap,
        "environment": environment(),
        "selection_completed_unix": time.time(),
        "test_used_for_selection": False,
    }
    (reports / "selection.json").write_text(json.dumps(selection, indent=2, allow_nan=False) + "\n")

    print(f"Frozen choice: {identifier}. Opening final test sessions now.", flush=True)
    test_all, test_excluded = load_role(manifest, "test", ROOT, config)
    reference = pd.concat([training, calibration_all], ignore_index=True)
    test, test_overlap = exclude_overlap(reference, test_all, FEATURES_41)
    if set(test["label"]) != expected | unseen:
        raise ValueError("Final test must contain independently novel examples for every known and declared unseen class")

    final = evaluate(model, test)
    final["unseen_test_labels"] = sorted(unseen)
    final["promotion_allowed"] = not unseen
    final["all_independent_session_rows_secondary"] = evaluate(model, test_all)
    final["latency_single_flow"] = latency(model, test, repeats=200)
    final["overlap"] = test_overlap
    final["acceptance"] = {
        "fpr_point_estimate_at_most_3pct": final["false_positive_rate"] <= 0.03,
        "macro_detection_at_least_70pct": final["macro_detection_rate"] >= 0.7,
        f"p95_single_flow_at_most_{max_p95_ms:g}ms": final["latency_single_flow"]["p95_ms"] <= max_p95_ms,
        "scope": "independent synthetic Docker sessions; sample uncertainty and external validation remain",
    }
    final["acceptance"]["passed"] = all(value for value in final["acceptance"].values() if isinstance(value, bool))

    provenance = {
        "manifest_sha256": sha256(manifest_path),
        "manifest": manifest,
        "selection_sha256": sha256(reports / "selection.json"),
        "chosen_candidate": identifier,
        "training_rows": len(training),
        "calibration_rows": len(calibration),
        "test_rows": len(test),
        "excluded_reverse_or_unrelated_rows": {**train_excluded, **cal_excluded, **test_excluded},
        "preprocessing": "median imputation fitted on training sessions only; infinities become missing",
        "labels": "scenario assignment; only actor-originating flows to the lab server are scored",
    }
    model.save(release_dir, provenance, final)
    loaded = ReleaseModel.load(release_dir)
    before, after = model.predict(test), loaded.predict(test)
    if not before.equals(after):
        raise AssertionError("Reloaded model predictions differ from evaluated model")
    final["reload_predictions_identical"] = True
    (reports / "evaluation.json").write_text(json.dumps(final, indent=2, allow_nan=False) + "\n")

    if not final["acceptance"]["passed"]:
        raise ValueError("Frozen model failed final acceptance; artifact retained but default was not promoted")
    if unseen:
        return final
    pointer = release_dir.parent / "current.json"
    temporary = pointer.with_suffix(".tmp")
    temporary.write_text(json.dumps({"release": release_dir.name, "feature_version": FEATURE_VERSION}, indent=2) + "\n")
    temporary.replace(pointer)
    print(
        json.dumps(
            {
                "default_release": str(release_dir),
                "false_positive_rate": final["false_positive_rate"],
                "macro_detection_rate": final["macro_detection_rate"],
                "latency": final["latency_single_flow"],
            },
            indent=2,
        ),
        flush=True,
    )
    return final


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--release", type=Path, default=RELEASES / "lab-v3")
    parser.add_argument("--reports", type=Path, default=ROOT / "network-anomaly-detection/reports/lab-v3")
    parser.add_argument("--unknown-threshold", type=float, default=0.4)
    parser.add_argument("--max-p95-ms", type=float, default=15.0)
    parser.add_argument("--unseen-label", action="append", default=[],
                        help="Declare a test-only class. Any resulting bundle is evaluation-only.")
    parser.add_argument("--require-unknown-gate", action="store_true",
                        help="Only consider candidates with an unknown-score gate (drops the 'unk-none' candidate).")
    args = parser.parse_args()
    train(
        args.manifest,
        args.release,
        args.reports,
        unknown_threshold=args.unknown_threshold,
        max_p95_ms=args.max_p95_ms,
        unseen_labels=args.unseen_label,
        require_unknown_gate=args.require_unknown_gate,
    )
