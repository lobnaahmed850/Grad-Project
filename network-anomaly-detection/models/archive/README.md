# Archived model releases

These releases were trained on team branches but are **not** the serving default. They are kept so
that no trained model is lost while the model owner decides which one should serve.
`models/releases/current.json` still points to `lab-v3`.

| Release | Where | Model SHA-256 (prefix) | Origin | Test sessions / flows | False alarms | Category macro F1 | Can it serve today? |
|---|---|---|---|---|---|---|---|
| `lab-v3` (default) | `models/releases/lab-v3` | `72b8156d` | develop (mennatarik, `1d9335a`) | 36 / 49,016 | 0.184% | 0.9956 | Yes |
| `netguard-lab-v3` | `models/archive/netguard-lab-v3` | `0973256c` | `Net-Guard` branch, published there as `lab-v3` | 30 different sessions | 0.134% | 0.796 | Yes, same code hashes |
| `repro-v1` | `models/archive/repro-v1` | `758bc9c1` | `Net-Guard` branch | same manifest as `lab-v3` | 0.046% | 0.9958 | No: trained with an older `src/release.py`, so the loader rejects it |

Both teams had published a release named `lab-v3`. The `Net-Guard` one was renamed
`netguard-lab-v3` here so neither overwrites the other. Its reports are in
`reports/netguard-lab-v3/`; it also produced `candidate-selection-failed.json`, meaning no candidate
met every selection gate on its calibration sessions.

`repro-v1` scores best, but it can only serve after it is retrained with the current code, and that
needs the original session captures (see `docs/large-files.md`). Its run logs are in
`reports/repro-v1/run-logs/`.

## Decision needed from the model owner

1. Keep `lab-v3` as the default (recommended until a retrain exists), or
2. Retrain `repro-v1`'s recipe with the current code on the same manifest, then promote it with
   `tools/train_release.py`, or
3. Promote `netguard-lab-v3`. Its test set is different, so its scores can't be compared directly
   with the other two, and its category F1 is much lower.

The figures come from each release's own `evaluation.json`. Their test sets are not all the same,
so compare like with like.
