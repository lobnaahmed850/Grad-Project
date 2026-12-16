# Unknown-attack evaluation records (Mariam, `eval/unknown-attack-eval`)

These six release manifests come from the `eval/unknown-attack-eval` branch (commits `0676ac4` to
`b39cb2b`, 1 to 16 December 2026). They were originally committed under a top-level `releases/`
folder, which the serving loader never reads, so they now live here. Their reports stay in
`reports/<release>/`, and the session manifests used to train them are in `manifests/`.

**They can't serve as they are:** the `model.joblib` files were never committed. They are
evaluation records.

| Release | Candidate chosen | Test sessions / flows | False alarms | Recall | Category macro F1 |
|---|---|---|---|---|---|
| `integration-dos-merged_v3_0.5` | `rf24-t32-d12-conf-0.5-unk-none` | 55 / 72,543 | 0.307% | 0.9844 | 0.9604 |
| `integration-dos-merged_v4_lab_adapted` | `…-unk-0.5` | 55 / 72,543 | 0.249% | 0.9845 | 0.8538 |
| `integration-dos-merged_v4_lab_adapted_heldout_eval` | `…-unk-0.4` | 14 / 11,346 | 0.000% | 0.9997 | 0.7636 |
| `lab-whole-runs-unk05` | `…-unk-0.5` | 69 / 94,587 | 0.713% | 0.9892 | 0.8501 |
| `lab-whole-runs-unk05_nodns` | `…-unk-0.5` | 63 / 93,598 | 0.081% | 0.9999 | 0.8733 |
| `lab-whole-v1` | `…-unk-none` | 63 / 94,527 | 0.637% | 0.9886 | 0.9594 |

Figures are copied from each `reports/<release>/evaluation.json`. The test sets differ, so compare
like with like.

## Implementation hashes

All six record `flow_extractor.py 9b74f937`, `streaming.py 11f6c82d` and `release.py 4a5ddd2d`.
These are the SHA-256 hashes of the current `src/` files **with CRLF line endings**: the models were
trained on exactly this code, from a Windows checkout. The serving loader hashes the LF files
(`76ca19d7`, `8818b321`, `c43c9bd1`), so it would reject the bundles even though the code is the same.

To make one of them servable:

1. Recover its `model.joblib` from the machine that trained it and check `model_sha256` in the
   manifest.
2. Retrain it on an LF checkout (`.gitattributes` enforces LF) with the same manifest, or have the
   model owner approve re-recording the LF hashes, with this note as evidence.
3. Promote it through `tools/train_release.py` and a reviewed PR, never by editing `current.json`.

## Reproducing

`tools/train_release.py` now has `--require-unknown-gate`, which drops the `unk-none` candidate as
Mariam's later runs did, and `--unseen-label` for test-only classes (the bundle is then
evaluation-only and never promoted). `tools/build_lab_file_manifest.py` builds session manifests
from lab pcap file names. The pcaps themselves are outside Git (see `docs/large-files.md`).
