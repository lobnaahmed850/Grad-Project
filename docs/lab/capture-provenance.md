# Capture provenance

`network-anomaly-detection/lab/sessions/manifest.csv` (from the `Net-Guard` branch) indexes the lab
runs with session IDs, labels, actor information, UTC timestamps and link profiles. Use it to find
captures. A row in the index alone does not prove a capture is intact or fit for training.

For each run used in training or evaluation:

1. Get the pcap and record its SHA-256 and the capture tool's packet-drop statistics.
2. Map scenario labels and actor direction to the serving taxonomy
   (`LAB_CHANGES.md`, section 5).
3. Assign whole runs, never single flows, to training, calibration or test.
4. Validate the manifest with `src.sessions.read_manifest`.
5. Keep raw captures and generated logs outside Git, and list them in
   [`docs/large-files.md`](../large-files.md).

Old flow CSVs (`network-anomaly-detection/localdata/`) are diagnostic evidence only, until their
pcaps and extractor version can be checked.

## Release compatibility

A model release can only serve if its manifest's implementation hashes match the serving code.
Renaming a bundle or editing its hashes does not make it compatible; it has to be retrained with
the current code. The archived releases and the decision they need are described in
[`network-anomaly-detection/models/archive/README.md`](../../network-anomaly-detection/models/archive/README.md).

Releases trained on a Windows checkout record the hashes of CRLF line endings, so they never match
a Linux checkout even when the code is the same. Train on a checkout with LF line endings
(`git config core.autocrlf false`, or the repository's `.gitattributes`).
