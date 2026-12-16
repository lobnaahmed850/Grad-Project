# Net-Guard capture provenance

The `Net-Guard` branch (`7296671`) records 34 runs under `network-anomaly-detection/lab/sessions/manifest.csv`, with session IDs, labels, actor information, UTC timestamps and link profiles. Use that index as a starting point when locating captures. A row in the index alone cannot establish capture integrity or qualify a run for training.

For each candidate run, obtain the capture and pair it with a verified checksum and original capture-drop statistics. Map scenario labels and actor direction to the serving taxonomy, assign whole runs to training, calibration or test, and validate the manifest through `src.sessions.read_manifest`. Keep generated logs and raw captures outside Git.

The legacy branch's `lab-v3` manifest, binary and reports conflict with the restored release. PR #13's test log shows a serving implementation hash mismatch in the default-bundle test and two sensor tests. Keep the restored release pointer until the team can reproduce the candidate with the serving feature extractor and independently validate the resulting bundle. Renaming the bundle or refreshing its hashes cannot establish that compatibility.

The `lab.bak` tree duplicates much of the previous lab and the new lab contains checked-in private keys. The existing branches preserve both environments. Review the credentials and capture provenance before adopting any component into the maintained Compose stack.
