# Security lab handoff

The `Security` branch (`ff58bf0`) contains the Security team's GNS3 topology, benign scenarios and historical flow tables. Its `README.md` is the reference for the original topology and dataset location. This repository's [integration topology](network-topology.svg) describes the separate Docker validation environment.

Keep GNS3 or VM captures in the team's approved storage. Record the run ID, the capture point, timestamps, endpoint roles, link profile, capture-tool version, packet drops and SHA-256. Register the artifacts in [the large-file inventory](large-files.md). Treat old flow CSVs as diagnostic evidence until the corresponding packet captures and extractor version can be verified.

The legacy Security tree contains checked-in lab private keys. Treat these credentials as exposed. Confirm where they were used and rotate them wherever they were trusted. Record the outcome before reusing the legacy environment. The migration preserves the original branch for team review and uses the maintained integration Compose project as the validation baseline.
