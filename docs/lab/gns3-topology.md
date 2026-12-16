# Team GNS3 lab topology

The Security subteam's GNS3 lab runs from a Red Hat server VM through routers R1 (Cisco) and IOU2
(Cisco IOU) to a Windows Server VM, with a Cloud1 link to the outside. GNS3 can capture on any of
those links, so attack reruns can save pcaps directly. The Docker lab in
`network-anomaly-detection/lab/` reproduces this layout with FRRouting and Linux containers, and
removes the outside link on purpose.

Diagram contributed on the `Security` branch:

<img width="1269" height="533" alt="image" src="https://github.com/user-attachments/assets/113b196f-468c-4af3-bade-a6653c3ae606" />

## Captures from the GNS3 lab

Keep GNS3 or VM captures in the team's approved storage. For each run, record the run ID, capture
point, timestamps, endpoint roles, link profile, capture tool version, packet drops and SHA-256,
and register the files in [`docs/large-files.md`](../large-files.md). See
[`capture-provenance.md`](capture-provenance.md) for how runs become training data.

## Exposed lab keys

The `Security` and `Net-Guard` branches contain lab private keys (CA, web server, SSH). Treat them
as exposed: find out where they were trusted (GNS3 VMs, browsers that imported the lab CA, SSH
`authorized_keys`), remove them there, and record the outcome before reusing the old environment.
The maintained lab generates its own keys with `network-anomaly-detection/lab/certs/generate.sh`.
