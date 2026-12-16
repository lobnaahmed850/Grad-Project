# AI-NetGuard documentation index

Start with the [root README](../README.md) for the quick start, and with
[CONTRIBUTING.md](../CONTRIBUTING.md) before opening a branch or pull request.

Some links point to files added by the stacked integration PRs (#17, #18, #22 and #23).
They resolve once the PRs are merged in the order #15 → #22 → #18 → #17 → #16 → #23.

## System and validation

| Document | What it covers |
|---|---|
| [architecture-and-validation.md](architecture-and-validation.md) | Services, data flow, feature contract, session-based ML methodology |
| [technical-report.md](technical-report.md) | What was broken, what changed, model selection and measured results |
| [validation-commands.md](validation-commands.md) | Exact commands used to reproduce tests, parity checks and evaluations |
| [project-status-and-roadmap.md](project-status-and-roadmap.md) | What is finished, what is not, and the ordered work plan |
| [engineering-progress.md](engineering-progress.md) | Chronological engineering log |
| [large-files.md](large-files.md) | Datasets, captures and models kept outside Git (Drive) with checksums |
| [legacy-ml-workflow.md](legacy-ml-workflow.md) | The original notebook workflow, kept for history; **not** the current default |
| [network-topology.svg](network-topology.svg), [network-workflow.svg](network-workflow.svg) | Docker lab topology and packet-to-alert workflow |

## ML pipeline and models

| Document | What it covers |
|---|---|
| [network-anomaly-detection/README.md](../network-anomaly-detection/README.md) | ML commands: extraction, session collection, training, evaluation |
| [models/archive/README.md](../network-anomaly-detection/models/archive/README.md) | Archived bundles (`netguard-lab-v3`, `repro-v1`) and the pending model-owner decision |
| [models/archive/unknown-attack-eval/README.md](../network-anomaly-detection/models/archive/unknown-attack-eval/README.md) | Unknown-attack evaluation release records (no servable model files) |

The serving default is set by `network-anomaly-detection/models/releases/current.json`
(currently `lab-v3`).

## Laboratory

| Document | What it covers |
|---|---|
| [network-anomaly-detection/lab/README.md](../network-anomaly-detection/lab/README.md) | Multi-LAN FRR lab: build, run, capture |
| [network-anomaly-detection/lab/LAB_CHANGES.md](../network-anomaly-detection/lab/LAB_CHANGES.md) | Net-Guard lab change log |
| [lab/session-capture-pipeline.md](lab/session-capture-pipeline.md) | Session capture and manifest pipeline |
| [lab/capture-provenance.md](lab/capture-provenance.md) | Provenance of team captures |
| [lab/gns3-topology.md](lab/gns3-topology.md) | The Security team's GNS3 topology |

## SIEM and syslog

| Document | What it covers |
|---|---|
| [syslog-collector.md](syslog-collector.md) | Collector design, parser coverage, configuration, load results |
| [windows-event-forwarding.md](windows-event-forwarding.md) | NXLog / Snare forwarding from Windows hosts |
| [siem/gns3-attack-scenarios.md](siem/gns3-attack-scenarios.md) | GNS3 attack scenarios used to produce syslog captures |
| [siem/load-generator-report-lobna.md](siem/load-generator-report-lobna.md) | Original syslog load-generator report |
| [siem/gns3-vm-load-test.md](siem/gns3-vm-load-test.md) | GNS3/VM syslog load test: runbook, script and acceptance criteria L1–L6 |

## Security and code quality

| Document | What it covers |
|---|---|
| [security/credential-incident-GH-14.md](security/credential-incident-GH-14.md) | Open credential incident: exposed token and lab keys, required revocation and rotation |
| [code-quality/ruff-triage.md](code-quality/ruff-triage.md) | Ruff findings by category, what was fixed (#23) and what was deferred |

## Engineering workflow

| Document | What it covers |
|---|---|
| [standards/ENG-SCM-001-branching-workflow-standard.md](standards/ENG-SCM-001-branching-workflow-standard.md) | Approved branching and workflow standard (source: `ENG-SCM-001_v1.2_Approved.docx`) |
| [standards/repository-settings-checklist.md](standards/repository-settings-checklist.md) | Settings the repository owner must apply (rulesets, default branch, merge methods) |
| [standards/migration-from-legacy-branches.md](standards/migration-from-legacy-branches.md) | How each legacy branch maps into the new workflow |
| [standards/migration-report-2026-12-16.md](standards/migration-report-2026-12-16.md) | Migration and final reconciliation report |
| [standards/reviewer-guide-GH-14.md](standards/reviewer-guide-GH-14.md) | What to review in each integration PR, with test evidence and risks |
| [standards/release-readiness-1.0.0.md](standards/release-readiness-1.0.0.md) | Gates for the first release; not cut yet |
| [standards/branch-cleanup-inventory.md](standards/branch-cleanup-inventory.md) | Every remote branch, where its work is preserved, and the deletion recommendation |
| [standards/CODEOWNERS.proposed](standards/CODEOWNERS.proposed) | Proposed code owners from commit authorship; inactive until the owner adopts it |
