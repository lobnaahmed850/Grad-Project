"""Build the netguard-sessions-v1 JSON manifest for the plan-driven lab captures.

Everything comes from what the collector recorded, never from file names:
  lab/sessions/plan.csv      role, family label, split_group, tool, variant, protocol, link
  captures/<sid>*.params     capture_dropped_packets (must be 0), seed, tool parameters
  captures/<sid>*.actors.txt who sent what: "<container> <ip> ATTACK|BENIGN"
  captures/<sid>*.link.txt   the netem profile live during the capture

ATTACK actors get the session's family label; BENIGN actors (benign sessions, and background
clients inside attack sessions) get BENIGN through actor_labels. Tool, variant and protocol go
to metadata only, so the model is trained on behaviour families, never tool names.

Usage (from the repo root):
  python3 network-anomaly-detection/tools/build_lab_file_manifest.py
  python3 network-anomaly-detection/tools/build_lab_file_manifest.py \
      --merge-with network-anomaly-detection/manifests/<cicids>.json --merged-out <out>.json
"""
import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]          # Grad-Project, the root train_release.py uses
NAD = ROOT / "network-anomaly-detection"
LAB = NAD / "lab"

# Every lab server an actor can talk to: server-a/b/c, victim-tls and DNS (benign clients resolve
# names). sessions.load_role keeps only actor -> server_ips flows, so router chatter and
# server-initiated flows stay out.
LAB_SERVERS = ["10.10.10.10", "10.10.10.11", "10.10.10.12", "10.10.10.30", "10.10.10.53"]
ROLES = ("train", "calibration", "test")


def read_kv(path: Path) -> dict:
    values = {}
    for line in path.read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values.setdefault(key.strip(), value.strip())
    return values


def read_actors(path: Path) -> list[tuple[str, str, str]]:
    actors = []
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] in ("ATTACK", "BENIGN"):
            actors.append((parts[0], parts[1], parts[2]))
        elif parts:
            raise ValueError(f"{path.name}: unexpected line {line!r}")
    return actors


def find_capture(captures: Path, sid: str) -> Path:
    found = sorted({*captures.glob(f"{sid}.pcap"), *captures.glob(f"{sid}_*.pcap")})
    if len(found) != 1:
        raise ValueError(f"{sid}: expected exactly one pcap, found {[p.name for p in found]}")
    return found[0]


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def link_profile(path: Path) -> str:
    if not path.exists():
        return "unknown"
    match = re.search(r"delay (\S+) rate (\S+)", path.read_text())
    return f"delay_{match.group(1)}_rate_{match.group(2)}" if match else "unknown"


def build_session(row: dict, captures: Path, background_benign: bool) -> dict:
    sid, family, role = row["session_id"], row["family"], row["role"]
    if role not in ROLES:
        raise ValueError(f"{sid}: role {role!r} is not one of {ROLES}")
    pcap = find_capture(captures, sid)
    base = pcap.with_suffix("")
    params_path, actors_path = base.with_suffix(".params"), base.with_suffix(".actors.txt")
    for needed in (params_path, actors_path):
        if not needed.exists():
            raise ValueError(f"{sid}: missing {needed.name}")
    params = read_kv(params_path)

    if params.get("label") != family:
        raise ValueError(f"{sid}: .params label {params.get('label')!r} != plan family {family!r}")
    dropped = params.get("capture_dropped_packets")
    if dropped != "0":
        raise ValueError(f"{sid}: capture_dropped_packets={dropped}; recapture this session")
    if pcap.stat().st_size <= 24:
        raise ValueError(f"{sid}: {pcap.name} holds no packets")

    actor_labels = {}
    for _name, ip, kind in read_actors(actors_path):
        if kind == "BENIGN" and family != "BENIGN" and not background_benign:
            continue
        label = family if kind == "ATTACK" else "BENIGN"
        if actor_labels.setdefault(ip, label) != label:
            raise ValueError(f"{sid}: {ip} is listed as both ATTACK and BENIGN")
    if family != "BENIGN" and family not in actor_labels.values():
        raise ValueError(f"{sid}: no ATTACK actor in {actors_path.name}")
    if not actor_labels:
        raise ValueError(f"{sid}: no actors in {actors_path.name}")

    targets = [t for t in re.split(r"[ ,;]+", params.get("targets", params.get("target", ""))) if t]
    target_ips = [m.group(0) for t in targets if (m := re.search(r"10\.10\.10\.\d+", t))]
    server_ip = target_ips[0] if target_ips else LAB_SERVERS[0]

    metadata = {key: row[key] for key in ("family", "split_group", "tool", "variant", "protocol", "link")}
    metadata["background_benign"] = row["background"] == "1"
    metadata["link_profile"] = link_profile(base.with_suffix(".link.txt"))
    metadata["params"] = {k: v for k, v in params.items() if k not in ("label", "capture")}

    return {
        "session_id": sid,
        "role": role,
        "label": family,
        "pcap": pcap.resolve().relative_to(ROOT.resolve()).as_posix(),
        "sha256": file_sha256(pcap),
        "actor_ips": sorted(actor_labels),
        "actor_labels": dict(sorted(actor_labels.items())),
        "server_ip": server_ip,
        "server_ips": LAB_SERVERS,
        "capture_dropped_packets": 0,
        "metadata": metadata,
    }


def check_split_rules(sessions: list[dict]) -> list[str]:
    """Mirror train_release.py's rules on the class sets of each role (by actor label)."""
    labels = defaultdict(set)
    for s in sessions:
        labels[s["role"]].update(s["actor_labels"].values())
    problems = []
    if labels["train"] != labels["calibration"]:
        problems.append(f"train labels {sorted(labels['train'])} != calibration {sorted(labels['calibration'])}")
    if not labels["train"] <= labels["test"]:
        problems.append(f"test lacks {sorted(labels['train'] - labels['test'])}")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--plan", type=Path, default=LAB / "sessions/plan.csv")
    parser.add_argument("--captures", type=Path, default=LAB / "captures")
    parser.add_argument("--out", type=Path, default=NAD / "manifests/manifest.lab_plan_v1.json")
    parser.add_argument("--no-background-benign", action="store_true",
                        help="drop background benign clients from attack sessions")
    parser.add_argument("--merge-with", type=Path,
                        help="base manifest (e.g. CICIDS2017) to merge; its sess_*/lab_* sessions are dropped")
    parser.add_argument("--merged-out", type=Path)
    args = parser.parse_args()
    if bool(args.merge_with) != bool(args.merged_out):
        parser.error("--merge-with and --merged-out go together")

    with args.plan.open(newline="") as handle:
        rows = [r for r in csv.DictReader(handle) if r["session_id"].strip()]

    sessions, errors = [], []
    for row in rows:
        try:
            sessions.append(build_session(row, args.captures, not args.no_background_benign))
        except ValueError as error:
            errors.append(str(error))
    if errors:
        print("Manifest NOT written:", *errors, sep="\n  ", file=sys.stderr)
        return 1

    problems = check_split_rules(sessions)
    if problems:
        print("Manifest NOT written, split rules broken:", *problems, sep="\n  ", file=sys.stderr)
        return 1

    manifest = {
        "schema": "netguard-sessions-v1",
        "scope": "Plan-driven lab captures (lab/sessions/plan.csv); labels are behaviour families",
        "sessions": sessions,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(manifest, indent=2) + "\n")

    print(f"Wrote {len(sessions)} sessions to {args.out.resolve().relative_to(ROOT.resolve())}\n")
    print(f"  {'role':11s} {'label':11s} {'split_group':12s} {'session':12s} {'tool/variant':26s} actors")
    for s in sorted(sessions, key=lambda s: (ROLES.index(s["role"]), s["label"], s["session_id"])):
        m = s["metadata"]
        kinds = Counter(s["actor_labels"].values())
        actors = ", ".join(f"{n} {label}" for label, n in sorted(kinds.items()))
        print(f"  {s['role']:11s} {s['label']:11s} {m['split_group']:12s} {s['session_id']:12s} "
              f"{m['tool'] + '/' + m['variant']:26s} {actors}")
    trained = {lab for s in sessions if s["role"] == "train" for lab in s["actor_labels"].values()}
    test_only = sorted({s["label"] for s in sessions} - trained)
    if test_only:
        print(f"\nTest-only classes: {test_only} -> pass each as --unseen-label to train_release.py")

    if args.merge_with:
        base = json.loads(args.merge_with.read_text())
        kept = [s for s in base["sessions"] if not s["session_id"].startswith(("sess_", "lab_"))]
        ids, hashes = {s["session_id"] for s in kept}, {s["sha256"] for s in kept}
        for s in sessions:
            if s["session_id"] in ids or s["sha256"] in hashes:
                print(f"Duplicate session {s['session_id']} in base manifest", file=sys.stderr)
                return 1
        merged = {"schema": "netguard-sessions-v1",
                  "scope": f"{args.merge_with.name} + plan-driven lab captures",
                  "sessions": kept + sessions}
        args.merged_out.write_text(json.dumps(merged, indent=2) + "\n")
        print(f"\nWrote {len(merged['sessions'])} merged sessions to {args.merged_out}")
        for (role, label), n in sorted(Counter((s["role"], s["label"]) for s in merged["sessions"]).items()):
            print(f"  {role:11s} {label:14s} {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
