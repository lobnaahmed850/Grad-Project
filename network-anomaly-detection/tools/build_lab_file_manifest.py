import argparse
import hashlib
import json
import re
import socket
import struct
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

ATTACKER_IPS = {"10.10.1.11", "10.10.3.11", "10.10.4.11"}
BENIGN_CLIENT_IPS = {
    "10.10.1.20", "10.10.1.21", "10.10.1.22",
    "10.10.3.20", "10.10.3.21",
    "10.10.4.20", "10.10.4.21",
}


def classify_filename(stem: str) -> tuple[str, str] | None:
    """Return (group_key, unified_label) from filename, or None to skip Heartbleed."""
    s = stem.lower()

    if "heartbleed" in s or re.match(r"^sess_hb\d+", s):
        return None
    if "benign" in s or re.match(r"^sess_b\d+", s):
        return ("benign", "BENIGN")
    if "ddos" in s or re.match(r"^sess_d\d+", s):
        return ("ddos", "DDOS_LOIT")
    if "ftp" in s:
        return ("ftp_patator", "BRUTE_FORCE")
    if "ssh" in s:
        return ("ssh_patator", "BRUTE_FORCE")
    if "goldeneye" in s:
        return ("dos_goldeneye", "DOS")
    if "hulk" in s:
        return ("dos_hulk", "DOS")
    if "slowhttp" in s:
        return ("dos_slowhttptest", "DOS")
    if "slowloris" in s or "loris" in s:
        return ("dos_slowloris", "DOS")
    if "portscan" in s or "port_scan" in s or re.match(r"^sess_s\d+", s):
        return ("portscan", "PORT_SCAN")

    raise ValueError(f"Unrecognized PCAP filename pattern: '{stem}'")


def scan_pcap_actors_and_server(pcap_path: Path, is_benign: bool) -> tuple[list[str], str]:
    """Fast binary PCAP scan to extract (actor_ips, server_ip) without background benign contamination."""
    allowed_sources = BENIGN_CLIENT_IPS if is_benign else ATTACKER_IPS
    actor_counts = Counter()
    server_counts = Counter()

    with pcap_path.open("rb") as f:
        ghdr = f.read(24)
        if len(ghdr) < 24:
            raise ValueError(f"Invalid or empty PCAP: {pcap_path}")
        magic = struct.unpack("<I", ghdr[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            endian = "<"
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
            endian = ">"
        else:
            raise ValueError(f"Unsupported PCAP magic {hex(magic)} in {pcap_path}")

        linktype = struct.unpack(f"{endian}I", ghdr[20:24])[0]
        if linktype != 1:  # LINKTYPE_ETHERNET
            raise ValueError(f"Expected Ethernet linktype (1), got {linktype} in {pcap_path}")

        while True:
            phdr = f.read(16)
            if len(phdr) < 16:
                break
            incl_len = struct.unpack(f"{endian}I", phdr[8:12])[0]
            pkt = f.read(incl_len)
            if len(pkt) < 34:
                continue
            ethertype = struct.unpack("!H", pkt[12:14])[0]
            if ethertype != 0x0800:  # IPv4
                continue

            src_ip = socket.inet_ntoa(pkt[26:30])
            dst_ip = socket.inet_ntoa(pkt[30:34])
            if src_ip in allowed_sources and dst_ip.startswith("10.10.10.") and dst_ip != "10.10.10.53":
                actor_counts[src_ip] += 1
                server_counts[dst_ip] += 1

    if not actor_counts or not server_counts:
        raise ValueError(f"Could not find matching actor->server IPv4 flows in {pcap_path}")

    actors = sorted(actor_counts.keys())
    server_ip = server_counts.most_common(1)[0][0]
    return actors, server_ip


def assign_roles(group_key: str, pcaps: list[Path]) -> list[tuple[Path, str]]:
    pcaps = sorted(pcaps, key=lambda p: p.name.lower())
    n = len(pcaps)

    if group_key == "portscan":
        if n != 2:
            raise ValueError(f"Expected 2 PortScan PCAPs, got {n}")
        return [(pcaps[0], "train"), (pcaps[1], "test")]
    if group_key == "ftp_patator":
        if n != 2:
            raise ValueError(f"Expected 2 FTP-Patator PCAPs, got {n}")
        return [(pcaps[0], "train"), (pcaps[1], "calibration")]
    if group_key == "ssh_patator":
        if n != 2:
            raise ValueError(f"Expected 2 SSH-Patator PCAPs, got {n}")
        return [(pcaps[0], "train"), (pcaps[1], "test")]

    if n == 6:
        roles = ["train", "train", "train", "calibration", "calibration", "test"]
    elif n == 4:
        roles = ["train", "train", "calibration", "test"]
    elif n == 3:
        roles = ["train", "calibration", "test"]
    else:
        raise ValueError(f"Unexpected file count ({n}) for '{group_key}'")

    return list(zip(pcaps, roles))


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--pcaps-dir", type=Path, default=ROOT / "artifacts/sessions/lab_sessions_new")
    parser.add_argument(
        "--lab-out",
        type=Path,
        default=ROOT / "network-anomaly-detection/manifests/manifest.lab_whole_runs.json",
    )
    parser.add_argument(
        "--base-manifest",
        type=Path,
        default=ROOT / "network-anomaly-detection/manifests/manifest.merged.all.without.heartbleed.json",
    )
    parser.add_argument(
        "--merged-out",
        type=Path,
        default=ROOT / "network-anomaly-detection/manifests/manifest.merged.with.lab_whole_runs.json",
    )
    args = parser.parse_args()

    all_pcaps = sorted(args.pcaps_dir.glob("*.pcap"), key=lambda p: p.name.lower())
    if not all_pcaps:
        raise FileNotFoundError(f"No .pcap files found in {args.pcaps_dir}")

    grouped: dict[tuple[str, str], list[Path]] = defaultdict(list)
    skipped_hb = 0
    for pcap_path in all_pcaps:
        info = classify_filename(pcap_path.stem)
        if info is None:
            skipped_hb += 1
            continue
        grouped[info].append(pcap_path)

    lab_sessions = []
    for (group_key, label), pcaps in sorted(grouped.items()):
        for pcap_path, role in assign_roles(group_key, pcaps):
            actor_ips, server_ip = scan_pcap_actors_and_server(pcap_path, is_benign=(label == "BENIGN"))
            rel_pcap = pcap_path.resolve().relative_to(ROOT.resolve()).as_posix()
            lab_sessions.append({
                "session_id": pcap_path.stem,
                "pcap": rel_pcap,
                "label": label,
                "sha256": file_sha256(pcap_path),
                "role": role,
                "actor_ips": actor_ips,
                "server_ip": server_ip,
                "capture_dropped_packets": 0,
            })

    lab_manifest = {
        "schema": "netguard-sessions-v1",
        "scope": "Whole-run lab captures (FTP+SSH merged into BRUTE_FORCE; Heartbleed excluded)",
        "sessions": lab_sessions,
    }
    args.lab_out.parent.mkdir(parents=True, exist_ok=True)
    args.lab_out.write_text(json.dumps(lab_manifest, indent=2) + "\n")
    print(f"Wrote {len(lab_sessions)} lab sessions to {args.lab_out} (skipped {skipped_hb} Heartbleed files)")
    for s in lab_sessions:
        print(f"  {s['role']:11s} | {s['label']:11s} | {s['session_id']:24s} | actors={s['actor_ips']} -> {s['server_ip']}")

    base = json.loads(args.base_manifest.read_text())
    base_sessions = [
        s for s in base["sessions"]
        if not s["session_id"].startswith("lab_")
        and not s["session_id"].startswith("sess_")
        and "lab_test_filtered" not in s["pcap"]
    ]
    seen_ids = {s["session_id"] for s in base_sessions}
    seen_hashes = {s["sha256"] for s in base_sessions}

    merged_sessions = list(base_sessions)
    for s in lab_sessions:
        if s["session_id"] in seen_ids or s["sha256"] in seen_hashes:
            raise ValueError(f"Duplicate session detected: {s['session_id']}")
        merged_sessions.append(s)
        seen_ids.add(s["session_id"])
        seen_hashes.add(s["sha256"])

    merged = {
        "schema": "netguard-sessions-v1",
        "scope": "CIC-IDS2017 base + whole-run lab captures (Heartbleed excluded for unknown-attack testing)",
        "sessions": merged_sessions,
    }
    args.merged_out.write_text(json.dumps(merged, indent=2) + "\n")
    counts = Counter((s["role"], s["label"]) for s in merged_sessions)
    print(f"\nWrote {len(merged_sessions)} merged sessions to {args.merged_out}")
    for (role, label), n in sorted(counts.items()):
        print(f"  {role:11s} | {label:14s} | {n}")


if __name__ == "__main__":
    main()