import hashlib
import json
from types import SimpleNamespace

import pytest

import build_cicids_schedule as schedule
from src.sessions import read_manifest


@pytest.mark.parametrize("duplicate", [False, True])
def test_merged_manifest_uses_reader_schema_and_rejects_shared_captures(tmp_path, monkeypatch, duplicate):
    monkeypatch.setattr(schedule, "ROOT", tmp_path)
    manifests = []
    for index in range(2):
        sessions = []
        for role in ("train", "calibration", "test"):
            capture = tmp_path / f"{index}-{role}.pcap"
            contents = role.encode() if duplicate else capture.name.encode()
            capture.write_bytes(contents)
            sessions.append({"session_id": capture.stem, "pcap": capture.name, "role": role,
                             "sha256": hashlib.sha256(contents).hexdigest(), "label": "BENIGN",
                             "actor_ips": ["192.0.2.1"], "capture_dropped_packets": 0})
        manifest = tmp_path / f"{index}.json"
        manifest.write_text(json.dumps({"schema": "netguard-sessions-v1", "sessions": sessions}))
        manifests.append(manifest)
    output = tmp_path / "merged.json"
    args = SimpleNamespace(manifests=manifests, out=output)
    if duplicate:
        with pytest.raises(ValueError, match="Duplicate capture checksum"):
            schedule.merge_manifests(args)
        assert not output.exists()
    else:
        schedule.merge_manifests(args)
        assert len(read_manifest(output, tmp_path)["sessions"]) == 6
        with pytest.raises(FileExistsError):
            schedule.merge_manifests(args)
