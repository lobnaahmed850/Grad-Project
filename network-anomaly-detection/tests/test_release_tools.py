import pytest

import build_lab_file_manifest as lab_manifest
import train_release


def test_unknown_gate_candidates_keep_default_selection_space():
    assert train_release.unknown_candidates(0.4) == (0.4, 0.5, None)
    assert train_release.unknown_candidates(0.4, require_unknown_gate=True) == (0.4, 0.5)
    assert train_release.unknown_candidates(0.5, require_unknown_gate=True) == (0.5,)


@pytest.mark.parametrize(
    "stem, expected",
    [
        ("sess_b01", ("benign", "BENIGN")),
        ("run1_portscan", ("portscan", "PORT_SCAN")),
        ("run2_ssh_patator", ("ssh_patator", "BRUTE_FORCE")),
        ("dos_slowloris_3", ("dos_slowloris", "DOS")),
        ("sess_d04", ("ddos", "DDOS_LOIT")),
    ],
)
def test_lab_file_names_map_to_serving_labels(stem, expected):
    assert lab_manifest.classify_filename(stem) == expected


def test_lab_file_manifest_skips_heartbleed_and_rejects_unknown_names():
    assert lab_manifest.classify_filename("run1_heartbleed") is None
    with pytest.raises(ValueError, match="Unrecognized"):
        lab_manifest.classify_filename("mystery_capture")
