import json

import pytest

from wifi_defender.core.config import Settings
from wifi_defender.core.exceptions import ConfigError


def test_defaults_are_valid():
    assert Settings().problems() == []


@pytest.mark.parametrize("field,value", [
    ("gateway_ip", "not-an-ip"),
    ("trusted_ips", ["10.0.0.1", "999.1.1.1"]),
    ("trusted_macs", ["aa:bb:cc"]),
    ("dos_pps_threshold", 0),
    ("dos_pps_threshold", True),          # bool must not pass as int
    ("dos_pps_threshold", "3000"),
    ("alert_cooldown_s", -1),
    ("anomaly_margin", 0.9),
    ("baseline_seconds", 5),
    ("anomaly_enabled", "yes"),
    ("unknown_device_policy", "auto_block"),   # automatic blocking is not available
    ("log_level", "TRACE"),
])
def test_invalid_values_rejected(field, value):
    s = Settings(**{field: value})
    assert s.problems(), f"{field}={value!r} should be rejected"
    with pytest.raises(ConfigError):
        s.validate()


def test_all_problems_reported_together():
    s = Settings(gateway_ip="x", dos_pps_threshold=0)
    assert len(s.problems()) == 2


def test_save_and_load_roundtrip(tmp_path):
    p = tmp_path / "settings.json"
    Settings(gateway_ip="192.168.1.1", trusted_macs=["AA:BB:CC:DD:EE:FF"]).save(p)
    loaded, warning = Settings.load(p)
    assert warning is None
    assert loaded.gateway_ip == "192.168.1.1"


def test_save_refuses_invalid(tmp_path):
    with pytest.raises(ConfigError):
        Settings(dos_pps_threshold=-5).save(tmp_path / "s.json")
    assert not (tmp_path / "s.json").exists()


def test_missing_file_gives_defaults(tmp_path):
    s, warning = Settings.load(tmp_path / "nope.json")
    assert s == Settings() and warning is None


def test_corrupt_file_is_moved_aside_not_crashed(tmp_path):
    p = tmp_path / "settings.json"
    p.write_text("{ not json", encoding="utf-8")
    s, warning = Settings.load(p)
    assert s == Settings()
    assert warning and "defaults restored" in warning
    assert (tmp_path / "settings.json.bad").exists() and not p.exists()


def test_invalid_values_in_file_are_moved_aside(tmp_path):
    p = tmp_path / "settings.json"
    p.write_text(json.dumps({"dos_pps_threshold": -1}), encoding="utf-8")
    s, warning = Settings.load(p)
    assert s.dos_pps_threshold == Settings().dos_pps_threshold and warning


def test_unknown_keys_ignored(tmp_path):
    p = tmp_path / "settings.json"
    p.write_text(json.dumps({"future_option": 1, "gateway_ip": "10.0.0.1"}), encoding="utf-8")
    s, warning = Settings.load(p)
    assert s.gateway_ip == "10.0.0.1" and warning is None


def test_no_secret_fields_in_settings():
    names = " ".join(Settings.__dataclass_fields__).lower()
    for word in ("password", "token", "secret", "credential"):
        assert word not in names
