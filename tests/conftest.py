import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Every test gets its own data directory; the real user profile is never touched."""
    monkeypatch.setenv("WIFI_DEFENDER_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


@pytest.fixture(autouse=True)
def no_network_resolution(monkeypatch):
    """Tests must be hermetic: building packets must never send ARP/ND probes."""
    try:
        from scapy.all import conf
    except ImportError:
        return

    def refuse(*_a, **_k):
        raise AssertionError("test tried to resolve a MAC address on the network; give Ether() explicit src/dst")
    monkeypatch.setattr(conf.neighbor, "resolve", refuse)
