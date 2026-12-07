import os
import subprocess
import sys
from pathlib import Path

import pytest

from wifi_defender.capture.adapter_manager import AdapterInfo, CaptureError, list_adapters
from wifi_defender.capture.npcap_check import check_npcap


def test_npcap_not_applicable_off_windows():
    s = check_npcap(platform="linux")
    assert not s.applicable and s.installed is None


def test_npcap_found():
    s = check_npcap(platform="win32", file_exists=lambda path: path.endswith(r"Npcap\wpcap.dll"),
                    system_root=r"C:\Windows")
    assert s.installed is True


def test_npcap_missing_gives_guidance():
    s = check_npcap(platform="win32", file_exists=lambda path: False)
    assert s.installed is False and "npcap.com" in s.guidance


def ad(name, desc, ip, loop=False, wifi=False):
    return AdapterInfo(name, desc, ip, "00:00:00:00:00:00", loop, wifi)


def test_adapters_sorted_wireless_first_loopback_last():
    out = list_adapters(lambda: [ad("lo", "lo", "127.0.0.1", loop=True),
                                 ad("Ethernet", "Intel Ethernet", "10.0.0.2"),
                                 ad("Wi-Fi", "Intel Wi-Fi 6", "10.0.0.3", wifi=True)])
    assert [a.name for a in out] == ["Wi-Fi", "Ethernet", "lo"]


def test_enumeration_failure_becomes_capture_error():
    def boom():
        raise OSError("no pcap")
    with pytest.raises(CaptureError, match="no pcap"):
        list_adapters(boom)


def test_real_enumeration_initializes_scapy_in_fresh_process():
    root = Path(__file__).resolve().parents[2]
    env = os.environ.copy()
    src = str(root / "src")
    env["PYTHONPATH"] = os.pathsep.join(filter(None, (src, env.get("PYTHONPATH", ""))))
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from wifi_defender.capture.adapter_manager import list_adapters; print(len(list_adapters()))",
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert int(result.stdout.strip()) > 0
