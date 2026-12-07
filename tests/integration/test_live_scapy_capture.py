"""Real Scapy capture on the loopback interface (no mocks). Skipped where capture is not permitted.

These prove the ScapySource -> queue -> normaliser path against genuine sniffed packets. They do
NOT prove Windows/Npcap/Wi-Fi behaviour - that must be run on the target PC.
"""

import socket
import time

import pytest

from wifi_defender.capture.adapter_manager import CaptureError, list_adapters
from wifi_defender.capture.capture_service import CaptureService, CaptureState


def loopback():
    return next((a for a in list_adapters() if a.is_loopback), None)


@pytest.fixture
def svc():
    s = CaptureService()
    yield s
    s.stop()


def test_bogus_adapter_fails_visibly(svc):
    with pytest.raises(CaptureError):
        svc.start("definitely-not-an-adapter-xyz")
    st = svc.stats()
    assert st.state is CaptureState.FAILED and st.error


def test_live_loopback_capture_end_to_end(svc):
    lo = loopback()
    if lo is None:
        pytest.skip("no loopback adapter")
    got = []
    svc.add_sink(got.append)
    try:
        svc.start(lo.name)
    except CaptureError as exc:
        pytest.skip(f"capture not permitted here: {exc}")
    time.sleep(0.5)
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _ in range(20):
        tx.sendto(b"payload-must-not-be-kept", ("127.0.0.1", 40123))
    tx.close()
    end = time.monotonic() + 5
    while time.monotonic() < end and not any(r.dport == 40123 for r in got):
        time.sleep(0.05)
    svc.stop()
    hits = [r for r in got if r.dport == 40123]
    assert hits, "no packet to port 40123 was captured"
    assert hits[0].proto == "UDP" and hits[0].ip_dst == "127.0.0.1"
    assert b"payload-must-not-be-kept" not in repr(hits[0]).encode()
    assert svc.stats().state is CaptureState.STOPPED
