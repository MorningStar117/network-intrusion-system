import threading
import time

import pytest

from tests.fixtures import packets as p
from wifi_defender.capture.adapter_manager import CaptureError
from wifi_defender.capture.capture_service import CaptureService, CaptureState
from wifi_defender.storage.database import Database


class FakeSource:
    """Test double for the capture engine: tests push packets by calling feed()."""

    def __init__(self, fail_start=None):
        self.cb, self.alive, self.err = None, False, None
        self.fail_start, self.stopped = fail_start, 0

    def start(self, on_packet):
        if self.fail_start:
            raise CaptureError(self.fail_start)
        self.cb, self.alive = on_packet, True

    def stop(self):
        self.alive, self.stopped = False, self.stopped + 1

    def is_alive(self):
        return self.alive

    def error(self):
        return self.err

    def feed(self, pkt, n=1):
        for _ in range(n):
            self.cb(pkt)


def wait_for(cond, timeout=3.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.01)
    return False


@pytest.fixture
def make():
    made = []

    def _make(**kw):
        src = kw.pop("src", FakeSource())
        svc = CaptureService(source_factory=lambda i, b: src, **kw)
        made.append(svc)
        return svc, src
    yield _make
    for s in made:
        s.stop()


def test_packets_flow_to_sink_and_counters(make):
    svc, src = make()
    got = []
    svc.add_sink(got.append)
    svc.start("eth0")
    src.feed(p.tcp_syn(), 5)
    src.feed(p.ipv6_packet(), 2)
    assert wait_for(lambda: svc.stats().processed == 5 and svc.stats().unsupported == 2)
    st = svc.stats()
    assert (st.state, st.captured, st.dropped, st.errors) == (CaptureState.RUNNING, 7, 0, 0)
    assert len(got) == 5 and got[0].proto == "TCP"


def test_start_and_stop_are_idempotent(make):
    svc, src = make()
    svc.start("eth0")
    svc.start("eth0")
    svc.stop()
    svc.stop()
    assert src.stopped == 1 and svc.stats().state is CaptureState.STOPPED


def test_start_failure_sets_failed_and_raises(make):
    svc, _ = make(src=FakeSource(fail_start="Npcap is not installed"))
    with pytest.raises(CaptureError, match="Npcap"):
        svc.start("eth0")
    st = svc.stats()
    assert st.state is CaptureState.FAILED and "Npcap" in st.error


def test_can_restart_after_failure(make):
    bad = FakeSource(fail_start="x")
    svc = CaptureService(source_factory=lambda i, b: bad)
    with pytest.raises(CaptureError):
        svc.start("eth0")
    good = FakeSource()
    svc._source_factory = lambda i, b: good
    svc.start("eth0")
    assert svc.stats().state is CaptureState.RUNNING and svc.stats().error is None
    svc.stop()


def test_dead_capture_thread_is_reported_not_hidden(make):
    svc, src = make()
    svc.start("eth0")
    src.alive, src.err = False, "adapter removed"
    st = svc.stats()
    assert st.state is CaptureState.FAILED and st.error == "adapter removed"


def test_queue_overflow_is_bounded_and_counted(make):
    release = threading.Event()
    svc, src = make(queue_size=50)
    svc.add_sink(lambda r: release.wait(5))     # slow consumer blocks the worker
    svc.start("eth0")
    src.feed(p.tcp_syn(), 1000)
    st = svc.stats()
    assert st.captured == 1000
    assert st.dropped >= 1000 - 50 - 1          # everything beyond queue + the one in flight
    assert st.queue_depth <= st.queue_capacity == 50      # memory stays bounded
    # every captured packet is accounted for: dropped, waiting, or at most one in flight
    unaccounted = st.captured - st.dropped - st.queue_depth - st.processed
    assert 0 <= unaccounted <= 1
    release.set()


def test_counters_reconcile_after_drain(make):
    svc, src = make(queue_size=100)
    svc.start("eth0")
    src.feed(p.tcp_syn(), 500)
    svc.stop()                                   # stop drains the queue
    st = svc.stats()
    assert st.captured == 500
    assert st.processed + st.dropped + st.unsupported + st.errors == 500


def test_sink_exception_does_not_stop_capture(make):
    svc, src = make()
    seen = []

    def bad(_):
        raise RuntimeError("consumer bug")
    svc.add_sink(bad)
    svc.add_sink(seen.append)
    svc.start("eth0")
    src.feed(p.tcp_syn(), 3)
    assert wait_for(lambda: svc.stats().processed == 3)
    assert svc.stats().sink_errors == 3 and len(seen) == 3
    assert svc.stats().state is CaptureState.RUNNING


def test_normalizer_exception_counted_as_error(make):
    def broken(pkt):
        raise ValueError("bad packet")
    svc, src = make(normalizer=broken)
    svc.start("eth0")
    src.feed(p.tcp_syn(), 4)
    assert wait_for(lambda: svc.stats().errors == 4)
    assert svc.stats().state is CaptureState.RUNNING


def test_late_packets_after_stop_are_ignored(make):
    svc, src = make()
    svc.start("eth0")
    svc.stop()
    src.feed(p.tcp_syn(), 10)
    assert svc.stats().captured == 0


def test_callback_does_no_parsing(make):
    calls = []
    svc, src = make(normalizer=lambda pkt: calls.append(threading.current_thread().name))
    svc.start("eth0")
    src.feed(p.tcp_syn(), 1)
    assert wait_for(lambda: calls)
    assert calls[0] == "capture-worker"          # normalisation never runs in the capture thread


def test_session_recorded_in_database(make, tmp_path):
    db = Database(tmp_path / "s.db")
    db.migrate()
    svc, src = make(db=db)
    svc.start("Wi-Fi")
    src.feed(p.tcp_syn(), 20)
    wait_for(lambda: svc.stats().processed == 20)
    svc.stop()
    row = db.query("SELECT interface_id, stopped_at, captured_count, processed_count "
                   "FROM capture_sessions")[0]
    assert row["interface_id"] == "Wi-Fi" and row["stopped_at"]
    assert (row["captured_count"], row["processed_count"]) == (20, 20)
    db.close()


def test_database_failure_does_not_break_capture(make, tmp_path):
    db = Database(tmp_path / "s.db")        # NOT migrated: capture_sessions table is missing
    svc, src = make(db=db)
    svc.start("eth0")
    src.feed(p.tcp_syn(), 2)
    assert wait_for(lambda: svc.stats().processed == 2)
    svc.stop()
    db.close()


def test_throughput_smoke(make):
    svc, src = make(queue_size=20000)
    svc.start("eth0")
    t0 = time.monotonic()
    src.feed(p.tcp_syn(), 5000)
    assert wait_for(lambda: svc.stats().processed + svc.stats().dropped == 5000, 15)
    rate = 5000 / (time.monotonic() - t0)
    print(f"synthetic normalisation throughput: {rate:,.0f} pkt/s (sandbox, not a Windows figure)")
    assert svc.stats().dropped == 0
