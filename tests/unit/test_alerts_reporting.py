import csv
import sqlite3

import pytest

from wifi_defender.alerts.alert_service import AlertError, AlertService
from wifi_defender.alerts.deduplication import OpenEvent, decide
from wifi_defender.alerts.notifications import should_notify
from wifi_defender.core.config import Settings
from wifi_defender.core.exceptions import DatabaseError
from wifi_defender.detection.event_models import DetectionEvent, Severity
from wifi_defender.discovery.inventory_service import InventoryService
from wifi_defender.reporting.csv_export import export_actions, export_devices, export_events, safe_cell
from wifi_defender.reporting.incident_report import build_report_html
from wifi_defender.storage.backup import PENDING, apply_pending_restore, backup_database, stage_restore
from wifi_defender.storage.database import Database
from wifi_defender.storage.retention import cleanup


@pytest.fixture
def env(tmp_path):
    db = Database(tmp_path / "a.db")
    db.migrate()
    inv = InventoryService(db)
    clock = [1000.0]
    svc = AlertService(db, inv, Settings(alert_cooldown_s=30), clock=lambda: clock[0])
    svc.clock_ref = clock
    yield svc, db, inv, tmp_path
    db.close()


def ev(ts=1000.0, sev=Severity.MEDIUM, key="k1", **kw):
    base = dict(category="ARP", rule_id="ARP-001", method="RULE", severity=sev, description="d", ts=ts,
                dedup_key=key)
    base.update(kw)
    return DetectionEvent(**base)


# ---- dedup (pure) ----
def test_decide_matrix():
    st = OpenEvent("e", 2, last_ts=100, last_notified_ts=100)
    assert decide(None, 2, 100, 30, 300) == "new"
    assert decide(st, 2, 110, 30, 300) == "silent"
    assert decide(st, 3, 110, 30, 300) == "escalate"
    assert decide(st, 2, 140, 30, 300) == "recurred"
    assert decide(st, 2, 1000, 30, 300) == "new"                   # beyond merge window
    assert decide(st, 2, 110, 30, 300, still_open=False) == "new"  # resolved -> a fresh event


# ---- service ----
def test_new_event_persisted_with_evidence_and_device_link(env):
    svc, db, inv, _ = env
    did, _ = inv.observe("ARP", mac="00:11:22:33:44:55", ip="192.168.1.30")
    eid = svc.handle(ev(source_mac="00:11:22:33:44:55", evidence={"a": 1}, recommended_step="do x",
                        limitations="only host"))
    row = svc.get(eid)
    assert row["device_id"] == did and row["status"] == "NEW" and row["recommended_step"] == "do x"
    assert '"a": 1' in row["evidence"][0]["evidence_json"]
    assert len(row["dedup_key"]) == 40                                # hashed, never raw names


def test_repeats_within_cooldown_dedup_and_flood_is_cheap(env):
    svc, db, _, _ = env
    first = svc.handle(ev(ts=1000))
    for i in range(500):
        svc.clock_ref[0] = 1000 + i * 0.01
        assert svc.handle(ev(ts=1000 + i * 0.01)) == first
    svc.flush()
    assert db.query("SELECT COUNT(*) FROM events")[0][0] == 1
    assert svc.get(first)["occurrences"] == 501


def test_escalation_updates_severity_and_notifies(env):
    svc, _, _, _ = env
    seen = []
    svc.add_listener(lambda row, kind: seen.append((kind, row.get("severity"))))
    svc.handle(ev(sev=Severity.LOW))
    svc.handle(ev(ts=1001, sev=Severity.CRITICAL))
    assert seen == [("new", "LOW"), ("escalated", "CRITICAL")]


def test_recurrence_after_cooldown_merges_then_new_after_window(env):
    svc, db, _, _ = env
    a = svc.handle(ev(ts=1000))
    svc.clock_ref[0] = 1040
    assert svc.handle(ev(ts=1040)) == a                              # recurred, same event
    svc.clock_ref[0] = 5000
    b = svc.handle(ev(ts=5000))
    assert b != a and db.query("SELECT COUNT(*) FROM events")[0][0] == 2


def test_resolved_event_gets_fresh_incident_on_recurrence(env):
    svc, _, _, _ = env
    a = svc.handle(ev(ts=1000))
    svc.set_status(a, "RESOLVED", "admin", "fixed")
    assert svc.handle(ev(ts=1001)) != a


def test_listener_failure_does_not_break_handling(env):
    svc, _, _, _ = env
    svc.add_listener(lambda *a: (_ for _ in ()).throw(RuntimeError("tray crashed")))
    assert svc.handle(ev())


def test_lifecycle_and_notes_audit(env):
    svc, _, _, _ = env
    eid = svc.handle(ev())
    svc.set_status(eid, "ACKNOWLEDGED", "francis")
    svc.add_note(eid, "francis", "checked the router")
    svc.set_status(eid, "FALSE_POSITIVE", "francis", "router reboot")
    notes = svc.get(eid)["admin_notes"]
    assert "ACKNOWLEDGED" in notes and "checked the router" in notes and "FALSE_POSITIVE" in notes
    with pytest.raises(AlertError):
        svc.set_status(eid, "BOGUS", "x")
    with pytest.raises(AlertError):
        svc.set_status(eid, "RESOLVED", " ")
    with pytest.raises(AlertError):
        svc.set_status("nope", "RESOLVED", "x")


def test_search_filters_and_counts(env):
    svc, _, _, _ = env
    svc.handle(ev(ts=1000, key="a", category="ARP", sev=Severity.HIGH, description="gateway changed"))
    svc.handle(ev(ts=2000, key="b", category="DNS", sev=Severity.LOW, description="unmatched reply"))
    e3 = svc.handle(ev(ts=3000, key="c", category="DOS", sev=Severity.MEDIUM, description="flood"))
    svc.set_status(e3, "RESOLVED", "x")
    assert len(svc.search(categories=["ARP"])) == 1
    assert len(svc.search(severities=["LOW", "HIGH"])) == 2
    assert len(svc.search(since=1500, until=2500)) == 1
    assert len(svc.search(text="GATEWAY")) == 1
    assert len(svc.search(statuses=["RESOLVED"])) == 1
    c = svc.counts()
    assert c["open_total"] == 2 and c["HIGH"] == 1 and c["MEDIUM"] == 0   # resolved not counted


def test_privacy_setting_hides_dns_names(env):
    svc, _, _, _ = env
    svc.settings.store_dns_names = False
    eid = svc.handle(ev(category="DNS", description="conflict for secret-bank.example", evidence={"qname": "secret-bank.example"}))
    row = svc.get(eid)
    assert "secret-bank" not in row["description"] and "secret-bank" not in row["evidence"][0]["evidence_json"]


def test_notification_policy():
    s = Settings(notify_min_severity="HIGH")
    assert should_notify("CRITICAL", "ARP", s) and not should_notify("MEDIUM", "DOS", s)
    assert should_notify("INFORMATIONAL", "NEW_DEVICE", s)
    assert not should_notify("CRITICAL", "ARP", Settings(tray_notifications=False))


# ---- exports ----
def test_csv_safe_cell_and_stable_schema(env, tmp_path):
    svc, db, inv, _ = env
    assert safe_cell("=HYPERLINK('x')") == "'=HYPERLINK('x')" and safe_cell("+1") == "'+1" and safe_cell("ok") == "ok"
    inv.observe("DHCP", mac="00:11:22:33:44:55", hostname="=cmd|' /C calc'!A0")
    svc.handle(ev(description="@SUM(A1)"))
    p = tmp_path / "e.csv"
    assert export_events(svc.search(), p) == 1
    rows = list(csv.reader(p.open(encoding="utf-8-sig")))
    assert rows[0][0] == "event_id" and rows[1][rows[0].index("description")] == "'@SUM(A1)"
    d = tmp_path / "d.csv"
    export_devices(inv.list_devices(), d)
    cells = list(csv.reader(d.open(encoding="utf-8-sig")))
    assert any(c.startswith("'=cmd") for c in cells[1])
    a = tmp_path / "a.csv"
    assert export_actions(db, a) == 0 and a.read_text(encoding="utf-8-sig").startswith("action_id")


def test_report_escapes_html_and_states_limits(env):
    svc, _, _, _ = env
    svc.handle(ev(description="<script>alert(1)</script>", evidence={"x": "<b>"}))
    html = build_report_html(svc, svc.search(), "Report <1>", "all time", "none")
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    assert "Packet contents are never recorded" in html and "Report &lt;1&gt;" in html


# ---- retention ----
def test_retention_keeps_open_incidents_and_recent_data(env):
    svc, db, _, _ = env
    old_open = svc.handle(ev(ts=1000, key="o"))
    old_done = svc.handle(ev(ts=1001, key="d"))
    svc.set_status(old_done, "RESOLVED", "x")
    out = cleanup(db, Settings(retention_events_days=1), now=1000 + 10 * 86400)
    assert out["events"] == 1
    assert svc.get(old_open) is not None and svc.get(old_done) is None


# ---- backup ----
def test_backup_verify_and_staged_restore(env):
    svc, db, inv, tmp = env
    svc.handle(ev())
    b = backup_database(db, tmp / "bk" / "b.db")
    svc.handle(ev(key="later", ts=9000))
    data = tmp / "data"
    data.mkdir()
    staged = stage_restore(b, data)
    assert staged.name == PENDING
    live = data / "live.db"
    d2 = Database(live)
    d2.migrate()
    d2.close()
    assert apply_pending_restore(data, live)
    r = Database(live)
    assert r.query("SELECT COUNT(*) FROM events")[0][0] == 1          # restored the earlier state
    assert (data / "live.db.before_restore").exists() and not (data / PENDING).exists()
    r.close()


def test_restore_rejects_garbage_and_newer_backups(env):
    _, _, _, tmp = env
    junk = tmp / "junk.db"
    junk.write_bytes(b"not a database at all" * 100)
    with pytest.raises(DatabaseError):
        stage_restore(junk, tmp)
    other = tmp / "other.db"
    c = sqlite3.connect(other)
    c.execute("CREATE TABLE t(x)")
    c.commit()
    c.close()
    with pytest.raises(DatabaseError, match="not a Wi-Fi Defender"):
        stage_restore(other, tmp)
    newer = tmp / "newer.db"
    d = Database(newer)
    d.migrate()
    d.execute("INSERT INTO schema_migrations VALUES (99,'f','x','t')")
    d.close()
    with pytest.raises(DatabaseError, match="newer"):
        stage_restore(newer, tmp)


def test_support_bundle_has_no_database_or_secrets(tmp_path):
    import zipfile

    from wifi_defender.app import bootstrap
    from wifi_defender.diagnostics.support_bundle import create_support_bundle
    ctx = bootstrap()
    import logging
    logging.getLogger("t").error("router login password=hunter2 failed")
    for h in logging.getLogger().handlers:
        h.flush()
    out = create_support_bundle(ctx, tmp_path / "s.zip")
    with zipfile.ZipFile(out) as z:
        names = z.namelist()
        text = " ".join(z.read(n).decode("utf-8", "replace") for n in names)
    assert not any(n.endswith((".db", ".pcap")) for n in names) and "hunter2" not in text
    assert "DIAGNOSTICS" in text and "[OK] Database" in text
    ctx.close()


def test_migrations_are_a_real_package_for_frozen_builds():
    import importlib
    pkg = importlib.import_module("wifi_defender.storage.migrations")
    assert getattr(pkg, "__file__", None)           # regular package, not a namespace dir


def test_iso_from_epoch_handles_dates_before_1970():
    """Regression (found on Windows): datetime.fromtimestamp raises OSError for negative epochs there."""
    from wifi_defender.storage.database import iso_from_epoch
    assert iso_from_epoch(0) == "1970-01-01T00:00:00.000Z"
    assert iso_from_epoch(-86400) == "1969-12-31T00:00:00.000Z"
    assert iso_from_epoch(1_700_000_000.5) == "2023-11-14T22:13:20.500Z"
