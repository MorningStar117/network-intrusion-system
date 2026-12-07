import sqlite3

import pytest

from wifi_defender.core.exceptions import MigrationError
from wifi_defender.storage.database import Database, Migration, load_migrations, utc_now


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "t.db")
    d.migrate()
    yield d
    d.close()


def add_device(db, did="d1", **kw):
    now = utc_now()
    db.execute("INSERT INTO devices(device_id, first_seen, last_seen, created_at, "
               "trust_status, enforcement_status) VALUES (?,?,?,?,?,?)",
               (did, now, now, now, kw.get("trust", "UNKNOWN"), kw.get("enf", "NONE")))


def test_migrate_creates_schema_and_is_idempotent(tmp_path):
    d = Database(tmp_path / "x.db")
    assert d.schema_version() == 0
    assert d.migrate() == len(load_migrations())
    assert d.migrate() == len(load_migrations())   # second run applies nothing
    tables = {r["name"] for r in d.query("SELECT name FROM sqlite_master WHERE type='table'")}
    for t in ("devices", "events", "trust_history", "network_actions", "model_profiles",
              "device_identifiers", "device_observations", "event_evidence", "settings"):
        assert t in tables
    d.close()


def test_wal_and_foreign_keys_enabled(db):
    assert db.query("PRAGMA foreign_keys")[0][0] == 1
    assert db.query("PRAGMA journal_mode")[0][0].lower() == "wal"


def test_tampered_migration_detected(tmp_path):
    d = Database(tmp_path / "x.db")
    d.migrate()
    real = load_migrations()
    forged = Migration(1, real[0].name, real[0].sql + "\n-- sneaky change")
    with pytest.raises(MigrationError, match="modified"):
        d.migrate([forged, *real[1:]])
    d.close()


def test_newer_database_refused(tmp_path):
    d = Database(tmp_path / "x.db")
    d.migrate()
    d.execute("INSERT INTO schema_migrations VALUES (99,'future','x','now')")
    with pytest.raises(MigrationError, match="newer"):
        d.migrate()
    d.close()


def test_failed_migration_rolls_back_completely(tmp_path):
    d = Database(tmp_path / "x.db")
    good = Migration(1, "good", "CREATE TABLE a(x INTEGER);")
    bad = Migration(2, "bad", "CREATE TABLE b(x INTEGER); THIS IS NOT SQL;")
    with pytest.raises(MigrationError, match="failed"):
        d.migrate([good, bad])
    assert d.schema_version() == 1                       # v1 stays applied
    names = {r["name"] for r in d.query("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "a" in names and "b" not in names             # v2 left no partial table
    d.close()


def test_non_contiguous_versions_rejected(tmp_path):
    (tmp_path / "0001_a.sql").write_text("select 1;")
    (tmp_path / "0003_c.sql").write_text("select 1;")
    with pytest.raises(MigrationError, match="contiguous"):
        load_migrations(tmp_path)


def test_trust_and_enforcement_are_separate_columns(db):
    add_device(db, "d1", trust="TRUSTED", enf="BLOCKED")   # trusted AND blocked is representable
    row = db.query("SELECT trust_status, enforcement_status FROM devices")[0]
    assert (row[0], row[1]) == ("TRUSTED", "BLOCKED")


def test_invalid_states_rejected_by_constraints(db):
    with pytest.raises(sqlite3.IntegrityError):
        add_device(db, "d2", trust="BLOCKED")        # BLOCKED is not a trust state
    with pytest.raises(sqlite3.IntegrityError):
        add_device(db, "d3", enf="MAYBE")


def test_foreign_keys_enforced(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO device_observations(device_id, observed_at, source) "
                   "VALUES ('ghost', 'now', 'ARP')")


def test_cascade_removes_children(db):
    add_device(db)
    db.execute("INSERT INTO device_observations(device_id, observed_at, source) "
               "VALUES ('d1', 'now', 'ARP')")
    db.execute("DELETE FROM devices WHERE device_id='d1'")
    assert db.query("SELECT COUNT(*) FROM device_observations")[0][0] == 0


def test_trust_history_is_append_only(db):
    add_device(db)
    db.execute("INSERT INTO trust_history(device_id, previous_state, new_state, actor, "
               "decision_source, event_time) VALUES ('d1','UNKNOWN','TRUSTED','admin','ADMIN','t')")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        db.execute("UPDATE trust_history SET new_state='UNTRUSTED'")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        db.execute("DELETE FROM trust_history")


def test_network_action_audit_is_append_only_and_protected(db):
    add_device(db)
    db.execute("INSERT INTO network_actions(action_id, device_id, action, requested_by, "
               "requested_at, identity_evidence_json) VALUES ('a1','d1','BLOCK','admin','t','{}')")
    db.execute("INSERT INTO network_action_status_log(action_id, status, recorded_at) "
               "VALUES ('a1','REQUESTED','t')")
    for stmt in ("UPDATE network_actions SET action='UNBLOCK'", "DELETE FROM network_actions",
                 "UPDATE network_action_status_log SET status='SUCCEEDED'",
                 "DELETE FROM network_action_status_log"):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            db.execute(stmt)
    with pytest.raises(sqlite3.DatabaseError):          # also cannot orphan audit by device delete
        db.execute("DELETE FROM devices WHERE device_id='d1'")


def test_transaction_rolls_back_on_error(db):
    with pytest.raises(RuntimeError):
        with db.transaction() as conn:
            now = utc_now()
            conn.execute("INSERT INTO devices(device_id, first_seen, last_seen, created_at) "
                         "VALUES ('r1',?,?,?)", (now, now, now))
            raise RuntimeError("boom")
    assert db.query("SELECT COUNT(*) FROM devices")[0][0] == 0


def test_event_severity_levels_match_srs(db):
    for sev in ("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
        db.execute("INSERT INTO events(event_id, first_seen, last_seen, category, rule_id, "
                   "detection_method, severity, description) VALUES (?,?,?,?,?,?,?,?)",
                   (f"e-{sev}", "t", "t", "ARP", "r", "RULE", sev, "d"))
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO events(event_id, first_seen, last_seen, category, rule_id, "
                   "detection_method, severity, description) VALUES "
                   "('x','t','t','ARP','r','RULE','SEVERE','d')")


def test_sql_injection_attempt_is_inert(db):
    evil = "x'); DROP TABLE devices; --"
    db.execute("INSERT INTO settings(setting_key, value, updated_at) VALUES (?,?,?)",
               (evil, "v", utc_now()))
    assert db.query("SELECT COUNT(*) FROM devices")[0][0] == 0
    assert db.query("SELECT setting_key FROM settings")[0][0] == evil


def test_integrity_check_clean(db):
    assert db.integrity_check() == []


def test_utc_timestamp_format():
    t = utc_now()
    assert t.endswith("Z") and len(t) == 24
