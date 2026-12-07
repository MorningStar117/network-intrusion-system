-- Wi-Fi Defender schema v1 (SRS section 5.1). All timestamps: UTC, ISO-8601 text ending in 'Z'.
-- Trust (administrative) and enforcement (network controller) are SEPARATE columns by design:
-- a device is only 'BLOCKED' after the controller confirms it (plan 3.4 / FR-087).

CREATE TABLE settings (
    setting_key TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    updated_by  TEXT
);

CREATE TABLE devices (
    device_id          TEXT PRIMARY KEY,               -- internal UUID, never an IP/MAC
    display_name       TEXT,
    device_type_estimate TEXT,                         -- estimate only, never certainty
    vendor_estimate    TEXT,
    identity_confidence TEXT NOT NULL DEFAULT 'LOW'
        CHECK (identity_confidence IN ('LOW','MEDIUM','HIGH')),
    needs_review       INTEGER NOT NULL DEFAULT 0 CHECK (needs_review IN (0,1)),
    trust_status       TEXT NOT NULL DEFAULT 'UNKNOWN'
        CHECK (trust_status IN ('UNKNOWN','TRUSTED','UNTRUSTED')),
    enforcement_status TEXT NOT NULL DEFAULT 'NONE'
        CHECK (enforcement_status IN ('NONE','REQUESTED','IN_PROGRESS','BLOCKED','FAILED','UNKNOWN')),
    presence_state     TEXT NOT NULL DEFAULT 'UNKNOWN'
        CHECK (presence_state IN ('CONNECTED','RECENTLY_SEEN','OFFLINE','UNKNOWN')),
    notes              TEXT,
    first_seen         TEXT NOT NULL,
    last_seen          TEXT NOT NULL,
    created_at         TEXT NOT NULL
);
CREATE INDEX idx_devices_trust ON devices(trust_status);
CREATE INDEX idx_devices_last_seen ON devices(last_seen);

CREATE TABLE device_identifiers (
    identifier_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id        TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    identifier_type  TEXT NOT NULL CHECK (identifier_type IN ('MAC','IPV4','IPV6','HOSTNAME','CONTROLLER_ID')),
    identifier_value TEXT NOT NULL,
    source           TEXT NOT NULL,                    -- e.g. CONTROLLER, ARP, DHCP, PACKET, MANUAL
    confidence       TEXT NOT NULL DEFAULT 'LOW' CHECK (confidence IN ('LOW','MEDIUM','HIGH')),
    first_seen       TEXT NOT NULL,
    last_seen        TEXT NOT NULL,
    notes            TEXT,
    UNIQUE (device_id, identifier_type, identifier_value, source)
);
CREATE INDEX idx_ident_lookup ON device_identifiers(identifier_type, identifier_value);

CREATE TABLE device_observations (
    observation_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id            TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    observed_at          TEXT NOT NULL,
    source               TEXT NOT NULL,
    observed_ip          TEXT,
    observed_mac         TEXT,
    hostname             TEXT,
    controller_client_id TEXT
);
CREATE INDEX idx_obs_device_time ON device_observations(device_id, observed_at);

CREATE TABLE trust_history (
    trust_event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id      TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    previous_state TEXT NOT NULL CHECK (previous_state IN ('UNKNOWN','TRUSTED','UNTRUSTED')),
    new_state      TEXT NOT NULL CHECK (new_state IN ('UNKNOWN','TRUSTED','UNTRUSTED')),
    actor          TEXT NOT NULL,
    decision_source TEXT NOT NULL,                     -- ADMIN | AUTO_MATCH | POLICY
    reason         TEXT,
    identity_evidence_json TEXT,                       -- evidence the decision was based on
    event_time     TEXT NOT NULL
);
CREATE INDEX idx_trust_device ON trust_history(device_id, event_time);

CREATE TABLE device_activity_windows (
    device_id     TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    window_start  TEXT NOT NULL,
    window_seconds INTEGER NOT NULL,
    data_source   TEXT NOT NULL CHECK (data_source IN ('PACKET','CONTROLLER')),
    packet_count  INTEGER,
    byte_count    INTEGER,
    packets_in    INTEGER,
    packets_out   INTEGER,
    bytes_in      INTEGER,
    bytes_out     INTEGER,
    protocol_shares_json TEXT,
    distinct_endpoints INTEGER,
    PRIMARY KEY (device_id, window_start, data_source)
);

CREATE TABLE capture_sessions (
    session_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    interface_id    TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    stopped_at      TEXT,
    captured_count  INTEGER NOT NULL DEFAULT 0,
    processed_count INTEGER NOT NULL DEFAULT 0,
    dropped_count   INTEGER NOT NULL DEFAULT 0,
    notes           TEXT
);

CREATE TABLE model_profiles (
    model_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    version            TEXT NOT NULL,
    scope              TEXT NOT NULL DEFAULT 'NETWORK' CHECK (scope IN ('NETWORK','DEVICE')),
    device_id          TEXT REFERENCES devices(device_id) ON DELETE CASCADE,
    trained_at         TEXT NOT NULL,
    feature_set_version TEXT NOT NULL,
    sample_count       INTEGER NOT NULL,
    baseline_start     TEXT,
    baseline_end       TEXT,
    backend            TEXT NOT NULL,                  -- 'scikit-learn' or a labelled fallback
    validation_json    TEXT,
    model_path         TEXT NOT NULL,
    model_sha256       TEXT NOT NULL,                  -- verified before loading (safe loading)
    is_active          INTEGER NOT NULL DEFAULT 0 CHECK (is_active IN (0,1))
);

CREATE TABLE events (
    event_id         TEXT PRIMARY KEY,                 -- UUID
    first_seen       TEXT NOT NULL,
    last_seen        TEXT NOT NULL,
    occurrences      INTEGER NOT NULL DEFAULT 1,
    category         TEXT NOT NULL,                    -- ARP | DNS | DOS | NEW_DEVICE | ANOMALY | SYSTEM
    rule_id          TEXT NOT NULL,
    detection_method TEXT NOT NULL CHECK (detection_method IN ('RULE','ML','SYSTEM')),
    severity         TEXT NOT NULL
        CHECK (severity IN ('INFORMATIONAL','LOW','MEDIUM','HIGH','CRITICAL')),
    status           TEXT NOT NULL DEFAULT 'NEW'
        CHECK (status IN ('NEW','ACKNOWLEDGED','INVESTIGATING','RESOLVED','FALSE_POSITIVE')),
    device_id        TEXT REFERENCES devices(device_id) ON DELETE SET NULL,
    source           TEXT,
    target           TEXT,
    description      TEXT NOT NULL,
    recommended_step TEXT,
    limitations      TEXT,
    score            REAL,                             -- meaning documented per detector
    admin_notes      TEXT,
    dedup_key        TEXT
);
CREATE INDEX idx_events_time ON events(first_seen);
CREATE INDEX idx_events_filter ON events(category, severity, status);
CREATE INDEX idx_events_device ON events(device_id);
CREATE INDEX idx_events_dedup ON events(dedup_key);

CREATE TABLE event_evidence (
    evidence_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id      TEXT NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
    evidence_type TEXT NOT NULL,
    evidence_json TEXT NOT NULL,                       -- metadata only, never packet payloads
    source        TEXT,
    observed_at   TEXT NOT NULL
);
CREATE INDEX idx_evidence_event ON event_evidence(event_id);

CREATE TABLE router_integrations (
    controller_id  TEXT PRIMARY KEY,
    vendor         TEXT NOT NULL,
    model          TEXT,
    endpoint_ref   TEXT,
    capabilities_json TEXT,
    status         TEXT NOT NULL DEFAULT 'UNCONFIGURED',
    credential_ref TEXT,                               -- reference to protected store; NEVER a secret
    created_at     TEXT NOT NULL
);

-- Immutable request record (FR-088). Outcomes go to network_action_status_log (append-only).
CREATE TABLE network_actions (
    action_id     TEXT PRIMARY KEY,
    device_id     TEXT NOT NULL REFERENCES devices(device_id) ON DELETE RESTRICT,
    controller_id TEXT REFERENCES router_integrations(controller_id) ON DELETE RESTRICT,
    action        TEXT NOT NULL CHECK (action IN ('DISCONNECT','BLOCK','UNBLOCK')),
    requested_by  TEXT NOT NULL,
    requested_at  TEXT NOT NULL,
    identity_evidence_json TEXT NOT NULL
);

CREATE TABLE network_action_status_log (
    log_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id   TEXT NOT NULL REFERENCES network_actions(action_id) ON DELETE RESTRICT,
    status      TEXT NOT NULL CHECK (status IN ('REQUESTED','IN_PROGRESS','SUCCEEDED','FAILED','UNKNOWN')),
    recorded_at TEXT NOT NULL,
    details     TEXT
);
CREATE INDEX idx_action_log ON network_action_status_log(action_id, recorded_at);

CREATE TABLE application_logs (
    log_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                TEXT NOT NULL,
    level             TEXT NOT NULL,
    component         TEXT NOT NULL,
    error_code        TEXT,
    sanitized_message TEXT NOT NULL
);

-- Append-only audit tables: ordinary code paths cannot alter or delete history (FR-026, FR-088).
CREATE TRIGGER trust_history_no_update BEFORE UPDATE ON trust_history
BEGIN SELECT RAISE(ABORT, 'trust_history is append-only'); END;
CREATE TRIGGER trust_history_no_delete BEFORE DELETE ON trust_history
BEGIN SELECT RAISE(ABORT, 'trust_history is append-only'); END;
CREATE TRIGGER network_actions_no_update BEFORE UPDATE ON network_actions
BEGIN SELECT RAISE(ABORT, 'network_actions is append-only'); END;
CREATE TRIGGER network_actions_no_delete BEFORE DELETE ON network_actions
BEGIN SELECT RAISE(ABORT, 'network_actions is append-only'); END;
CREATE TRIGGER action_log_no_update BEFORE UPDATE ON network_action_status_log
BEGIN SELECT RAISE(ABORT, 'network_action_status_log is append-only'); END;
CREATE TRIGGER action_log_no_delete BEFORE DELETE ON network_action_status_log
BEGIN SELECT RAISE(ABORT, 'network_action_status_log is append-only'); END;
