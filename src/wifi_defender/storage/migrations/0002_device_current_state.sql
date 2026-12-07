-- Denormalised "current" fields for fast device lists; history stays in identifiers/observations.
ALTER TABLE devices ADD COLUMN is_self INTEGER NOT NULL DEFAULT 0 CHECK (is_self IN (0,1));
ALTER TABLE devices ADD COLUMN current_mac TEXT;
ALTER TABLE devices ADD COLUMN current_ip TEXT;
ALTER TABLE devices ADD COLUMN current_hostname TEXT;
ALTER TABLE devices ADD COLUMN last_source TEXT;
ALTER TABLE devices ADD COLUMN controller_client_id TEXT;
CREATE INDEX idx_devices_mac ON devices(current_mac);
CREATE INDEX idx_events_status ON events(status);
