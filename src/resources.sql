-- Settings and references are committed with the service record. Log lines
-- have a separate database and can never evict audit history.
CREATE TABLE audit_events (
 id INTEGER PRIMARY KEY,
 created INTEGER NOT NULL DEFAULT (unixepoch()),
 source TEXT NOT NULL,
 actor TEXT NOT NULL,
 service_id TEXT NOT NULL,
 action TEXT NOT NULL,
 result TEXT NOT NULL,
 target TEXT NOT NULL DEFAULT '',
 request_id TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX audit_service ON audit_events(service_id, id);
CREATE INDEX audit_time ON audit_events(created);
CREATE INDEX audit_request ON audit_events(request_id) WHERE request_id <> '';
INSERT INTO audit_events(created,source,actor,service_id,action,result,target)
 SELECT created,'host',actor,service_id,action,result,package_digest FROM service_events ORDER BY id;
CREATE TABLE service_backups (
 id TEXT PRIMARY KEY,
 service_id TEXT NOT NULL,
 created INTEGER NOT NULL DEFAULT (unixepoch()),
 reason TEXT NOT NULL,
 release TEXT NOT NULL,
 publisher TEXT NOT NULL,
 app_id TEXT NOT NULL,
 manifest_version INTEGER NOT NULL,
 data_version INTEGER NOT NULL,
 schema_version INTEGER,
 has_files INTEGER NOT NULL,
 settings TEXT NOT NULL,
 size INTEGER NOT NULL CHECK(size >= 0),
 digest TEXT NOT NULL
) STRICT;
CREATE INDEX backup_service ON service_backups(service_id,created);
CREATE TABLE log_policies (
 service_id TEXT PRIMARY KEY,
 revision INTEGER NOT NULL,
 policy TEXT NOT NULL
) STRICT;
CREATE TABLE retired_backups (service_id TEXT NOT NULL,id TEXT PRIMARY KEY) STRICT;
PRAGMA user_version=3;
