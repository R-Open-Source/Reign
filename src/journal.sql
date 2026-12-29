PRAGMA auto_vacuum=INCREMENTAL;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA journal_size_limit=4194304;
CREATE TABLE IF NOT EXISTS logs (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 created INTEGER NOT NULL,
 service_id TEXT NOT NULL,
 release TEXT NOT NULL,
 instance TEXT NOT NULL,
 level TEXT NOT NULL,
 source TEXT NOT NULL,
 message TEXT NOT NULL,
 request_id TEXT NOT NULL,
 operation TEXT NOT NULL,
 actor TEXT NOT NULL,
 error_code TEXT NOT NULL,
 elapsed_ms INTEGER,
 bytes INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS log_service ON logs(service_id,id);
CREATE INDEX IF NOT EXISTS log_time ON logs(created);
CREATE INDEX IF NOT EXISTS log_request ON logs(request_id) WHERE request_id <> '';
CREATE TABLE IF NOT EXISTS log_usage(service_id TEXT PRIMARY KEY, bytes INTEGER NOT NULL) STRICT;
CREATE TRIGGER IF NOT EXISTS log_add AFTER INSERT ON logs BEGIN
 INSERT INTO log_usage VALUES(new.service_id,new.bytes)
 ON CONFLICT(service_id) DO UPDATE SET bytes=log_usage.bytes+new.bytes;
END;
CREATE TRIGGER IF NOT EXISTS log_remove AFTER DELETE ON logs BEGIN
 UPDATE log_usage SET bytes=bytes-old.bytes WHERE service_id=old.service_id;
END;
