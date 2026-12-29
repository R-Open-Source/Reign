CREATE TABLE installed (
  service_id TEXT PRIMARY KEY,
  record TEXT NOT NULL
) STRICT;
CREATE TABLE service_events (
  id INTEGER PRIMARY KEY,
  actor TEXT NOT NULL,
  service_id TEXT NOT NULL,
  action TEXT NOT NULL,
  result TEXT NOT NULL,
  package_digest TEXT NOT NULL,
  elapsed_ms INTEGER NOT NULL CHECK(elapsed_ms >= 0),
  created INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE TABLE service_catalog (
  id INTEGER PRIMARY KEY CHECK(id=1),
  signed BLOB NOT NULL
) STRICT;
CREATE TABLE server_identity (
  id INTEGER PRIMARY KEY CHECK(id=1),
  issuer TEXT NOT NULL,
  ca_pkcs8 BLOB NOT NULL,
  ca_der BLOB NOT NULL
) STRICT;
CREATE TABLE inactive_data (
  service_id TEXT NOT NULL,
  data_id TEXT NOT NULL,
  PRIMARY KEY(service_id,data_id)
) STRICT;
CREATE TABLE portals (
  name TEXT PRIMARY KEY,
  secret_hash TEXT NOT NULL UNIQUE,
  management INTEGER NOT NULL CHECK(management IN (0,1)),
  created INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
PRAGMA user_version=2;
