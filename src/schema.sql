CREATE TABLE users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  admin INTEGER NOT NULL DEFAULT 0 CHECK (admin IN (0,1)),
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
  created INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;

CREATE TABLE sessions (
  hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  expires INTEGER NOT NULL
) STRICT;

CREATE TABLE pending (
  hash TEXT PRIMARY KEY,
  session_hash TEXT NOT NULL REFERENCES sessions ON DELETE CASCADE,
  request TEXT NOT NULL,
  expires INTEGER NOT NULL
) STRICT;

CREATE TABLE grants (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  client_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  access_hash TEXT NOT NULL UNIQUE,
  access_expires INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  created INTEGER NOT NULL DEFAULT (unixepoch())
) STRICT;
CREATE INDEX grants_user ON grants(user_id);

CREATE TABLE codes (
  hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  challenge TEXT NOT NULL,
  scope TEXT NOT NULL,
  grant_id TEXT REFERENCES grants ON DELETE CASCADE,
  expires INTEGER NOT NULL
) STRICT;

CREATE TABLE refresh_tokens (
  hash TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES grants ON DELETE CASCADE,
  used INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX refresh_grant ON refresh_tokens(grant_id);

CREATE TABLE devices (
  hash TEXT PRIMARY KEY,
  user_code_hash TEXT NOT NULL UNIQUE,
  client_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  user_id TEXT REFERENCES users ON DELETE CASCADE,
  denied INTEGER NOT NULL DEFAULT 0,
  next_poll INTEGER NOT NULL DEFAULT 0,
  interval INTEGER NOT NULL DEFAULT 5,
  expires INTEGER NOT NULL
) STRICT;

CREATE TABLE module_data (
  module_id TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
  version INTEGER NOT NULL DEFAULT 1,
  data TEXT NOT NULL,
  PRIMARY KEY(module_id, user_id)
) STRICT;

CREATE INDEX sessions_user ON sessions(user_id);
CREATE INDEX pending_session ON pending(session_hash);
CREATE INDEX codes_user ON codes(user_id);
CREATE INDEX codes_grant ON codes(grant_id);
CREATE INDEX devices_user ON devices(user_id);

-- Applies to both the web UI and the offline recovery command.
CREATE TRIGGER invalidate_access AFTER UPDATE OF password_hash, active, admin ON users
BEGIN
  DELETE FROM sessions WHERE user_id=NEW.id;
  DELETE FROM grants WHERE user_id=NEW.id;
  DELETE FROM codes WHERE user_id=NEW.id;
  DELETE FROM devices WHERE user_id=NEW.id;
END;
PRAGMA user_version=1;
