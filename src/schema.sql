-- Run once, in an empty, dedicated PostgreSQL database as its owner.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE TABLE reign_state (
 id INT PRIMARY KEY CHECK(id=1), format INT NOT NULL, volume_id TEXT NOT NULL, storage_id TEXT NOT NULL
);
CREATE TABLE users (
 id TEXT PRIMARY KEY, username TEXT NOT NULL, display_name TEXT NOT NULL,
 password_hash TEXT NOT NULL, admin BOOLEAN NOT NULL DEFAULT false,
 active BOOLEAN NOT NULL DEFAULT true, created BIGINT NOT NULL DEFAULT extract(epoch FROM now())::bigint
);
CREATE UNIQUE INDEX username_unique ON users(lower(username));
CREATE TABLE sessions (
 hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE, expires BIGINT NOT NULL
);
CREATE TABLE pending (
 hash TEXT PRIMARY KEY, session_hash TEXT NOT NULL REFERENCES sessions ON DELETE CASCADE,
 request TEXT NOT NULL, expires BIGINT NOT NULL
);
CREATE TABLE grants (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
 client_id TEXT NOT NULL, scope TEXT NOT NULL, access_hash TEXT NOT NULL UNIQUE,
 access_expires BIGINT NOT NULL, expires BIGINT NOT NULL, created BIGINT NOT NULL DEFAULT extract(epoch FROM now())::bigint
);
CREATE TABLE codes (
 hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
 client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL, scope TEXT NOT NULL,
 grant_id TEXT REFERENCES grants ON DELETE CASCADE, expires BIGINT NOT NULL
);
CREATE TABLE refresh_tokens (
 hash TEXT PRIMARY KEY, grant_id TEXT NOT NULL REFERENCES grants ON DELETE CASCADE,
 used BOOLEAN NOT NULL DEFAULT false
);
CREATE TABLE devices (
 hash TEXT PRIMARY KEY, user_code_hash TEXT NOT NULL UNIQUE, client_id TEXT NOT NULL, scope TEXT NOT NULL,
 user_id TEXT REFERENCES users ON DELETE CASCADE, denied BOOLEAN NOT NULL DEFAULT false,
 next_poll BIGINT NOT NULL DEFAULT 0, poll_interval BIGINT NOT NULL DEFAULT 5, expires BIGINT NOT NULL
);
CREATE TABLE module_data (
 module_id TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users ON DELETE CASCADE,
 version BIGINT NOT NULL DEFAULT 1, data TEXT NOT NULL, PRIMARY KEY(module_id,user_id)
);
CREATE INDEX grants_user ON grants(user_id);
CREATE INDEX sessions_user ON sessions(user_id);
CREATE INDEX pending_session ON pending(session_hash);
CREATE INDEX codes_user ON codes(user_id);
CREATE INDEX codes_grant ON codes(grant_id);
CREATE INDEX devices_user ON devices(user_id);
CREATE INDEX refresh_grant ON refresh_tokens(grant_id);
CREATE FUNCTION invalidate_access() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 DELETE FROM sessions WHERE user_id=NEW.id;
 DELETE FROM grants WHERE user_id=NEW.id;
 DELETE FROM codes WHERE user_id=NEW.id;
 DELETE FROM devices WHERE user_id=NEW.id;
 RETURN NEW;
END
$$;
CREATE TRIGGER invalidate_user_access AFTER UPDATE OF password_hash,active,admin ON users
 FOR EACH ROW EXECUTE FUNCTION invalidate_access();
