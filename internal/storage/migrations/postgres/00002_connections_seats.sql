-- Connections and authority seats (CW-20261120-0182, CW-20261120-0183). The first schema change after
-- Warden went live, so it is a new numbered migration instead of an edit to 00001. The sqlite and postgres
-- files stay identical.

-- +goose Up

-- A connection enrollment carries a short user code the owner (or an authority seat) types or follows to
-- the connect page. Empty for enrollments that are not connections.
ALTER TABLE enrollments ADD COLUMN user_code TEXT NOT NULL DEFAULT '';
-- Unique when set, so a code names one request (the connect page looks requests up by it).
CREATE UNIQUE INDEX enrollments_user_code ON enrollments(user_code) WHERE user_code <> '';

-- An authority seat: an app principal holding a warden.connect grant, designated by the owner. Its key is
-- the parent credential family delivered at designation (stored here by id only; the secret is a hash in
-- parents).
CREATE TABLE seats (
	id TEXT PRIMARY KEY,
	principal TEXT NOT NULL REFERENCES principals(sub),
	display TEXT NOT NULL DEFAULT '',
	grant_id TEXT NOT NULL,
	family TEXT NOT NULL,
	designated_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	last_used_at TEXT,
	revoked_at TEXT,
	revoked_by TEXT NOT NULL DEFAULT '',
	revoke_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX seats_principal ON seats(principal);

-- +goose Down

DROP TABLE seats;
DROP INDEX enrollments_user_code;
ALTER TABLE enrollments DROP COLUMN user_code;
