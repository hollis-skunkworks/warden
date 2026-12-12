-- The vault (milestone 2): sealed secrets and who may read them. Additive only: two new tables, so a binary
-- rollback needs only this migration's Down. The sqlite and postgres files stay identical.
--
-- No column holds a plaintext value. A row is the value sealed under a fresh data key (DEK), the DEK wrapped
-- by the key-encryption key (KEK, a 0600 file outside the database), and the AAD binds both to the reference
-- and version. Binary fields are base64 text, so both dialects store them the same way.

-- +goose Up

-- Every version of every secret; the newest version of a reference is the live one.
CREATE TABLE vault_secrets (
	ref TEXT NOT NULL,
	version INTEGER NOT NULL,
	scope TEXT NOT NULL,
	kind TEXT NOT NULL,
	alg TEXT NOT NULL,
	kek_id TEXT NOT NULL,
	wrapped_dek TEXT NOT NULL,
	nonce TEXT NOT NULL,
	ciphertext TEXT NOT NULL,
	created_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	PRIMARY KEY (ref, version)
);
CREATE INDEX vault_secrets_scope ON vault_secrets(scope);

-- Who may read: target is one reference (warden://scope/name) or a whole scope (warden://scope/*).
CREATE TABLE vault_readers (
	target TEXT NOT NULL,
	principal TEXT NOT NULL,
	granted_by TEXT NOT NULL,
	created_at TEXT NOT NULL,
	PRIMARY KEY (target, principal)
);
CREATE INDEX vault_readers_principal ON vault_readers(principal);

-- +goose Down

DROP TABLE vault_readers;
DROP TABLE vault_secrets;
