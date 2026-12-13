-- Idempotent mint retries (mint recovery). Additive only: three columns on parents, each with a default, so
-- every existing row stays valid and keeps its meaning. A row without a recorded mint id (mint_hash '')
-- never matches a retry, so replaying a rotated pre-change parent is reuse, exactly as before. A binary
-- rollback needs only this migration's Down. The sqlite and postgres files stay identical.
--
-- No column holds a secret: mint_hash is the SHA-256 of the client's mint id (domain-separated), the
-- successor is a parent's row id, and minted_jti is a token id.

-- +goose Up

-- The SHA-256 of the mint id the client sent with the refresh that spent this parent ('' when it sent none).
ALTER TABLE parents ADD COLUMN mint_hash TEXT NOT NULL DEFAULT '';
-- The id of the parent this one was rotated into ('' for an active parent or a pre-change row). An
-- idempotent retry replaces it with the reissued successor.
ALTER TABLE parents ADD COLUMN successor TEXT NOT NULL DEFAULT '';
-- The jti of the access token that rotation minted, so a reissue can deny the lost one.
ALTER TABLE parents ADD COLUMN minted_jti TEXT NOT NULL DEFAULT '';

-- +goose Down

ALTER TABLE parents DROP COLUMN minted_jti;
ALTER TABLE parents DROP COLUMN successor;
ALTER TABLE parents DROP COLUMN mint_hash;
