-- add_vault_password_slots: vault slots unlocked by the account's OPAQUE password (ADR-016). A
-- password slot wraps the data key under a key derived on the client from OPAQUE's export key
-- with the slot's HKDF salt (`salt`, base64url as clients send it). `password_record` is the
-- SHA-256 of the credential identifier of the OPAQUE record the wrap was made against (random per
-- registration), set by the server when it stores a new wrap, so the server can tell a client that
-- a password change or reset left the slot stale. The columns stay NULL for the other kinds, as
-- the baseline's checks keep the security key and passphrase columns NULL on password slots.
-- Columns follow .claude/rules/postgres-column-alignment.md (added columns append at the end of
-- auth.vault_slots).
ALTER TABLE auth.vault_slots DROP CONSTRAINT vault_slots_kind_check;

ALTER TABLE auth.vault_slots ADD CONSTRAINT vault_slots_kind_check
  CHECK (kind IN ('passphrase', 'recovery_key', 'security_key', 'password'));

ALTER TABLE auth.vault_slots ADD COLUMN salt text;

ALTER TABLE auth.vault_slots ADD COLUMN password_record bytea
  CHECK (octet_length(password_record) = 32);

ALTER TABLE auth.vault_slots ADD CONSTRAINT vault_slots_password_check
  CHECK (CASE WHEN kind = 'password'
    THEN num_nulls(salt, password_record) = 0
    ELSE num_nonnulls(salt, password_record) = 0 END);

-- At most one password slot per vault.
CREATE UNIQUE INDEX vault_slots_password_key ON auth.vault_slots (user_id)
  WHERE kind = 'password';
