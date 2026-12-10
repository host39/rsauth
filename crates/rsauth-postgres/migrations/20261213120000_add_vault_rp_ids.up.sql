-- add_vault_rp_ids: the relying party id of a vault security key slot's credential (ADR-012), so
-- a client offers a slot only where its WebAuthn credential can be used. Expand only: a release
-- that does not know the column leaves it NULL, and slots of earlier clients have none. Columns
-- follow .claude/rules/postgres-column-alignment.md (the added column appends at the end of
-- auth.vault_slots). The server checks its shape only; clients seal it.
ALTER TABLE auth.vault_slots ADD COLUMN rp_id text;

ALTER TABLE auth.vault_slots ADD CONSTRAINT vault_slots_rp_id_check
  CHECK (rp_id IS NULL OR (kind = 'security_key' AND length(rp_id) BETWEEN 1 AND 253));
