-- add_vault_rp_ids: revert the .up.sql file. Clients that sealed a relying party id into a slot
-- no longer find it and report the vault as changed until the slot is written again.
ALTER TABLE auth.vault_slots DROP CONSTRAINT vault_slots_rp_id_check;
ALTER TABLE auth.vault_slots DROP COLUMN rp_id;
