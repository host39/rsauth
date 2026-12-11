-- add_vault_password_slots: revert the .up.sql file. Deletes every password slot. The seal covers
-- them, so clients then refuse such a vault as changed (`Seal`) until a device that still holds
-- its data key writes it again.
DELETE FROM auth.vault_slots WHERE kind = 'password';

DROP INDEX auth.vault_slots_password_key;

ALTER TABLE auth.vault_slots DROP CONSTRAINT vault_slots_password_check;

ALTER TABLE auth.vault_slots DROP COLUMN salt;

ALTER TABLE auth.vault_slots DROP COLUMN password_record;

ALTER TABLE auth.vault_slots DROP CONSTRAINT vault_slots_kind_check;

ALTER TABLE auth.vault_slots ADD CONSTRAINT vault_slots_kind_check
  CHECK (kind IN ('passphrase', 'recovery_key', 'security_key'));
