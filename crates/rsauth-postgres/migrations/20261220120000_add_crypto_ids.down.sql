-- add_crypto_ids: revert the .up.sql file.
ALTER TABLE auth.vaults DROP COLUMN scheme;
