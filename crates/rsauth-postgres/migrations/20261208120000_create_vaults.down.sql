-- create_vaults: revert the .up.sql file. Deletes every vault: data encrypted under them stays
-- unreadable.
DROP TABLE auth.vault_slots;
DROP TABLE auth.vaults;
