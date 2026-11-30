-- create_identities: revert the .up.sql file.
DROP TABLE auth.identities;
ALTER TABLE auth.users DROP COLUMN pending_since;
