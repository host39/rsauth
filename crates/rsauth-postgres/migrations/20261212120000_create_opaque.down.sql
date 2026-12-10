-- create_opaque: revert the .up.sql file. Deletes every OPAQUE record: accounts that had one
-- have no password left and need an administrator's reset to a classic password.
DROP TABLE auth.opaque_enrollments;
DROP TABLE auth.opaque_states;
DROP TABLE auth.opaque_credentials;
