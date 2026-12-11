-- add_opaque_rotation: revert the .up.sql file. Deletes the open rekey grants and rekey states,
-- so clients that were moving a record to the current setup sign in again.
DROP INDEX auth.opaque_credentials_server_key_idx;

DELETE FROM auth.opaque_states WHERE purpose IN ('rekey-grant', 'rekey');

ALTER TABLE auth.opaque_states DROP COLUMN proved;

ALTER TABLE auth.opaque_states DROP CONSTRAINT opaque_states_purpose_check;

ALTER TABLE auth.opaque_states ADD CONSTRAINT opaque_states_purpose_check
  CHECK (purpose IN ('login', 'register', 'change', 'enroll'));
