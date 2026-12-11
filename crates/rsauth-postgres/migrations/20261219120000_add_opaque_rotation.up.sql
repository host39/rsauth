-- add_opaque_rotation: rotation of the OPAQUE server setup (ADR-017). A sign-in that proves a
-- record made under the previous setup (`AUTH_OPAQUE_SETUP_PREVIOUS`) stores a `rekey-grant`
-- state, the grant its answer hands the client; the grant starts a `rekey` state, the
-- registration of the same password under the current setup. The two are separate purposes, so
-- a grant never finishes a move. Both keep the credential identifier of the record the sign-in
-- proved (`proved`), which the move replaces only while the account still has it.
-- Administrators count the records still under each server key, so the records get an index on
-- it.
ALTER TABLE auth.opaque_states DROP CONSTRAINT opaque_states_purpose_check;

ALTER TABLE auth.opaque_states ADD CONSTRAINT opaque_states_purpose_check
  CHECK (purpose IN ('login', 'register', 'change', 'enroll', 'rekey-grant', 'rekey'));

ALTER TABLE auth.opaque_states ADD COLUMN proved bytea;

CREATE INDEX opaque_credentials_server_key_idx ON auth.opaque_credentials (server_key);
