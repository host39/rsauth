-- drop_password_credentials: revert the .up.sql file. The table comes back empty: the dropped
-- hashes are gone.
ALTER TABLE auth.opaque_states DROP CONSTRAINT opaque_states_purpose_check;

ALTER TABLE auth.opaque_states ADD CONSTRAINT opaque_states_purpose_check
  CHECK (purpose IN ('login', 'register', 'change', 'upgrade', 'enroll'));

CREATE TABLE auth.password_credentials (
  changed_at timestamptz NOT NULL,
  user_id    uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  hash       text        NOT NULL
);
