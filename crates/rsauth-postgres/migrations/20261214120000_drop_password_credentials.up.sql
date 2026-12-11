-- drop_password_credentials: OPAQUE is the only password protocol (ADR-011). The classic password
-- hashes go, and with them the OPAQUE states of the move from a classic password (`upgrade`).
-- Accounts that still had a classic password keep their account and sessions but have no
-- password until an administrator hands out an enrollment (`AdminService::enroll`).
DROP TABLE auth.password_credentials;

DELETE FROM auth.opaque_states WHERE purpose = 'upgrade';

ALTER TABLE auth.opaque_states DROP CONSTRAINT opaque_states_purpose_check;

ALTER TABLE auth.opaque_states ADD CONSTRAINT opaque_states_purpose_check
  CHECK (purpose IN ('login', 'register', 'change', 'enroll'));
