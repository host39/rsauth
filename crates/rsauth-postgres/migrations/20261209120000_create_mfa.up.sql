-- create_mfa: two-factor authentication (ADR-008). Expand only: a release that does not know
-- these tables and the new session column ignores them, and every table exists whether or not
-- AUTH_MFA is on. Columns follow .claude/rules/postgres-column-alignment.md.

-- One authenticator app per account. The secret is the XChaCha20-Poly1305 nonce and ciphertext
-- under AUTH_MFA_KEY, with the account id as associated data. Only confirmed rows are factors;
-- last_step is the newest accepted time step, so a code never works twice.
CREATE TABLE auth.totp_factors (
  created_at   timestamptz NOT NULL,
  confirmed_at timestamptz,
  last_step    bigint      NOT NULL DEFAULT 0,
  user_id      uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  secret       bytea       NOT NULL
);

-- Single-use recovery codes, stored as HMAC-SHA256 under a key derived from AUTH_MFA_KEY.
CREATE TABLE auth.recovery_codes (
  created_at timestamptz NOT NULL,
  used_at    timestamptz,
  user_id    uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  code_hash  bytea       NOT NULL,
  PRIMARY KEY (user_id, code_hash)
);

-- Second-step challenges between a correct first factor and the second one, by the SHA-256 of
-- the challenge token. Consumed (deleted) once; `AuthService::purge` deletes expired ones.
CREATE TABLE auth.mfa_challenges (
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  user_id    uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  token_hash bytea       PRIMARY KEY,
  purpose    text        NOT NULL CHECK (purpose IN ('verify', 'enroll')),
  method     text        NOT NULL CHECK (method IN ('password', 'email'))
);

CREATE INDEX mfa_challenges_expires_at_idx ON auth.mfa_challenges (expires_at);

-- The lockout of the second step, apart from the password lockout on auth.users.
CREATE TABLE auth.mfa_failures (
  last_failed_at timestamptz,
  locked_until   timestamptz,
  failed_count   integer     NOT NULL DEFAULT 0,
  lockout_count  integer     NOT NULL DEFAULT 0,
  user_id        uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE
);

-- The last step-up of a session to aal2 (null until one).
ALTER TABLE auth.sessions ADD COLUMN stepped_up_at timestamptz;
