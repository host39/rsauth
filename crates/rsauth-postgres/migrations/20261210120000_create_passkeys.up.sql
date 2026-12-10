-- create_passkeys: security keys and passkeys as a second factor (ADR-009). Expand only: a
-- release that does not know these tables ignores them, and they exist whether or not
-- AUTH_MFA_WEBAUTHN is on. Columns follow .claude/rules/postgres-column-alignment.md.

-- Registered keys. credential_id is the id the authenticator chose, unique across accounts;
-- public_key is the COSE key from the attestation. sign_count is the authenticator's counter at
-- the last accepted use (0 when it keeps none). discoverable is null when the browser did not
-- report credProps; passkey sign-in uses discoverable keys and finds the account by user_handle.
CREATE TABLE auth.passkeys (
  created_at      timestamptz NOT NULL,
  last_used_at    timestamptz,
  sign_count      bigint      NOT NULL DEFAULT 0 CHECK (sign_count BETWEEN 0 AND 4294967295),
  id              uuid        PRIMARY KEY,
  user_id         uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  backup_eligible boolean     NOT NULL DEFAULT false,
  backup_state    boolean     NOT NULL DEFAULT false,
  discoverable    boolean,
  credential_id   bytea       NOT NULL CONSTRAINT passkeys_credential_id_key UNIQUE
                              CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
  public_key      bytea       NOT NULL,
  aaguid          bytea       NOT NULL CHECK (octet_length(aaguid) = 16),
  user_handle     bytea       NOT NULL CHECK (octet_length(user_handle) BETWEEN 1 AND 64),
  label           text        NOT NULL CHECK (char_length(label) BETWEEN 1 AND 64),
  transports      text[]      NOT NULL DEFAULT '{}'
);

CREATE INDEX passkeys_user_id_idx ON auth.passkeys (user_id);

-- The server side of a WebAuthn ceremony: the challenge sent to the browser, one per account and
-- purpose (a new one replaces it), bound to what started it (the SHA-256 hash of a sign-in
-- challenge token, or a session id). Taken (deleted) once; `AuthService::purge` deletes expired
-- ones.
CREATE TABLE auth.webauthn_challenges (
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  user_id    uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  purpose    text        NOT NULL CHECK (purpose IN ('verify', 'step_up', 'register')),
  binding    bytea       NOT NULL,
  challenge  bytea       NOT NULL,
  PRIMARY KEY (user_id, purpose)
);

CREATE INDEX webauthn_challenges_expires_at_idx ON auth.webauthn_challenges (expires_at);
