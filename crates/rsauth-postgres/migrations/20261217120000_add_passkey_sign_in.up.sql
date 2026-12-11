-- add_passkey_sign_in: passkey sign-in (ADR-015). Expand only: a release that does not know the
-- new column and table ignores them, and they exist whether or not `passkey` is in AUTH_METHODS.
-- Columns follow .claude/rules/postgres-column-alignment.md.

-- Whether a key signs in on its own: registered as a sign-in passkey (a discoverable credential
-- that verified the user). Keys registered before stay second factors only.
ALTER TABLE auth.passkeys ADD COLUMN sign_in boolean NOT NULL DEFAULT false;

-- The server side of a usernameless passkey sign-in ceremony, which belongs to no account yet:
-- the challenge sent to the browser, by the SHA-256 hash of the token the client holds. Taken
-- (deleted) once; `AuthService::purge` deletes expired ones.
CREATE TABLE auth.passkey_challenges (
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  token_hash bytea       PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  challenge  bytea       NOT NULL CHECK (octet_length(challenge) BETWEEN 16 AND 64)
);

CREATE INDEX passkey_challenges_expires_at_idx ON auth.passkey_challenges (expires_at);
