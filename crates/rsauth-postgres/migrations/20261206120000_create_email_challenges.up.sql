-- create_email_challenges: email sign-in (ADR-006). Expand only: a release that does not know
-- them ignores the new columns and table. Columns follow
-- .claude/rules/postgres-column-alignment.md (the added columns append at the end of auth.users).

-- The account's email address, lowercase, and when its owner proved they read mail sent there.
-- Only a verified address selects an account for email sign-in.
ALTER TABLE auth.users ADD COLUMN email_verified_at timestamptz;
ALTER TABLE auth.users ADD COLUMN email text;

-- One account per verified address, compared case-insensitively.
CREATE UNIQUE INDEX users_email_key ON auth.users (lower(email))
  WHERE email_verified_at IS NOT NULL;

-- Mailed challenges: an 8-character code and a link token, of which only SHA-256 hashes are
-- stored. `sign_in` challenges belong to an address; `change` challenges confirm a new address
-- for an account. A challenge is redeemed once (`consumed_at`), and ends after `expires_at` or
-- too many wrong codes (`attempts`).
CREATE TABLE auth.email_challenges (
  created_at  timestamptz NOT NULL,
  expires_at  timestamptz NOT NULL,
  consumed_at timestamptz,
  attempts    integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  id          uuid        PRIMARY KEY,
  user_id     uuid        REFERENCES auth.users (id) ON DELETE CASCADE,
  code_hash   bytea       NOT NULL,
  token_hash  bytea       NOT NULL UNIQUE,
  purpose     text        NOT NULL CHECK (purpose IN ('sign_in', 'change')),
  email       text        NOT NULL,
  CHECK ((purpose = 'change') = (user_id IS NOT NULL))
);

CREATE INDEX email_challenges_email_idx ON auth.email_challenges (email, created_at);
CREATE INDEX email_challenges_user_id_idx ON auth.email_challenges (user_id)
  WHERE user_id IS NOT NULL;
CREATE INDEX email_challenges_expires_at_idx ON auth.email_challenges (expires_at);
