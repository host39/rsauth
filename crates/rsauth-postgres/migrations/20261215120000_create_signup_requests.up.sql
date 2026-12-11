-- create_signup_requests: self-signup with administrator approval (ADR-014). Expand only: a
-- release that does not know this table ignores it. Columns follow
-- .claude/rules/postgres-column-alignment.md.

-- What a pending account told the administrators about itself, one per account: the contact
-- address (verified, when the sign-in method proved it), a short note, and the method it signed up
-- with. approve_hash and reject_hash are the SHA-256 hashes of the two single-use tokens of the
-- approval mail; a new request replaces both. Deleted with the account, and once the account is
-- approved or rejected. The tokens themselves are never stored.
CREATE TABLE auth.signup_requests (
  created_at   timestamptz NOT NULL,
  updated_at   timestamptz NOT NULL,
  expires_at   timestamptz NOT NULL,
  user_id      uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  verified     boolean     NOT NULL DEFAULT false,
  method       text        NOT NULL CHECK (method IN ('password', 'microsoft', 'oidc', 'email')),
  email        text        CHECK (char_length(email) BETWEEN 3 AND 254),
  note         text        CHECK (char_length(note) <= 1000),
  approve_hash bytea       NOT NULL UNIQUE CHECK (octet_length(approve_hash) = 32),
  reject_hash  bytea       NOT NULL UNIQUE CHECK (octet_length(reject_hash) = 32)
);
