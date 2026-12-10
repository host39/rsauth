-- create_opaque: OPAQUE password authentication (ADR-011). Expand only: a release that does not
-- know these tables ignores them, and they exist whether or not AUTH_PASSWORD_PROTOCOL includes
-- OPAQUE. Columns follow .claude/rules/postgres-column-alignment.md.

-- One OPAQUE record per account, in place of a classic password credential (an account has one
-- or the other). record is the client's registration upload (its public key, masking key, and
-- envelope); the server cannot open it. identifier is the random credential identifier the
-- server's OPRF key derives from; suite names the protocol version and cipher suite; server_key
-- is the server's public key (base64url) when the record was made, so a change of
-- AUTH_OPAQUE_SETUP shows.
CREATE TABLE auth.opaque_credentials (
  created_at timestamptz NOT NULL,
  changed_at timestamptz NOT NULL,
  user_id    uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  suite      text        NOT NULL CHECK (suite IN ('opaque-v1')),
  server_key text        NOT NULL CHECK (char_length(server_key) BETWEEN 1 AND 256),
  identifier bytea       NOT NULL CHECK (octet_length(identifier) BETWEEN 1 AND 255),
  record     bytea       NOT NULL CHECK (octet_length(record) BETWEEN 1 AND 4096)
);

-- The server's side of an OPAQUE exchange between its two round trips, under the SHA-256 hash of
-- the token the client got: a sign-in (with the reservation it made in the lockout counters), a
-- registration, a password change, or the move of a classic account. Taken (deleted) once;
-- `AuthService::purge` deletes expired ones.
CREATE TABLE auth.opaque_states (
  created_at   timestamptz NOT NULL,
  expires_at   timestamptz NOT NULL,
  locked_until timestamptz,
  failures     integer     NOT NULL DEFAULT 0 CHECK (failures >= 0),
  user_id      uuid        REFERENCES auth.users (id) ON DELETE CASCADE,
  token_hash   bytea       PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  purpose      text        NOT NULL CHECK (purpose IN ('login', 'register', 'change', 'upgrade')),
  username     text,
  identifier   bytea,
  state        bytea
);

CREATE INDEX opaque_states_expires_at_idx ON auth.opaque_states (expires_at);
CREATE INDEX opaque_states_user_id_idx ON auth.opaque_states (user_id);
