-- baseline: every RsAuth table in the `auth` schema. The schema itself is created by the migrator
-- (`create_schema("auth")`), which also keeps its history in `auth._sqlx_migrations`. Columns
-- follow .claude/rules/postgres-column-alignment.md. Binary values the server never reads (vault
-- wraps, seals) are stored as the base64url text clients send.

-- Accounts. `id` is the one stable database contract: application tables may declare
-- `REFERENCES auth.users (id) ON DELETE CASCADE`. pending_since is set while an account waits for
-- approval (NULL: approved). email is lowercase; email_verified_at is when its owner proved they
-- read mail sent there, and only a verified address selects an account for email sign-in.
CREATE TABLE auth.users (
  created_at           timestamptz NOT NULL,
  updated_at           timestamptz NOT NULL,
  disabled_at          timestamptz,
  last_failed_login_at timestamptz,
  locked_until         timestamptz,
  pending_since        timestamptz,
  email_verified_at    timestamptz,
  failed_login_count   integer     NOT NULL DEFAULT 0,
  lockout_count        integer     NOT NULL DEFAULT 0,
  id                   uuid        PRIMARY KEY,
  username             text        NOT NULL,
  display_name         text        NOT NULL,
  role                 text        NOT NULL CHECK (role IN ('administrator', 'manager', 'user')),
  email                text
);

-- Usernames are stored as typed and unique case-insensitively; lookups use the same expression.
CREATE UNIQUE INDEX users_username_key ON auth.users (lower(username));

-- One account per verified address, compared case-insensitively.
CREATE UNIQUE INDEX users_email_key ON auth.users (lower(email))
  WHERE email_verified_at IS NOT NULL;

-- Signed-in devices. Only the SHA-256 hash of the bearer token is stored. stepped_up_at is the
-- last step-up of the session to aal2 (NULL until one).
CREATE TABLE auth.sessions (
  created_at    timestamptz NOT NULL,
  last_used_at  timestamptz NOT NULL,
  expires_at    timestamptz NOT NULL,
  stepped_up_at timestamptz,
  id            uuid        PRIMARY KEY,
  user_id       uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  token_hash    bytea       NOT NULL UNIQUE,
  assurance     text        NOT NULL CHECK (assurance IN ('aal1', 'aal2')),
  ip            inet,
  user_agent    text        NOT NULL DEFAULT '',
  methods       text[]      NOT NULL
);

CREATE INDEX sessions_user_id_idx ON auth.sessions (user_id);
CREATE INDEX sessions_expires_at_idx ON auth.sessions (expires_at);

-- The failed sign-in state of usernames that have no account. Accounts keep this state on
-- auth.users. A username without one keeps the same columns here, keyed by its lowercase form, so
-- it locks exactly like a real account on every instance and across restarts, and lockout cannot
-- reveal which usernames exist. `AuthService::purge` deletes rows that no longer count.
CREATE TABLE auth.login_failures (
  last_failed_login_at timestamptz,
  locked_until         timestamptz,
  failed_login_count   integer     NOT NULL DEFAULT 0,
  lockout_count        integer     NOT NULL DEFAULT 0,
  username             text        PRIMARY KEY
);

-- Links between provider identities and accounts, by the provider's stable ids (for Microsoft
-- the tenant id and the object id; for OpenID Connect the issuer URL and the `sub` claim), never
-- by the email, which people and directory administrators can change.
CREATE TABLE auth.identities (
  created_at timestamptz NOT NULL,
  user_id    uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  provider   text        NOT NULL CHECK (provider IN ('microsoft', 'oidc')),
  tenant     text        NOT NULL,
  subject    text        NOT NULL,
  PRIMARY KEY (provider, tenant, subject)
);

CREATE INDEX identities_user_id_idx ON auth.identities (user_id);

-- ID tokens that OpenID Connect sign-in exchanged for a session, by SHA-256 hash, until the
-- verifier could no longer accept them (`expires_at`). Inserted if absent before the session is
-- created, so each token mints one session in the whole deployment; deleted again when that
-- exchange fails, and purged with the other expired rows.
CREATE TABLE auth.oidc_exchanges (
  expires_at timestamptz NOT NULL,
  token_hash bytea       PRIMARY KEY
);

CREATE INDEX oidc_exchanges_expires_at_idx ON auth.oidc_exchanges (expires_at);

-- Mailed challenges (ADR-006, ADR-013): an 8-character code and a link token, of which only
-- SHA-256 hashes are stored. `sign_in` challenges belong to an address; `change` challenges
-- confirm a new address for an account, and `recover` ones recover its password. A challenge is
-- redeemed once (`consumed_at`), and ends after `expires_at` or too many wrong codes
-- (`attempts`). mailbox is the address without a `+tag` (`Email::mailbox`), the key the
-- per-address sending limit counts by, so plus-addressed variants of one mailbox share one limit.
CREATE TABLE auth.email_challenges (
  created_at  timestamptz NOT NULL,
  expires_at  timestamptz NOT NULL,
  consumed_at timestamptz,
  attempts    integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  id          uuid        PRIMARY KEY,
  user_id     uuid        REFERENCES auth.users (id) ON DELETE CASCADE,
  code_hash   bytea       NOT NULL,
  token_hash  bytea       NOT NULL UNIQUE,
  purpose     text        NOT NULL CHECK (purpose IN ('sign_in', 'change', 'recover')),
  email       text        NOT NULL,
  mailbox     text        NOT NULL,
  CHECK ((purpose IN ('change', 'recover')) = (user_id IS NOT NULL))
);

CREATE INDEX email_challenges_email_idx ON auth.email_challenges (email, created_at);
CREATE INDEX email_challenges_mailbox_idx ON auth.email_challenges (mailbox, created_at);
CREATE INDEX email_challenges_user_id_idx ON auth.email_challenges (user_id)
  WHERE user_id IS NOT NULL;
CREATE INDEX email_challenges_user_created_idx ON auth.email_challenges (user_id, created_at)
  WHERE user_id IS NOT NULL;
CREATE INDEX email_challenges_expires_at_idx ON auth.email_challenges (expires_at);

-- The end-to-end encryption vault (ADR-007), one per account: the key id of the data key, the
-- epoch that guards every change, the verifier of the proof of key possession (SHA-256 of the
-- proof), and the client's seal.
CREATE TABLE auth.vaults (
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  epoch      bigint      NOT NULL CHECK (epoch >= 1),
  user_id    uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  kid        text        NOT NULL,
  verifier   text        NOT NULL,
  seal       text        NOT NULL
);

-- The data key wrapped under one key per slot. Slot ids are chosen by clients, so they are
-- unique per vault only. Passphrase slots carry Argon2id parameters, security key slots a PRF
-- salt, a credential id, and the relying party id of the credential (ADR-012); the other columns
-- stay empty. The server checks the shape of rp_id only; clients seal it.
CREATE TABLE auth.vault_slots (
  created_at    timestamptz NOT NULL,
  updated_at    timestamptz NOT NULL,
  last_used_at  timestamptz,
  kdf_memory    integer,
  kdf_passes    integer,
  kdf_lanes     integer,
  id            uuid        NOT NULL,
  user_id       uuid        NOT NULL REFERENCES auth.vaults (user_id) ON DELETE CASCADE,
  kind          text        NOT NULL CHECK (kind IN ('passphrase', 'recovery_key', 'security_key')),
  scheme        text        NOT NULL,
  label         text        NOT NULL DEFAULT '',
  kdf_alg       text,
  kdf_salt      text,
  prf_salt      text,
  credential_id text,
  rp_id         text,
  wrap          text        NOT NULL,
  PRIMARY KEY (user_id, id),
  CHECK (CASE WHEN kind = 'passphrase'
    THEN num_nulls(kdf_alg, kdf_memory, kdf_passes, kdf_lanes, kdf_salt) = 0
    ELSE num_nonnulls(kdf_alg, kdf_memory, kdf_passes, kdf_lanes, kdf_salt) = 0 END),
  CHECK (CASE WHEN kind = 'security_key'
    THEN num_nulls(prf_salt, credential_id, rp_id) = 0
    ELSE num_nonnulls(prf_salt, credential_id, rp_id) = 0 END),
  CONSTRAINT vault_slots_rp_id_check CHECK (length(rp_id) BETWEEN 1 AND 253)
);

CREATE UNIQUE INDEX vault_slots_passphrase_key ON auth.vault_slots (user_id)
  WHERE kind = 'passphrase';
CREATE UNIQUE INDEX vault_slots_credential_key ON auth.vault_slots (user_id, credential_id)
  WHERE credential_id IS NOT NULL;

-- The epoch of each account's last disabled vault, so a vault created again starts above it and
-- a client's rollback check never sees the epoch go back.
CREATE TABLE auth.vault_epochs (
  retired_at timestamptz NOT NULL,
  epoch      bigint      NOT NULL CHECK (epoch >= 1),
  user_id    uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE
);

-- Two-factor authentication (ADR-008): every table exists whether or not AUTH_MFA is on.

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

-- Security keys and passkeys (ADR-009, ADR-015). credential_id is the id the authenticator
-- chose, unique across accounts; public_key is the COSE key from the attestation. sign_count is
-- the authenticator's counter at the last accepted use (0 when it keeps none). discoverable is
-- NULL when the browser did not report credProps. sign_in marks a key registered as a sign-in
-- passkey (a discoverable credential that verified the user); passkey sign-in finds the account
-- by user_handle. The tables exist whether or not AUTH_MFA_WEBAUTHN or `passkey` is on.
CREATE TABLE auth.passkeys (
  created_at      timestamptz NOT NULL,
  last_used_at    timestamptz,
  sign_count      bigint      NOT NULL DEFAULT 0 CHECK (sign_count BETWEEN 0 AND 4294967295),
  id              uuid        PRIMARY KEY,
  user_id         uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  backup_eligible boolean     NOT NULL DEFAULT false,
  backup_state    boolean     NOT NULL DEFAULT false,
  discoverable    boolean,
  sign_in         boolean     NOT NULL DEFAULT false,
  credential_id   bytea       NOT NULL CONSTRAINT passkeys_credential_id_key UNIQUE
                              CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
  public_key      bytea       NOT NULL,
  aaguid          bytea       NOT NULL CHECK (octet_length(aaguid) = 16),
  user_handle     bytea       NOT NULL CHECK (octet_length(user_handle) BETWEEN 1 AND 64),
  label           text        NOT NULL CHECK (char_length(label) BETWEEN 1 AND 64),
  transports      text[]      NOT NULL DEFAULT '{}'
);

CREATE INDEX passkeys_user_id_idx ON auth.passkeys (user_id);

-- The server side of a WebAuthn ceremony of an account: the challenge sent to the browser, one
-- per account and purpose (a new one replaces it), bound to what started it (the SHA-256 hash of
-- a sign-in challenge token, or a session id). Taken (deleted) once; `AuthService::purge`
-- deletes expired ones.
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

-- OPAQUE password authentication (ADR-011), the only password protocol. One record per account
-- with a password: record is the client's registration upload (its public key, masking key, and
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
-- the token the client got: a sign-in or password change (with the reservation it made in the
-- lockout counters, and the client IP key and window it counted a failure against), a
-- registration, or an enrollment (with the hash of the enrollment token it spends at the
-- finish). Taken (deleted) once; `AuthService::purge` deletes expired ones.
CREATE TABLE auth.opaque_states (
  created_at   timestamptz NOT NULL,
  expires_at   timestamptz NOT NULL,
  locked_until timestamptz,
  ip_window    timestamptz,
  failures     integer     NOT NULL DEFAULT 0 CHECK (failures >= 0),
  user_id      uuid        REFERENCES auth.users (id) ON DELETE CASCADE,
  token_hash   bytea       PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  purpose      text        NOT NULL CHECK (purpose IN ('login', 'register', 'change', 'enroll')),
  username     text,
  identifier   bytea,
  state        bytea,
  enrollment   bytea       CHECK (octet_length(enrollment) = 32),
  ip           inet,
  CHECK ((ip IS NULL) = (ip_window IS NULL))
);

CREATE INDEX opaque_states_expires_at_idx ON auth.opaque_states (expires_at);
CREATE INDEX opaque_states_user_id_idx ON auth.opaque_states (user_id);

-- An account's pending enrollment: the SHA-256 hash of the single-use token an administrator
-- handed out with a new account or a password reset, with which the user registers an OPAQUE
-- password. One per account (a new one replaces it); spent in the transaction that stores the
-- record; `AuthService::purge` deletes expired ones. The token itself is never stored.
CREATE TABLE auth.opaque_enrollments (
  created_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  user_id    uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  token_hash bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32)
);

CREATE INDEX opaque_enrollments_expires_at_idx ON auth.opaque_enrollments (expires_at);

-- Self-signup with administrator approval (ADR-014): what a pending account told the
-- administrators about itself, one per account: the contact address (verified, when the sign-in
-- method proved it), a short note, and the method it signed up with. approve_hash and
-- reject_hash are the SHA-256 hashes of the two single-use tokens of the approval mail; a new
-- request replaces both. Deleted with the account, and once the account is approved or rejected.
-- The tokens themselves are never stored.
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
