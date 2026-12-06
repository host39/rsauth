-- create_vaults: the end-to-end encryption vault (ADR-007). Expand only: a release that does not
-- know these tables ignores them. Columns follow .claude/rules/postgres-column-alignment.md.
-- Binary values are stored as the base64url text clients send; the server never reads them.

-- One vault per account: the key id of the data key, the epoch that guards every change, the
-- verifier of the proof of key possession (SHA-256 of the proof), and the client's seal.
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
-- salt and a credential id; the other columns stay empty.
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
  wrap          text        NOT NULL,
  PRIMARY KEY (user_id, id),
  CHECK ((kind = 'passphrase') = (kdf_alg IS NOT NULL AND kdf_memory IS NOT NULL
    AND kdf_passes IS NOT NULL AND kdf_lanes IS NOT NULL AND kdf_salt IS NOT NULL)),
  CHECK ((kind = 'security_key') = (prf_salt IS NOT NULL AND credential_id IS NOT NULL))
);

CREATE UNIQUE INDEX vault_slots_passphrase_key ON auth.vault_slots (user_id)
  WHERE kind = 'passphrase';
CREATE UNIQUE INDEX vault_slots_credential_key ON auth.vault_slots (user_id, credential_id)
  WHERE credential_id IS NOT NULL;
