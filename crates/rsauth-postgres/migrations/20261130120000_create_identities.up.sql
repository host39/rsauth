-- create_identities: sign-in with identity providers (Microsoft Entra ID). Expand only: a
-- release that does not know them ignores the new column and table. Columns follow
-- .ai/rules/postgres-column-alignment.md (the added column appends at the end of auth.users).

-- Set while an account that a first provider sign-in created waits for approval. Existing
-- accounts stay NULL: approved.
ALTER TABLE auth.users ADD COLUMN pending_since timestamptz;

-- Links between provider identities and accounts, by the provider's stable ids (for Microsoft
-- the tenant id and the object id), never by the email, which people and directory
-- administrators can change.
CREATE TABLE auth.identities (
  created_at timestamptz NOT NULL,
  user_id    uuid        NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE,
  provider   text        NOT NULL CHECK (provider IN ('microsoft')),
  tenant     text        NOT NULL,
  subject    text        NOT NULL,
  PRIMARY KEY (provider, tenant, subject)
);

CREATE INDEX identities_user_id_idx ON auth.identities (user_id);
