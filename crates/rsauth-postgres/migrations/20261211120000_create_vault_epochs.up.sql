-- create_vault_epochs: the epoch of each account's last disabled vault (ADR-007), so a vault
-- created again starts above it and a client's rollback check never sees the epoch go back.
-- Expand only: a release that does not know the table ignores it and starts new vaults at 1.
-- Columns follow .claude/rules/postgres-column-alignment.md.
CREATE TABLE auth.vault_epochs (
  retired_at timestamptz NOT NULL,
  epoch      bigint      NOT NULL CHECK (epoch >= 1),
  user_id    uuid        PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE
);
