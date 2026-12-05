-- harden_email_and_oidc: the per-mailbox sending limit of email sign-in, and the record of
-- exchanged OpenID Connect ID tokens shared by every instance. Expand only: a release that does
-- not know them leaves the new column NULL (counted by `email` then) and ignores the new table.
-- Columns follow .claude/rules/postgres-column-alignment.md (the added column appends at the
-- end of auth.email_challenges).

-- The key the per-address sending limit counts by: the address without a `+tag`
-- (`Email::mailbox`), so plus-addressed variants of one mailbox share one limit. Rate limiting
-- only: challenges are still redeemed by `email`. Rows written before this migration have none
-- and count by their address.
ALTER TABLE auth.email_challenges ADD COLUMN mailbox text;

CREATE INDEX email_challenges_mailbox_idx
  ON auth.email_challenges ((coalesce(mailbox, email)), created_at);

-- Address changes are also limited per account.
CREATE INDEX email_challenges_user_created_idx ON auth.email_challenges (user_id, created_at)
  WHERE user_id IS NOT NULL;

-- ID tokens that OpenID Connect sign-in exchanged for a session, by SHA-256 hash, until the
-- verifier could no longer accept them (`expires_at`). Inserted if absent before the session is
-- created, so each token mints one session in the whole deployment; deleted again when that
-- exchange fails, and purged with the other expired rows.
CREATE TABLE auth.oidc_exchanges (
  expires_at timestamptz NOT NULL,
  token_hash bytea       PRIMARY KEY
);

CREATE INDEX oidc_exchanges_expires_at_idx ON auth.oidc_exchanges (expires_at);
