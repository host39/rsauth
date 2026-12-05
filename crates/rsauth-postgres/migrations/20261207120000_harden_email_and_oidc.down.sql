-- harden_email_and_oidc: revert the .up.sql file (the record of exchanged ID tokens is removed).
DROP TABLE auth.oidc_exchanges;
DROP INDEX auth.email_challenges_user_created_idx;
DROP INDEX auth.email_challenges_mailbox_idx;
ALTER TABLE auth.email_challenges DROP COLUMN mailbox;
