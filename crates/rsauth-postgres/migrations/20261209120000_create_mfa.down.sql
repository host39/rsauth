-- create_mfa: revert the .up.sql file. Deletes every authenticator and recovery code: accounts
-- sign in with one factor again.
ALTER TABLE auth.sessions DROP COLUMN stepped_up_at;
DROP TABLE auth.mfa_failures;
DROP TABLE auth.mfa_challenges;
DROP TABLE auth.recovery_codes;
DROP TABLE auth.totp_factors;
