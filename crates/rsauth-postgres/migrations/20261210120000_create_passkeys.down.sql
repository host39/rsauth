-- create_passkeys: revert the .up.sql file. Deletes every security key: accounts that had only
-- keys sign in with one factor again, and their recovery codes stop working.
DROP TABLE auth.webauthn_challenges;
DROP TABLE auth.passkeys;
