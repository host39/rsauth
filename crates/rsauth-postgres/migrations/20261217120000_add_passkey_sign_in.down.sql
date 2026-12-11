DROP TABLE IF EXISTS auth.passkey_challenges;
ALTER TABLE auth.passkeys DROP COLUMN IF EXISTS sign_in;
