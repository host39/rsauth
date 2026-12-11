-- baseline: revert everything the .up.sql file does. The `auth` schema and its
-- `_sqlx_migrations` table belong to the migrator and stay.
DROP TABLE auth.signup_requests;
DROP TABLE auth.opaque_enrollments;
DROP TABLE auth.opaque_states;
DROP TABLE auth.opaque_credentials;
DROP TABLE auth.passkey_challenges;
DROP TABLE auth.webauthn_challenges;
DROP TABLE auth.passkeys;
DROP TABLE auth.mfa_failures;
DROP TABLE auth.mfa_challenges;
DROP TABLE auth.recovery_codes;
DROP TABLE auth.totp_factors;
DROP TABLE auth.vault_epochs;
DROP TABLE auth.vault_slots;
DROP TABLE auth.vaults;
DROP TABLE auth.email_challenges;
DROP TABLE auth.oidc_exchanges;
DROP TABLE auth.identities;
DROP TABLE auth.login_failures;
DROP TABLE auth.sessions;
DROP TABLE auth.users;
