-- allow_oidc_identities: revert the .up.sql file (OpenID Connect links are removed).
DELETE FROM auth.identities WHERE provider = 'oidc';
ALTER TABLE auth.identities DROP CONSTRAINT identities_provider_check;
ALTER TABLE auth.identities
  ADD CONSTRAINT identities_provider_check CHECK (provider IN ('microsoft'));
