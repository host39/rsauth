-- allow_oidc_identities: identities of OpenID Connect sign-in (provider `oidc`, tenant the
-- issuer URL, subject the `sub` claim). Expand only: a release that does not know `oidc` never
-- writes it and finds its rows only by a key it never asks for.

ALTER TABLE auth.identities DROP CONSTRAINT identities_provider_check;
ALTER TABLE auth.identities
  ADD CONSTRAINT identities_provider_check CHECK (provider IN ('microsoft', 'oidc'));
