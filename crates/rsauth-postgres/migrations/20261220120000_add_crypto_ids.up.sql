-- add_crypto_ids: algorithm ids on stored cryptographic formats (ADR-018). Every vault header
-- names its scheme, the way the client derives the key id, the verifier, and the seal; the
-- vaults stored so far are `rsauth/v1`, the only scheme there is. A later scheme widens the
-- check in a migration of its own.
ALTER TABLE auth.vaults ADD COLUMN scheme text NOT NULL DEFAULT 'rsauth/v1'
  CONSTRAINT vaults_scheme_check CHECK (scheme IN ('rsauth/v1'));

ALTER TABLE auth.vaults ALTER COLUMN scheme DROP DEFAULT;
