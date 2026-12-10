-- allow_recovery_challenges: password recovery by email (ADR-013) stores its challenges beside
-- the sign-in and address change ones, as `recover` challenges of an account. Expand only: a
-- release that does not know the purpose reads such rows as no challenge and never redeems them.

ALTER TABLE auth.email_challenges DROP CONSTRAINT email_challenges_purpose_check;
ALTER TABLE auth.email_challenges DROP CONSTRAINT email_challenges_check;

ALTER TABLE auth.email_challenges ADD CONSTRAINT email_challenges_purpose_check
  CHECK (purpose IN ('sign_in', 'change', 'recover'));

-- Address changes and recoveries belong to an account; sign-in challenges belong to an address.
ALTER TABLE auth.email_challenges ADD CONSTRAINT email_challenges_check
  CHECK ((purpose IN ('change', 'recover')) = (user_id IS NOT NULL));
