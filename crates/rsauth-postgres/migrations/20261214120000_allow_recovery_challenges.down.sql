-- allow_recovery_challenges: revert the .up.sql file. Open recovery challenges are deleted, so
-- their mailed codes and links stop working.

DELETE FROM auth.email_challenges WHERE purpose = 'recover';

ALTER TABLE auth.email_challenges DROP CONSTRAINT email_challenges_purpose_check;
ALTER TABLE auth.email_challenges DROP CONSTRAINT email_challenges_check;

ALTER TABLE auth.email_challenges ADD CONSTRAINT email_challenges_purpose_check
  CHECK (purpose IN ('sign_in', 'change'));

ALTER TABLE auth.email_challenges ADD CONSTRAINT email_challenges_check
  CHECK ((purpose = 'change') = (user_id IS NOT NULL));
