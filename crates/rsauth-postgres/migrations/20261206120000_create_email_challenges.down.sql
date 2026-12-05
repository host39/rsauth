-- create_email_challenges: revert the .up.sql file (challenges and addresses are removed).
DROP TABLE auth.email_challenges;
DROP INDEX auth.users_email_key;
ALTER TABLE auth.users DROP COLUMN email;
ALTER TABLE auth.users DROP COLUMN email_verified_at;
