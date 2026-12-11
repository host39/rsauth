-- create_signup_requests: revert the .up.sql file. Pending accounts stay pending; only what they
-- told the administrators and the open approval links are lost.
DROP TABLE auth.signup_requests;
