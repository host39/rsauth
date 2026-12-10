-- create_vault_epochs: revert the .up.sql file. Vaults created afterwards start at epoch 1 again.
DROP TABLE auth.vault_epochs;
