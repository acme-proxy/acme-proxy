-- Marks the account a listener renews its own TLS certificate through. The
-- reasoning is in the SQLite twin,
-- migrations/20261212120000_account_listener.sql.
ALTER TABLE accounts ADD COLUMN listener boolean NOT NULL DEFAULT false;
