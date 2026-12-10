-- How the quarantined message arrived (Phase 12c): the TLS of the inbound connection.
-- All NULL for plain text and for messages quarantined before this column existed.
ALTER TABLE quarantine_messages ADD COLUMN tls_protocol VARCHAR(16);
ALTER TABLE quarantine_messages ADD COLUMN tls_cipher_suite VARCHAR(64);
ALTER TABLE quarantine_messages ADD COLUMN tls_named_group VARCHAR(32);
