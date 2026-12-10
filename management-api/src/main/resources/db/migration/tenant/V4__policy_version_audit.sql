-- Audit for policy history (Phase 8e). Both are null on rows written before this migration.
--   actor:         who wrote the version ("operator", or "operator:<X-Actor header>")
--   restored_from: the version this one was restored from, when written by a rollback
ALTER TABLE customer_policy_versions ADD COLUMN actor         VARCHAR(255);
ALTER TABLE customer_policy_versions ADD COLUMN restored_from BIGINT;
