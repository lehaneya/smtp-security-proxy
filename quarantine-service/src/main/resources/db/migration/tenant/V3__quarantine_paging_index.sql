-- Phase 9c: the portal lists a status (HELD by default) newest first, with id as tie-breaker.
CREATE INDEX idx_quarantine_status_received ON quarantine_messages (status, received_at DESC, id);
