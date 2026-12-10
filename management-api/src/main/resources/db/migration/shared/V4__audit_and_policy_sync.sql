-- Phase 9e: portal visibility.

-- Audit log of changes to a tenant's configuration and service, with the acting user.
-- Written in the same transaction as the change where the change is local; outcomes of
-- provisioning Jobs are written by the reconciler as actor "system".
--   customer_id: no foreign key, so the log outlives a deleted customer
--   action:      AuditAction name, e.g. POLICY_UPDATE
--   target:      what was acted on, when not the tenant itself (a username, a message id, "v3")
--   details:     small JSON object; never secrets, passwords or message content
CREATE TABLE audit_events (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    customer_id  VARCHAR(255),
    actor        VARCHAR(255) NOT NULL,
    action       VARCHAR(64)  NOT NULL,
    target       VARCHAR(255),
    details      JSONB
);

CREATE INDEX idx_audit_events_customer ON audit_events (customer_id, occurred_at DESC, id DESC);
CREATE INDEX idx_audit_events_time ON audit_events (occurred_at DESC, id DESC);

-- What each tenant's smtp-proxy last reported holding, taken from its policy polls (tenant key).
-- The proxy sends the ETag of the policy it applied as If-None-Match, and only after the
-- policy loaded, so applied_etag is what the proxy is running.
--   applied_version:   the API version with that ETag, or null when unknown
--   delivered_version: the version last served with a 200
--   last_poll_at:      updated at most every management.policy-sync.touch-interval while unchanged
CREATE TABLE proxy_policy_sync (
    customer_id        VARCHAR(255) PRIMARY KEY,
    applied_etag       VARCHAR(64),
    applied_version    BIGINT,
    delivered_version  BIGINT,
    delivered_at       TIMESTAMPTZ,
    last_poll_at       TIMESTAMPTZ  NOT NULL
);
