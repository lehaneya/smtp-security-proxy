-- AI inspection add-on (Phase 10e). The operator sets a tenant's tier and monthly token budget;
-- no budget means the add-on isn't included, and the ai-gateway refuses the tenant's calls (the
-- proxy then applies the policy's failMode).
ALTER TABLE customers
    ADD COLUMN ai_tier           VARCHAR(40),
    ADD COLUMN ai_monthly_tokens BIGINT CHECK (ai_monthly_tokens >= 0);

-- Tokens the ai-gateway reported per tenant per calendar month (UTC). alerted_percent is the
-- highest budget threshold (80, 100) already sent as a webhook this month, so each goes once.
CREATE TABLE ai_usage (
    customer_id     VARCHAR(255) NOT NULL REFERENCES customers (customer_id) ON DELETE CASCADE,
    month           DATE         NOT NULL,
    input_tokens    BIGINT       NOT NULL DEFAULT 0,
    output_tokens   BIGINT       NOT NULL DEFAULT 0,
    requests        BIGINT       NOT NULL DEFAULT 0,
    alerted_percent INTEGER      NOT NULL DEFAULT 0,
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    PRIMARY KEY (customer_id, month)
);
