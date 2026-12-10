CREATE TABLE quarantine_messages (
    id            UUID         PRIMARY KEY,
    customer_id   VARCHAR(255) NOT NULL,
    sender        VARCHAR(320) NOT NULL,
    recipients    TEXT         NOT NULL,
    subject       VARCHAR(998),
    size_bytes    BIGINT       NOT NULL,
    scan_results  TEXT         NOT NULL,
    matched_rule  VARCHAR(255),
    status        VARCHAR(16)  NOT NULL,
    storage_key   VARCHAR(512) NOT NULL,
    received_at   TIMESTAMPTZ  NOT NULL,
    expires_at    TIMESTAMPTZ  NOT NULL
);

CREATE INDEX idx_quarantine_customer_status ON quarantine_messages (customer_id, status);
CREATE INDEX idx_quarantine_status_expires ON quarantine_messages (status, expires_at);
