CREATE TABLE customer_policies (
    customer_id   VARCHAR(255) PRIMARY KEY,
    version       BIGINT       NOT NULL,
    etag          VARCHAR(64)  NOT NULL,
    content_type  VARCHAR(127) NOT NULL,
    body          TEXT         NOT NULL,
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE INDEX idx_customer_policies_updated_at ON customer_policies (updated_at);
