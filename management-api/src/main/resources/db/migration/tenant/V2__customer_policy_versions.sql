CREATE TABLE customer_policy_versions (
    id            BIGSERIAL    PRIMARY KEY,
    customer_id   VARCHAR(255) NOT NULL,
    version       BIGINT       NOT NULL,
    etag          VARCHAR(64)  NOT NULL,
    content_type  VARCHAR(127) NOT NULL,
    body          TEXT         NOT NULL,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE INDEX idx_policy_versions_customer ON customer_policy_versions (customer_id, version DESC);
