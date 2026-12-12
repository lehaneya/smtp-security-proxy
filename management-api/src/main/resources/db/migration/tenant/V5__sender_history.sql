-- Sender-relationship history for the BEC checks (#96). Written only for mail the proxy delivered
-- without an AI finding, and only when the policy sets scanning.ai.senderHistory. Never message text.

-- One row per (external, internal) address pair that has exchanged delivered mail, either way.
CREATE TABLE sender_contacts (
    external_address VARCHAR(320) NOT NULL,
    internal_address VARCHAR(320) NOT NULL,
    first_seen       TIMESTAMPTZ  NOT NULL DEFAULT now(),
    last_seen        TIMESTAMPTZ  NOT NULL DEFAULT now(),
    messages         BIGINT       NOT NULL DEFAULT 1,
    PRIMARY KEY (external_address, internal_address)
);
CREATE INDEX sender_contacts_last_seen ON sender_contacts (last_seen);

-- External domains (never free mail) seen in delivered mail: senders, Reply-To, outbound recipients.
CREATE TABLE sender_domains (
    domain     VARCHAR(255) PRIMARY KEY,
    first_seen TIMESTAMPTZ  NOT NULL DEFAULT now(),
    last_seen  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    messages   BIGINT       NOT NULL DEFAULT 1
);
CREATE INDEX sender_domains_last_seen ON sender_domains (last_seen);

-- Payment-detail fingerprints (kind, IBAN country, last four characters) a known vendor sent.
CREATE TABLE vendor_payment_details (
    vendor_domain VARCHAR(255) NOT NULL,
    fingerprint   VARCHAR(40)  NOT NULL,
    first_seen    TIMESTAMPTZ  NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    messages      BIGINT       NOT NULL DEFAULT 1,
    PRIMARY KEY (vendor_domain, fingerprint)
);
CREATE INDEX vendor_payment_details_last_seen ON vendor_payment_details (last_seen);

-- When recording started; until warm-up has passed, "never seen" means unknown.
CREATE TABLE sender_history_meta (
    id         SMALLINT    PRIMARY KEY CHECK (id = 1),
    started_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
