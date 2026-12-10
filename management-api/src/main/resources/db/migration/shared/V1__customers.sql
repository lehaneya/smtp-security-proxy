CREATE TABLE customers (
    customer_id   VARCHAR(255) PRIMARY KEY,
    display_name  VARCHAR(255) NOT NULL,
    contact_email VARCHAR(320) NOT NULL,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT now()
);
