-- SMTP AUTH users for the tenant's submission port (Phase 8d). Only bcrypt hashes are stored.
CREATE TABLE smtp_users (
    username       VARCHAR(128) PRIMARY KEY,
    password_hash  VARCHAR(100) NOT NULL,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ  NOT NULL DEFAULT now()
);
