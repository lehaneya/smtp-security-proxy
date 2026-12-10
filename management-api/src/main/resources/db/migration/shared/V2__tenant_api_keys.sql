-- Per-tenant API keys. Only a SHA-256 hash of each key is stored; the plaintext is
-- returned once, when the key is created. Keys are 256-bit random values, so an
-- unsalted fast hash is sufficient (no password-style KDF needed) and lets the
-- filter look a key up by its hash.
--
-- No foreign key to customers: tenants provisioned through /admin/v1/tenants
-- (bootstrap scripts) have a schema but may not have a customers row yet.
-- TenantProvisioningService.deprovision deletes a tenant's keys explicitly.
CREATE TABLE tenant_api_keys (
    id           UUID         PRIMARY KEY,
    customer_id  VARCHAR(255) NOT NULL,
    key_hash     CHAR(64)     NOT NULL UNIQUE,
    key_prefix   VARCHAR(16)  NOT NULL,
    description  VARCHAR(255),
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    revoked_at   TIMESTAMPTZ
);

CREATE INDEX idx_tenant_api_keys_customer ON tenant_api_keys (customer_id);
