-- A customer's smtp-proxy deployment, created and removed by the tenant-provisioner Job
-- (Phase 9b). One row per customer while the proxy exists or is being removed.
--   status:          PENDING | READY | FAILED | REMOVING | REMOVE_FAILED
--   job_name:        the Job of the latest attempt; the reconciler reads its outcome
--   delete_customer: on a successful removal, also drop the tenant's storage and customer row
-- Ports are the tenant's public listener ports: host ports on lean, NLB listener ports on EKS.
CREATE TABLE tenant_deployments (
    customer_id      VARCHAR(255) PRIMARY KEY REFERENCES customers (customer_id),
    hostname         VARCHAR(253) NOT NULL,
    relay_host       VARCHAR(253) NOT NULL,
    relay_port       INTEGER      NOT NULL,
    smtp_port        INTEGER      NOT NULL UNIQUE,
    submission_port  INTEGER      NOT NULL UNIQUE,
    status           VARCHAR(20)  NOT NULL,
    message          VARCHAR(2000),
    job_name         VARCHAR(63)  NOT NULL,
    attempt          INTEGER      NOT NULL,
    delete_customer  BOOLEAN      NOT NULL DEFAULT FALSE,
    requested_by     VARCHAR(255),
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT now(),
    row_version      BIGINT       NOT NULL DEFAULT 0,
    CHECK (smtp_port <> submission_port)
);

CREATE INDEX idx_tenant_deployments_status ON tenant_deployments (status);
