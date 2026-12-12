package com.smtpproxy.management.audit;

/**
 * What an {@link AuditEventEntity} records. Stored by name, so names are part of the API and the
 * database: add new ones, never rename.
 */
public enum AuditAction {
    CUSTOMER_CREATE,
    CUSTOMER_UPDATE,
    /** The customer and its storage were removed. */
    CUSTOMER_DELETE,
    /** Customer DELETE with a proxy deployment: teardown started; CUSTOMER_DELETE follows when it succeeds. */
    CUSTOMER_DELETE_REQUESTED,

    /** A policy PUT; {@code details.version} is the new version. */
    POLICY_UPDATE,
    /** A rollback; {@code details.restoredFrom} is the version copied. */
    POLICY_RESTORE,
    POLICY_DELETE,

    SMTP_USER_CREATE,
    SMTP_USER_PASSWORD_RESET,
    SMTP_USER_DELETE,

    API_KEY_ISSUE,
    API_KEY_REVOKE,

    /** Operator set the AI add-on (10e); {@code details}: tier, monthlyTokens (null = no add-on). */
    AI_PLAN_UPDATE,
    /** The tenant's sender history for the BEC checks was erased (#96). */
    SENDER_HISTORY_CLEAR,

    /** Provision Job started (operator). */
    DEPLOYMENT_APPLY,
    /** Teardown Job started (operator). */
    DEPLOYMENT_REMOVE,
    /** Provision Job succeeded (system). */
    DEPLOYMENT_READY,
    /** Provision Job failed or could not start (system). */
    DEPLOYMENT_FAILED,
    /** Teardown Job succeeded and the deployment row is gone (system). */
    DEPLOYMENT_REMOVED,
    /** Teardown Job, or the storage cleanup after it, failed (system). */
    DEPLOYMENT_REMOVE_FAILED,

    /** Storage created through {@code /admin/v1/tenants/{id}} (deploy scripts). */
    TENANT_STORAGE_PROVISION,
    TENANT_STORAGE_DEPROVISION,

    /** Quarantined message(s) released through the API; recorded when quarantine-service accepted the call. */
    QUARANTINE_RELEASE,
    QUARANTINE_DELETE
}
