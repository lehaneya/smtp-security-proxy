package com.smtpproxy.management.deployment;

/** Lifecycle of a tenant's smtp-proxy deployment. */
public enum DeploymentStatus {
    /** The provision Job is running. */
    PENDING,
    /** The last provision Job succeeded. */
    READY,
    /** The last provision Job failed; PUT the deployment again to retry. */
    FAILED,
    /** The teardown Job is running. */
    REMOVING,
    /** The teardown Job (or the storage cleanup after it) failed; DELETE again to retry. */
    REMOVE_FAILED;

    /** A Job for this tenant is running, so no new one may start. */
    public boolean inProgress() {
        return this == PENDING || this == REMOVING;
    }
}
