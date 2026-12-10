package com.smtpproxy.management.deployment;

import java.util.Map;

/** Starts tenant-provisioner Jobs and reports how they ended. */
public interface ProvisioningJobs {

    enum Action { UP, DOWN }

    /** What the Job is told to do; every value reaches it as an env var. */
    record JobRequest(String jobName, Action action, String customerId, Map<String, String> env) {}

    enum Phase { RUNNING, SUCCEEDED, FAILED, NOT_FOUND }

    /** {@code message}: the Job's termination message (its summary line or error), may be null. */
    record JobState(Phase phase, String message) {}

    /** Creates the Job. Throws if the cluster refuses it. */
    void start(JobRequest request);

    JobState state(String jobName);
}
