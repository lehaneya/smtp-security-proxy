package com.smtpproxy.management.deployment;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;

import java.time.Instant;

@Entity
@Table(name = "tenant_deployments", schema = "public")
public class TenantDeploymentEntity {

    @Id
    @Column(name = "customer_id", nullable = false)
    private String customerId;

    @Column(name = "hostname", nullable = false) private String hostname;
    @Column(name = "relay_host", nullable = false) private String relayHost;
    @Column(name = "relay_port", nullable = false) private int relayPort;
    @Column(name = "smtp_port", nullable = false) private int smtpPort;
    @Column(name = "submission_port", nullable = false) private int submissionPort;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false)
    private DeploymentStatus status;

    @Column(name = "message") private String message;
    @Column(name = "job_name", nullable = false) private String jobName;
    @Column(name = "attempt", nullable = false) private int attempt;
    @Column(name = "delete_customer", nullable = false) private boolean deleteCustomer;
    @Column(name = "requested_by") private String requestedBy;
    @Column(name = "created_at", nullable = false, updatable = false) private Instant createdAt;
    @Column(name = "updated_at", nullable = false) private Instant updatedAt;

    /** Optimistic lock: the reconciler and a new request never overwrite each other. */
    @Version
    @Column(name = "row_version", nullable = false)
    private long rowVersion;

    protected TenantDeploymentEntity() {}

    public TenantDeploymentEntity(String customerId, Instant now) {
        this.customerId = customerId;
        this.createdAt = now;
        this.updatedAt = now;
    }

    public String getCustomerId() { return customerId; }
    public String getHostname() { return hostname; }
    public void setHostname(String hostname) { this.hostname = hostname; }
    public String getRelayHost() { return relayHost; }
    public void setRelayHost(String relayHost) { this.relayHost = relayHost; }
    public int getRelayPort() { return relayPort; }
    public void setRelayPort(int relayPort) { this.relayPort = relayPort; }
    public int getSmtpPort() { return smtpPort; }
    public void setSmtpPort(int smtpPort) { this.smtpPort = smtpPort; }
    public int getSubmissionPort() { return submissionPort; }
    public void setSubmissionPort(int submissionPort) { this.submissionPort = submissionPort; }
    public DeploymentStatus getStatus() { return status; }
    public void setStatus(DeploymentStatus status) { this.status = status; }
    public String getMessage() { return message; }
    public void setMessage(String message) {
        this.message = message == null || message.length() <= 2000 ? message : message.substring(0, 2000);
    }
    public String getJobName() { return jobName; }
    public void setJobName(String jobName) { this.jobName = jobName; }
    public int getAttempt() { return attempt; }
    public void setAttempt(int attempt) { this.attempt = attempt; }
    public boolean isDeleteCustomer() { return deleteCustomer; }
    public void setDeleteCustomer(boolean deleteCustomer) { this.deleteCustomer = deleteCustomer; }
    public String getRequestedBy() { return requestedBy; }
    public void setRequestedBy(String requestedBy) { this.requestedBy = requestedBy; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
