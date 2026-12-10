package com.smtpproxy.management.policy;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

/**
 * What a tenant's smtp-proxy last reported holding (Phase 9e); see {@link ProxyPolicySync}.
 * Written with a native upsert, read through JPA.
 */
@Entity
@Table(name = "proxy_policy_sync", schema = "public")
public class ProxyPolicySyncEntity {

    @Id
    @Column(name = "customer_id")
    private String customerId;

    @Column(name = "applied_etag")
    private String appliedEtag;

    @Column(name = "applied_version")
    private Long appliedVersion;

    @Column(name = "delivered_version")
    private Long deliveredVersion;

    @Column(name = "delivered_at")
    private Instant deliveredAt;

    @Column(name = "last_poll_at", nullable = false)
    private Instant lastPollAt;

    protected ProxyPolicySyncEntity() {}

    public String getCustomerId() { return customerId; }
    public String getAppliedEtag() { return appliedEtag; }
    public Long getAppliedVersion() { return appliedVersion; }
    public Long getDeliveredVersion() { return deliveredVersion; }
    public Instant getDeliveredAt() { return deliveredAt; }
    public Instant getLastPollAt() { return lastPollAt; }
}
