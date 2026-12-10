package com.smtpproxy.management.policy;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

@Entity
@Table(name = "customer_policy_versions")
public class CustomerPolicyVersionEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "customer_id", nullable = false)
    private String customerId;

    @Column(name = "version", nullable = false)
    private long version;

    @Column(name = "etag", nullable = false)
    private String etag;

    @Column(name = "content_type", nullable = false)
    private String contentType;

    @Column(name = "body", nullable = false, columnDefinition = "TEXT")
    private String body;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    /** Who wrote this version; null on rows from before Phase 8e. */
    @Column(name = "actor")
    private String actor;

    /** The version this one was restored from, or null for an ordinary PUT. */
    @Column(name = "restored_from")
    private Long restoredFrom;

    public CustomerPolicyVersionEntity() {}

    public CustomerPolicyVersionEntity(String customerId, long version, String etag,
                                       String contentType, String body, Instant createdAt,
                                       String actor, Long restoredFrom) {
        this.customerId = customerId;
        this.version = version;
        this.etag = etag;
        this.contentType = contentType;
        this.body = body;
        this.createdAt = createdAt;
        this.actor = actor;
        this.restoredFrom = restoredFrom;
    }

    public Long getId() { return id; }
    public String getCustomerId() { return customerId; }
    public long getVersion() { return version; }
    public String getEtag() { return etag; }
    public String getContentType() { return contentType; }
    public String getBody() { return body; }
    public Instant getCreatedAt() { return createdAt; }
    public String getActor() { return actor; }
    public Long getRestoredFrom() { return restoredFrom; }
}
