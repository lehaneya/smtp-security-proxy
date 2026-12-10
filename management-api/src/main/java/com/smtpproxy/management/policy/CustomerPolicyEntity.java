package com.smtpproxy.management.policy;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

/**
 * JPA entity for the {@code customer_policies} table. The policy body is stored verbatim
 * as YAML or JSON text — the management API never deserializes it, so adding a new field
 * to {@link com.smtpproxy.common.model.CustomerPolicy} does not require a migration.
 */
@Entity
@Table(name = "customer_policies")
public class CustomerPolicyEntity {

    @Id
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

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    public CustomerPolicyEntity() {}

    public CustomerPolicyEntity(String customerId, long version, String etag,
                                String contentType, String body, Instant updatedAt) {
        this.customerId = customerId;
        this.version = version;
        this.etag = etag;
        this.contentType = contentType;
        this.body = body;
        this.updatedAt = updatedAt;
    }

    public String getCustomerId() { return customerId; }
    public void setCustomerId(String customerId) { this.customerId = customerId; }
    public long getVersion() { return version; }
    public void setVersion(long version) { this.version = version; }
    public String getEtag() { return etag; }
    public void setEtag(String etag) { this.etag = etag; }
    public String getContentType() { return contentType; }
    public void setContentType(String contentType) { this.contentType = contentType; }
    public String getBody() { return body; }
    public void setBody(String body) { this.body = body; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
