package com.smtpproxy.management.apikey;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/**
 * A tenant-scoped API key. Lives in {@code public} (cross-tenant) because the auth filter
 * must look it up before any tenant context exists. Only the SHA-256 of the key is kept.
 */
@Entity
@Table(name = "tenant_api_keys", schema = "public")
public class TenantApiKeyEntity {

    @Id
    @Column(name = "id", nullable = false)
    private UUID id;

    @Column(name = "customer_id", nullable = false)
    private String customerId;

    @Column(name = "key_hash", nullable = false, unique = true, length = 64)
    private String keyHash;

    /** First characters of the key, so operators can tell keys apart without the secret. */
    @Column(name = "key_prefix", nullable = false)
    private String keyPrefix;

    @Column(name = "description")
    private String description;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    public TenantApiKeyEntity() {}

    public TenantApiKeyEntity(UUID id, String customerId, String keyHash, String keyPrefix,
                              String description, Instant createdAt) {
        this.id = id;
        this.customerId = customerId;
        this.keyHash = keyHash;
        this.keyPrefix = keyPrefix;
        this.description = description;
        this.createdAt = createdAt;
    }

    public UUID getId() { return id; }
    public String getCustomerId() { return customerId; }
    public String getKeyHash() { return keyHash; }
    public String getKeyPrefix() { return keyPrefix; }
    public String getDescription() { return description; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getRevokedAt() { return revokedAt; }
    public void setRevokedAt(Instant revokedAt) { this.revokedAt = revokedAt; }
}
