package com.smtpproxy.management.audit;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.Map;

/**
 * One entry of the audit log (Phase 9e). In {@code public}, so it can be written from any
 * tenant's session (in the same transaction as the change) and outlives a deleted customer.
 */
@Entity
@Table(name = "audit_events", schema = "public")
public class AuditEventEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "occurred_at", nullable = false, updatable = false)
    private Instant occurredAt;

    @Column(name = "customer_id", updatable = false)
    private String customerId;

    @Column(name = "actor", nullable = false, updatable = false)
    private String actor;

    @Enumerated(EnumType.STRING)
    @Column(name = "action", nullable = false, updatable = false)
    private AuditAction action;

    @Column(name = "target", updatable = false)
    private String target;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "details", updatable = false)
    private Map<String, Object> details;

    protected AuditEventEntity() {}

    public AuditEventEntity(Instant occurredAt, String customerId, String actor, AuditAction action,
                            String target, Map<String, Object> details) {
        this.occurredAt = occurredAt;
        this.customerId = customerId;
        this.actor = actor;
        this.action = action;
        this.target = target;
        this.details = details;
    }

    public Long getId() { return id; }
    public Instant getOccurredAt() { return occurredAt; }
    public String getCustomerId() { return customerId; }
    public String getActor() { return actor; }
    public AuditAction getAction() { return action; }
    public String getTarget() { return target; }
    public Map<String, Object> getDetails() { return details; }
}
