package com.smtpproxy.quarantine.store;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "quarantine_messages")
public class QuarantineMessageEntity {

    public enum Status { HELD, RELEASED, DELETED }

    @Id
    @Column(name = "id", nullable = false)
    private UUID id;

    @Column(name = "customer_id", nullable = false)
    private String customerId;

    @Column(name = "sender", nullable = false)
    private String sender;

    @Column(name = "recipients", nullable = false, columnDefinition = "TEXT")
    private String recipients;

    @Column(name = "subject")
    private String subject;

    @Column(name = "size_bytes", nullable = false)
    private long sizeBytes;

    @Column(name = "scan_results", nullable = false, columnDefinition = "TEXT")
    private String scanResultsJson;

    @Column(name = "matched_rule")
    private String matchedRule;

    @Column(name = "direction")
    private String direction;

    /** TLS of the connection the message arrived on; all null for plain text (Phase 12c). */
    @Column(name = "tls_protocol")
    private String tlsProtocol;

    @Column(name = "tls_cipher_suite")
    private String tlsCipherSuite;

    @Column(name = "tls_named_group")
    private String tlsNamedGroup;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false)
    private Status status;

    @Column(name = "storage_key", nullable = false)
    private String storageKey;

    @Column(name = "received_at", nullable = false)
    private Instant receivedAt;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    public QuarantineMessageEntity() {}

    public UUID getId() { return id; }
    public void setId(UUID id) { this.id = id; }
    public String getCustomerId() { return customerId; }
    public void setCustomerId(String customerId) { this.customerId = customerId; }
    public String getSender() { return sender; }
    public void setSender(String sender) { this.sender = sender; }
    public String getRecipients() { return recipients; }
    public void setRecipients(String recipients) { this.recipients = recipients; }
    public String getSubject() { return subject; }
    public void setSubject(String subject) { this.subject = subject; }
    public long getSizeBytes() { return sizeBytes; }
    public void setSizeBytes(long sizeBytes) { this.sizeBytes = sizeBytes; }
    public String getScanResultsJson() { return scanResultsJson; }
    public void setScanResultsJson(String scanResultsJson) { this.scanResultsJson = scanResultsJson; }
    public String getMatchedRule() { return matchedRule; }
    public void setMatchedRule(String matchedRule) { this.matchedRule = matchedRule; }
    public String getDirection() { return direction; }
    public void setDirection(String direction) { this.direction = direction; }
    public String getTlsProtocol() { return tlsProtocol; }
    public void setTlsProtocol(String tlsProtocol) { this.tlsProtocol = tlsProtocol; }
    public String getTlsCipherSuite() { return tlsCipherSuite; }
    public void setTlsCipherSuite(String tlsCipherSuite) { this.tlsCipherSuite = tlsCipherSuite; }
    public String getTlsNamedGroup() { return tlsNamedGroup; }
    public void setTlsNamedGroup(String tlsNamedGroup) { this.tlsNamedGroup = tlsNamedGroup; }
    /** {@code pqc}, {@code classical} or {@code none}: how the arrival's key exchange was protected. */
    public String getTlsKexClass() {
        return com.smtpproxy.common.tls.TlsInfo.classOf(tlsProtocol == null ? null
                : new com.smtpproxy.common.tls.TlsInfo(tlsProtocol, tlsCipherSuite, tlsNamedGroup)).label();
    }
    public Status getStatus() { return status; }
    public void setStatus(Status status) { this.status = status; }
    public String getStorageKey() { return storageKey; }
    public void setStorageKey(String storageKey) { this.storageKey = storageKey; }
    public Instant getReceivedAt() { return receivedAt; }
    public void setReceivedAt(Instant receivedAt) { this.receivedAt = receivedAt; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
}
