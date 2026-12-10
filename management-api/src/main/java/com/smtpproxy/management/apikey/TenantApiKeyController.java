package com.smtpproxy.management.apikey;

import com.smtpproxy.common.tenant.TenantIds;
import com.smtpproxy.management.audit.AuditAction;
import com.smtpproxy.management.audit.AuditService;
import com.smtpproxy.management.multitenancy.TenantSchemaService;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Operator-only (admin key) management of a tenant's API keys. A tenant key lets that
 * tenant's smtp-proxy read its own policy and nothing else.
 *
 * <p>Several keys can be live at once so a key can be rotated without downtime: issue a new
 * key, roll the proxy's Secret, then revoke the old key.
 */
@RestController
@RequestMapping("/admin/v1/tenants/{customerId}/api-keys")
public class TenantApiKeyController {

    public record IssueRequest(String description) {}

    /** Returned once at creation; {@code key} is never retrievable again. */
    public record IssuedKeyView(UUID id, String customerId, String key, String keyPrefix,
                                String description, Instant createdAt) {}

    public record KeyView(UUID id, String customerId, String keyPrefix, String description,
                          Instant createdAt, Instant revokedAt) {
        static KeyView from(TenantApiKeyEntity e) {
            return new KeyView(e.getId(), e.getCustomerId(), e.getKeyPrefix(), e.getDescription(),
                    e.getCreatedAt(), e.getRevokedAt());
        }
    }

    private final TenantApiKeyService keys;
    private final TenantSchemaService schemas;
    private final AuditService audit;

    public TenantApiKeyController(TenantApiKeyService keys, TenantSchemaService schemas, AuditService audit) {
        this.keys = keys;
        this.schemas = schemas;
        this.audit = audit;
    }

    @PostMapping
    public ResponseEntity<IssuedKeyView> issue(@PathVariable String customerId,
                                               @RequestBody(required = false) IssueRequest request) {
        if (!TenantIds.CUSTOMER_ID_PATTERN.matcher(customerId).matches()) {
            return ResponseEntity.badRequest().build();
        }
        // Only for provisioned tenants, so a typo can't mint a key nobody will ever use.
        if (!schemas.schemaExists(customerId)) {
            return ResponseEntity.notFound().build();
        }
        var issued = keys.issue(customerId, request != null ? request.description() : null);
        var e = issued.entity();
        audit.record(customerId, AuditAction.API_KEY_ISSUE, e.getKeyPrefix(),
                AuditService.details("keyId", e.getId().toString(), "description", e.getDescription()));
        return ResponseEntity.status(201)
                .cacheControl(CacheControl.noStore())
                .body(new IssuedKeyView(e.getId(), e.getCustomerId(), issued.plaintextKey(),
                        e.getKeyPrefix(), e.getDescription(), e.getCreatedAt()));
    }

    @GetMapping
    public List<KeyView> list(@PathVariable String customerId) {
        return keys.list(customerId).stream().map(KeyView::from).toList();
    }

    @DeleteMapping("/{keyId}")
    public ResponseEntity<Void> revoke(@PathVariable String customerId, @PathVariable UUID keyId) {
        if (!keys.revoke(customerId, keyId)) return ResponseEntity.notFound().build();
        audit.record(customerId, AuditAction.API_KEY_REVOKE, null,
                AuditService.details("keyId", keyId.toString()));
        return ResponseEntity.noContent().build();
    }
}
