package com.smtpproxy.quarantine.expiry;

import com.smtpproxy.common.tenant.TenantContext;
import com.smtpproxy.common.tenant.TenantIds;
import com.smtpproxy.quarantine.multitenancy.TenantSchemaService;
import com.smtpproxy.quarantine.store.QuarantineMessageEntity;
import com.smtpproxy.quarantine.store.QuarantineMessageEntity.Status;
import com.smtpproxy.quarantine.store.QuarantineMessageRepository;
import com.smtpproxy.quarantine.store.S3MessageStorage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.List;

/**
 * Hourly job that walks held messages past their {@code expiresAt} timestamp, deletes
 * the S3 object, and flips the row status to DELETED. Iterates each tenant schema in
 * turn; a failure in one tenant is logged but does not abort the sweep.
 */
@Component
public class QuarantineExpiryScheduler {

    private static final Logger log = LoggerFactory.getLogger(QuarantineExpiryScheduler.class);

    private final QuarantineMessageRepository repo;
    private final S3MessageStorage storage;
    private final TenantSchemaService tenantSchemaService;

    public QuarantineExpiryScheduler(QuarantineMessageRepository repo,
                                     S3MessageStorage storage,
                                     TenantSchemaService tenantSchemaService) {
        this.repo = repo;
        this.storage = storage;
        this.tenantSchemaService = tenantSchemaService;
    }

    /** Run every hour. The first run waits one hour after startup. */
    @Scheduled(fixedDelayString = "PT1H", initialDelayString = "PT1H")
    public void expireOldMessages() {
        Instant now = Instant.now();
        for (String schema : tenantSchemaService.listExistingTenantSchemas()) {
            String customerId = schema.substring(TenantIds.SCHEMA_PREFIX.length());
            try {
                TenantContext.runAs(customerId, () -> expireForCurrentTenant(now));
            } catch (Exception ex) {
                log.warn("expiry sweep failed for tenant={}: {}", customerId, ex.toString());
            }
        }
    }

    private void expireForCurrentTenant(Instant now) {
        List<QuarantineMessageEntity> expired =
                repo.findByStatusAndExpiresAtBefore(Status.HELD, now);
        if (expired.isEmpty()) return;
        log.info("[{}] expiring {} quarantined messages past {}",
                TenantContext.get().orElse("?"), expired.size(), now);
        for (QuarantineMessageEntity e : expired) {
            try {
                storage.delete(e.getStorageKey()).join();
            } catch (Exception ex) {
                log.warn("failed to delete S3 object {}: {}", e.getStorageKey(), ex.getMessage());
            }
            e.setStatus(Status.DELETED);
            repo.save(e);
        }
    }
}
