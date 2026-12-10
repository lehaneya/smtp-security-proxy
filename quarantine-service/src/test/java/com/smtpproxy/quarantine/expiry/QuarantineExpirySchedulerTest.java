package com.smtpproxy.quarantine.expiry;

import com.smtpproxy.common.tenant.TenantContext;
import com.smtpproxy.quarantine.multitenancy.TenantSchemaService;
import com.smtpproxy.quarantine.store.QuarantineMessageEntity;
import com.smtpproxy.quarantine.store.QuarantineMessageEntity.Status;
import com.smtpproxy.quarantine.store.QuarantineMessageRepository;
import com.smtpproxy.quarantine.store.S3MessageStorage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class QuarantineExpirySchedulerTest {

    private QuarantineMessageRepository repo;
    private StubStorage storage;
    private StubTenantSchemaService tenantSchemaService;
    private QuarantineExpiryScheduler scheduler;

    @BeforeEach
    void setUp() {
        repo = mock(QuarantineMessageRepository.class);
        storage = new StubStorage();
        tenantSchemaService = new StubTenantSchemaService();
        scheduler = new QuarantineExpiryScheduler(repo, storage, tenantSchemaService);
    }

    @AfterEach
    void clearContext() {
        TenantContext.clear();
    }

    @Test
    void deletesExpiredMessagesAndMarksDeleted() {
        tenantSchemaService.schemas = List.of("tenant_acme");
        QuarantineMessageEntity a = entity("key/a");
        QuarantineMessageEntity b = entity("key/b");
        when(repo.findByStatusAndExpiresAtBefore(eq(Status.HELD), any(Instant.class)))
                .thenReturn(List.of(a, b));

        scheduler.expireOldMessages();

        assertThat(storage.deleted).containsExactly("key/a", "key/b");
        assertThat(a.getStatus()).isEqualTo(Status.DELETED);
        assertThat(b.getStatus()).isEqualTo(Status.DELETED);
        verify(repo).save(a);
        verify(repo).save(b);
    }

    @Test
    void continuesAfterS3FailureAndStillMarksDeleted() {
        tenantSchemaService.schemas = List.of("tenant_acme");
        QuarantineMessageEntity a = entity("key/a");
        QuarantineMessageEntity b = entity("key/b");
        when(repo.findByStatusAndExpiresAtBefore(eq(Status.HELD), any(Instant.class)))
                .thenReturn(List.of(a, b));
        storage.failFor("key/a", new RuntimeException("s3 down"));

        scheduler.expireOldMessages();

        assertThat(a.getStatus()).isEqualTo(Status.DELETED);
        assertThat(b.getStatus()).isEqualTo(Status.DELETED);
        verify(repo, times(2)).save(any(QuarantineMessageEntity.class));
    }

    @Test
    void doesNothingWhenNoTenants() {
        tenantSchemaService.schemas = List.of();

        scheduler.expireOldMessages();

        assertThat(storage.deleted).isEmpty();
        verify(repo, never()).save(any());
    }

    @Test
    void doesNothingWhenNoExpiredMessages() {
        tenantSchemaService.schemas = List.of("tenant_acme");
        when(repo.findByStatusAndExpiresAtBefore(eq(Status.HELD), any(Instant.class)))
                .thenReturn(List.of());

        scheduler.expireOldMessages();

        assertThat(storage.deleted).isEmpty();
        verify(repo, never()).save(any());
    }

    @Test
    void setsTenantContextWhileSweepingEachTenant() {
        tenantSchemaService.schemas = List.of("tenant_alpha", "tenant_beta");
        AtomicReference<String> seenTenant = new AtomicReference<>();
        when(repo.findByStatusAndExpiresAtBefore(eq(Status.HELD), any(Instant.class)))
                .thenAnswer(inv -> {
                    seenTenant.set(TenantContext.get().orElse(null));
                    return List.of();
                });

        scheduler.expireOldMessages();

        // After sweep, the context should be cleared (TenantContext.runAs finally clears it)
        assertThat(TenantContext.get()).isEmpty();
        // During the calls we observed alpha or beta — non-null and starts with one of them
        assertThat(seenTenant.get()).isIn("alpha", "beta");
    }

    @Test
    void continuesWhenOneTenantSweepThrows() {
        tenantSchemaService.schemas = List.of("tenant_alpha", "tenant_beta");
        when(repo.findByStatusAndExpiresAtBefore(eq(Status.HELD), any(Instant.class)))
                .thenAnswer(inv -> {
                    if ("alpha".equals(TenantContext.get().orElse(null))) {
                        throw new RuntimeException("alpha schema gone");
                    }
                    return List.of();
                });

        // should not throw
        scheduler.expireOldMessages();
    }

    private static QuarantineMessageEntity entity(String storageKey) {
        QuarantineMessageEntity e = new QuarantineMessageEntity();
        e.setId(UUID.randomUUID());
        e.setStatus(Status.HELD);
        e.setStorageKey(storageKey);
        e.setExpiresAt(Instant.now().minusSeconds(60));
        return e;
    }

    private static final class StubTenantSchemaService extends TenantSchemaService {
        List<String> schemas = List.of();

        StubTenantSchemaService() { super(null); }

        @Override
        public List<String> listExistingTenantSchemas() {
            return schemas;
        }
    }

    private static final class StubStorage extends S3MessageStorage {
        final List<String> deleted = new ArrayList<>();
        final Map<String, Throwable> failures = new HashMap<>();

        StubStorage() { super(null, "test-bucket"); }

        void failFor(String key, Throwable t) { failures.put(key, t); }

        @Override
        public CompletableFuture<Void> delete(String storageKey) {
            deleted.add(storageKey);
            Throwable t = failures.get(storageKey);
            return t != null ? CompletableFuture.failedFuture(t)
                             : CompletableFuture.completedFuture(null);
        }
    }
}
