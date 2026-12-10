package com.smtpproxy.management.multitenancy;

import static org.assertj.core.api.Assertions.assertThat;

import com.smtpproxy.common.tenant.TenantContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class TenantIdentifierResolverTest {

    private final TenantIdentifierResolver resolver = new TenantIdentifierResolver();

    @AfterEach
    void clearContext() {
        TenantContext.clear();
    }

    @Test
    void resolvesPublicWhenContextEmpty() {
        assertThat(resolver.resolveCurrentTenantIdentifier()).isEqualTo("public");
    }

    @Test
    void resolvesCurrentTenantWhenContextSet() {
        TenantContext.set("acme");
        assertThat(resolver.resolveCurrentTenantIdentifier()).isEqualTo("acme");
    }
}
