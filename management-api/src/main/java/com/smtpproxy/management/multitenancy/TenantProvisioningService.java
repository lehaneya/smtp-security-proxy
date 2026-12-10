package com.smtpproxy.management.multitenancy;

import com.smtpproxy.common.tenant.TenantIds;
import com.smtpproxy.management.apikey.TenantApiKeyService;
import com.smtpproxy.management.policy.ProxyPolicySync;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Creates and removes a tenant's storage in both services. Every step is idempotent
 * ({@code CREATE/DROP SCHEMA IF [NOT] EXISTS}, and quarantine-service does the same), so a call
 * that failed part-way can simply be repeated.
 */
@Service
public class TenantProvisioningService {

    private static final Logger log = LoggerFactory.getLogger(TenantProvisioningService.class);

    private final TenantSchemaService schemaService;
    private final QuarantineAdminClient quarantineAdminClient;
    private final TenantApiKeyService apiKeys;
    private final ProxyPolicySync policySync;

    public TenantProvisioningService(TenantSchemaService schemaService,
                                     QuarantineAdminClient quarantineAdminClient,
                                     TenantApiKeyService apiKeys,
                                     ProxyPolicySync policySync) {
        this.schemaService = schemaService;
        this.quarantineAdminClient = quarantineAdminClient;
        this.apiKeys = apiKeys;
        this.policySync = policySync;
    }

    public void provision(String customerId) {
        TenantIds.validate(customerId);
        log.info("provisioning tenant customerId={}", customerId);
        schemaService.createSchema(customerId);
        quarantineAdminClient.provisionTenant(customerId);
    }

    public void deprovision(String customerId) {
        TenantIds.validate(customerId);
        log.info("deprovisioning tenant customerId={}", customerId);
        // Keys first: once deprovisioning starts, the tenant's proxy must lose access.
        apiKeys.deleteAll(customerId);
        quarantineAdminClient.deprovisionTenant(customerId);
        schemaService.dropSchema(customerId);
        policySync.forget(customerId);
    }
}
