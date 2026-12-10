package com.smtpproxy.management.multitenancy;

import com.smtpproxy.management.audit.AuditAction;
import com.smtpproxy.management.audit.AuditService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Operator-only: a tenant's storage alone, for the deploy scripts (no customer row involved). */
@RestController
@RequestMapping("/admin/v1/tenants")
public class TenantAdminController {

    private final TenantProvisioningService provisioningService;
    private final AuditService audit;

    public TenantAdminController(TenantProvisioningService provisioningService, AuditService audit) {
        this.provisioningService = provisioningService;
        this.audit = audit;
    }

    @PostMapping("/{customerId}")
    public ResponseEntity<Void> provision(@PathVariable String customerId) {
        provisioningService.provision(customerId);
        audit.record(customerId, AuditAction.TENANT_STORAGE_PROVISION, null, null);
        return ResponseEntity.status(201).build();
    }

    @DeleteMapping("/{customerId}")
    public ResponseEntity<Void> deprovision(@PathVariable String customerId) {
        provisioningService.deprovision(customerId);
        audit.record(customerId, AuditAction.TENANT_STORAGE_DEPROVISION, null, null);
        return ResponseEntity.noContent().build();
    }
}
