package com.smtpproxy.quarantine.multitenancy;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/admin/v1/tenants")
public class TenantAdminController {

    private static final Logger log = LoggerFactory.getLogger(TenantAdminController.class);

    private final TenantSchemaService schemaService;

    public TenantAdminController(TenantSchemaService schemaService) {
        this.schemaService = schemaService;
    }

    @PostMapping("/{customerId}")
    public ResponseEntity<Void> provision(@PathVariable String customerId) {
        schemaService.createSchema(customerId);
        log.info("provisioned tenant customerId={}", customerId);
        return ResponseEntity.status(201).build();
    }

    @DeleteMapping("/{customerId}")
    public ResponseEntity<Void> deprovision(@PathVariable String customerId) {
        schemaService.dropSchema(customerId);
        log.info("deprovisioned tenant customerId={}", customerId);
        return ResponseEntity.noContent().build();
    }
}
