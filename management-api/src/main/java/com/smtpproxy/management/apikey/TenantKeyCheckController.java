package com.smtpproxy.management.apikey;

import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

/**
 * Lets a shared service (the ai-gateway, Phase 10a) confirm that a tenant key presented to it
 * is live and belongs to the tenant it claims. The service forwards the key it was given; only
 * that tenant's own key gets through {@code SecurityConfig}, so reaching this method is the answer.
 * It reveals nothing beyond what the caller already holds.
 */
@RestController
public class TenantKeyCheckController {

    @GetMapping("/api/v1/customers/{customerId}/key-check")
    public ResponseEntity<Void> check(@PathVariable String customerId) {
        return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).build();
    }
}
