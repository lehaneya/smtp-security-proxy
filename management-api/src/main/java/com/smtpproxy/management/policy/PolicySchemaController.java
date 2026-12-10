package com.smtpproxy.management.policy;

import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;

/** Serves the {@link PolicySchema} standalone. Public, like the OpenAPI document it is part of. */
@RestController
public class PolicySchemaController {

    static final MediaType SCHEMA_JSON = MediaType.parseMediaType("application/schema+json");

    private final PolicySchema schema;

    public PolicySchemaController(PolicySchema schema) {
        this.schema = schema;
    }

    @GetMapping("/api/v1/schemas/customer-policy")
    public ResponseEntity<String> customerPolicy() {
        return ResponseEntity.ok()
                .contentType(SCHEMA_JSON)
                .cacheControl(CacheControl.maxAge(Duration.ofMinutes(5)).cachePublic())
                .body(schema.standaloneJson());
    }
}
