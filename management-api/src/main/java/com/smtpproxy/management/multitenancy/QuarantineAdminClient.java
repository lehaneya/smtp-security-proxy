package com.smtpproxy.management.multitenancy;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatusCode;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

@Component
public class QuarantineAdminClient {

    private static final Logger log = LoggerFactory.getLogger(QuarantineAdminClient.class);

    private final RestClient client;
    private final String apiKey;
    private final boolean enabled;

    public QuarantineAdminClient(@Value("${quarantine.admin.url:}") String baseUrl,
                                 @Value("${quarantine.admin.apiKey:}") String apiKey) {
        this.apiKey = apiKey;
        this.enabled = baseUrl != null && !baseUrl.isBlank();
        this.client = enabled ? RestClient.builder().baseUrl(baseUrl).build() : null;
        if (!enabled) {
            log.warn("quarantine.admin.url is not set — tenant lifecycle calls to quarantine-service are disabled");
        }
    }

    public void provisionTenant(String customerId) {
        if (!enabled) return;
        client.post()
                .uri("/admin/v1/tenants/{customerId}", customerId)
                .header("X-API-Key", apiKey)
                .retrieve()
                .onStatus(HttpStatusCode::isError,
                        (req, res) -> { throw new IllegalStateException("quarantine-service provisionTenant failed: " + res.getStatusCode()); })
                .toBodilessEntity();
    }

    public void deprovisionTenant(String customerId) {
        if (!enabled) return;
        client.delete()
                .uri("/admin/v1/tenants/{customerId}", customerId)
                .header("X-API-Key", apiKey)
                .retrieve()
                .onStatus(s -> s.isError() && s.value() != 404,
                        (req, res) -> { throw new IllegalStateException("quarantine-service deprovisionTenant failed: " + res.getStatusCode()); })
                .toBodilessEntity();
    }
}
