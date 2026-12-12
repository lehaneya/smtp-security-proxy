package com.smtpproxy.ai.api;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.ai.auth.TenantKeyFilter;
import com.smtpproxy.ai.budget.BudgetGuard;
import com.smtpproxy.ai.llm.LlmException;
import com.smtpproxy.ai.minimise.RedactionException;
import com.smtpproxy.ai.routing.AiSettings;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.io.InputStream;
import java.util.Map;

/**
 * {@code POST /v1/inspect}. The body is read with a hard cap before it is parsed, so an
 * oversized request can't fill memory. Errors are {@code {"error": KIND}}: 400/413 for a bad
 * request, 402 when the tenant has no AI add-on or budget left, 503 for a provider failure (with {@code Retry-After} on rate limiting), 504 for a
 * timeout. The proxy applies the tenant's failure mode to anything but 200.
 */
@RestController
public class InspectController {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final InspectionService service;
    private final int maxBodyBytes;

    public InspectController(InspectionService service, AiSettings settings) {
        this.service = service;
        // base64 grows the message by 4/3; context and features come on top.
        this.maxBodyBytes = settings.maxMessageBytes() / 3 * 4 + 8 + settings.maxContextBytes() + 16_384;
    }

    @PostMapping(value = "/v1/inspect", consumes = "application/json", produces = "application/json")
    public InspectResponse inspect(HttpServletRequest http) throws IOException {
        String tenant = (String) http.getAttribute(TenantKeyFilter.TENANT_ATTRIBUTE);
        if (tenant == null) throw new IllegalStateException("tenant filter did not run");
        byte[] body;
        try (InputStream in = http.getInputStream()) {
            body = in.readNBytes(maxBodyBytes + 1);
        }
        if (body.length > maxBodyBytes) throw new BadRequestException(413, "request body too large");
        InspectRequest req;
        try {
            req = MAPPER.readValue(body, InspectRequest.class);
        } catch (JsonProcessingException e) {
            throw new BadRequestException("body is not a valid inspect request");
        }
        return service.inspect(tenant, (String) http.getAttribute(TenantKeyFilter.KEY_ATTRIBUTE), req);
    }

    @ExceptionHandler(BadRequestException.class)
    ResponseEntity<Map<String, String>> badRequest(BadRequestException e) {
        return ResponseEntity.status(e.status())
                .body(Map.of("error", e.status() == 413 ? "TOO_LARGE" : "BAD_REQUEST", "detail", e.getMessage()));
    }

    /** 402: no AI add-on, or this month's budget is used up. The proxy applies the tenant's failure mode. */
    @ExceptionHandler(BudgetGuard.Refused.class)
    ResponseEntity<Map<String, String>> budget(BudgetGuard.Refused e) {
        return ResponseEntity.status(402).body(Map.of("error", e.code()));
    }

    /** Unredacted text is never sent: the proxy applies the tenant's failure mode instead. */
    @ExceptionHandler(RedactionException.class)
    ResponseEntity<Map<String, String>> redactionError(RedactionException e) {
        return ResponseEntity.status(503).body(Map.of("error", "REDACTION_UNAVAILABLE"));
    }

    @ExceptionHandler(LlmException.class)
    ResponseEntity<Map<String, String>> llmError(LlmException e) {
        ResponseEntity.BodyBuilder b = ResponseEntity.status(e.kind() == LlmException.Kind.TIMEOUT ? 504 : 503);
        if (e.kind() == LlmException.Kind.RATE_LIMITED) {
            b.header(HttpHeaders.RETRY_AFTER,
                    String.valueOf(e.retryAfter() != null ? Math.max(1, e.retryAfter().toSeconds()) : 30));
        }
        return b.body(Map.of("error", e.kind().name()));
    }
}
