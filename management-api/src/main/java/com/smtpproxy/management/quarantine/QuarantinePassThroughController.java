package com.smtpproxy.management.quarantine;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.management.audit.AuditAction;
import com.smtpproxy.management.audit.AuditService;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.security.SecurityConfig;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.enums.ParameterIn;
import io.swagger.v3.oas.annotations.media.ArraySchema;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

/**
 * The quarantine API through management-api (Phase 9d), so the portal has one entry point and
 * one login: operators for any tenant, customer users for their own (see {@link SecurityConfig}).
 *
 * <p>Paths, query parameters, bodies and answers are quarantine-service's own
 * ({@code /api/v1/quarantine/{customerId}...}); see docs/reference/quarantine-api.md for the list filters,
 * sort fields and bulk result shape. {@link QuarantineGateway} does the forwarding. Ingest is not
 * passed through: only proxies quarantine mail.
 */
@RestController
@RequestMapping("/api/v1/quarantine/{customerId}")
@Tag(name = "Quarantine", description = "Passed through to quarantine-service")
public class QuarantinePassThroughController {

    private static final Logger log = LoggerFactory.getLogger(QuarantinePassThroughController.class);

    /** Largest bulk request body accepted; 100 ids take about 4 KiB. */
    static final int MAX_BODY_BYTES = 64 * 1024;

    private static final ObjectMapper JSON = new ObjectMapper();

    private final QuarantineGateway gateway;
    private final CustomerRepository customers;
    private final AuditService audit;

    public QuarantinePassThroughController(QuarantineGateway gateway, CustomerRepository customers,
                                           AuditService audit) {
        this.gateway = gateway;
        this.customers = customers;
        this.audit = audit;
    }

    @Operation(summary = "List quarantined messages",
            description = "Paged ({content, page}); page, size (max 100), sort and the filters status, from, to, "
                    + "sender, recipient, rule, direction and q are passed on unchanged.")
    @ApiResponse(responseCode = "200", description = "As quarantine-service answers",
            content = @Content(mediaType = "application/json", schema = @Schema(implementation = QuarantineApiDocs.MessagePage.class)))
    // Documentation only: the raw query string is forwarded as-is.
    @Parameter(name = "page", in = ParameterIn.QUERY, schema = @Schema(type = "integer", minimum = "0"))
    @Parameter(name = "size", in = ParameterIn.QUERY, schema = @Schema(type = "integer", minimum = "1", maximum = "100"))
    @Parameter(name = "sort", in = ParameterIn.QUERY, description = "receivedAt, expiresAt, sender, sizeBytes or matchedRule, then ,asc or ,desc",
            array = @ArraySchema(schema = @Schema(type = "string")))
    @Parameter(name = "status", in = ParameterIn.QUERY, schema = @Schema(type = "string", allowableValues = {"HELD", "RELEASED", "DELETED"}))
    @Parameter(name = "from", in = ParameterIn.QUERY, schema = @Schema(type = "string", format = "date-time"))
    @Parameter(name = "to", in = ParameterIn.QUERY, schema = @Schema(type = "string", format = "date-time"))
    @Parameter(name = "sender", in = ParameterIn.QUERY, schema = @Schema(type = "string"))
    @Parameter(name = "recipient", in = ParameterIn.QUERY, schema = @Schema(type = "string"))
    @Parameter(name = "rule", in = ParameterIn.QUERY, schema = @Schema(type = "string"))
    @Parameter(name = "direction", in = ParameterIn.QUERY, schema = @Schema(type = "string", allowableValues = {"INBOUND", "OUTBOUND", "ANY"}))
    @Parameter(name = "q", in = ParameterIn.QUERY, description = "Case-insensitive substring of the subject", schema = @Schema(type = "string"))
    @GetMapping
    public ResponseEntity<byte[]> list(@PathVariable String customerId, HttpServletRequest request) {
        return forward("GET", customerId, "", request.getQueryString(), null);
    }

    @Operation(summary = "One message's metadata")
    @ApiResponse(responseCode = "200", description = "As quarantine-service answers",
            content = @Content(mediaType = "application/json", schema = @Schema(implementation = QuarantineApiDocs.Message.class)))
    @GetMapping("/{id}")
    public ResponseEntity<byte[]> get(@PathVariable String customerId, @PathVariable UUID id) {
        return forward("GET", customerId, "/" + id, null, null);
    }

    @Operation(summary = "One message's header fields (never its body)")
    @ApiResponse(responseCode = "200", description = "As quarantine-service answers",
            content = @Content(mediaType = "application/json", schema = @Schema(implementation = QuarantineApiDocs.Headers.class)))
    @GetMapping("/{id}/headers")
    public ResponseEntity<byte[]> headers(@PathVariable String customerId, @PathVariable UUID id) {
        return forward("GET", customerId, "/" + id + "/headers", null, null);
    }

    @Operation(summary = "Release one message to its recipients")
    @ApiResponse(responseCode = "200", description = "As quarantine-service answers",
            content = @Content(mediaType = "application/json", schema = @Schema(implementation = QuarantineApiDocs.Message.class)))
    @PostMapping("/{id}/release")
    public ResponseEntity<byte[]> release(@PathVariable String customerId, @PathVariable UUID id,
                                          HttpServletRequest request) {
        return audited(AuditAction.QUARANTINE_RELEASE, customerId, id.toString(),
                forward("POST", customerId, "/" + id + "/release", null, null));
    }

    @Operation(summary = "Delete one message")
    @ApiResponse(responseCode = "204", description = "Deleted")
    @DeleteMapping("/{id}")
    public ResponseEntity<byte[]> delete(@PathVariable String customerId, @PathVariable UUID id,
                                         HttpServletRequest request) {
        return audited(AuditAction.QUARANTINE_DELETE, customerId, id.toString(),
                forward("DELETE", customerId, "/" + id, null, null));
    }

    @Operation(summary = "Release up to 100 messages",
            description = "Body {\"ids\": [...]}; answers one result per id.")
    @ApiResponse(responseCode = "200", description = "As quarantine-service answers",
            content = @Content(mediaType = "application/json", schema = @Schema(implementation = QuarantineApiDocs.BulkResponse.class)))
    @io.swagger.v3.oas.annotations.parameters.RequestBody(required = true,
            content = @Content(mediaType = "application/json", schema = @Schema(implementation = QuarantineApiDocs.BulkRequest.class)))
    @PostMapping("/release")
    public ResponseEntity<byte[]> releaseMany(@PathVariable String customerId,
                                              HttpServletRequest request) throws IOException {
        byte[] body = readBody(request);
        return audited(AuditAction.QUARANTINE_RELEASE, customerId, null,
                forward("POST", customerId, "/release", null, body));
    }

    @Operation(summary = "Delete up to 100 messages",
            description = "Body {\"ids\": [...]}; answers one result per id.")
    @ApiResponse(responseCode = "200", description = "As quarantine-service answers",
            content = @Content(mediaType = "application/json", schema = @Schema(implementation = QuarantineApiDocs.BulkResponse.class)))
    @io.swagger.v3.oas.annotations.parameters.RequestBody(required = true,
            content = @Content(mediaType = "application/json", schema = @Schema(implementation = QuarantineApiDocs.BulkRequest.class)))
    @PostMapping("/delete")
    public ResponseEntity<byte[]> deleteMany(@PathVariable String customerId,
                                             HttpServletRequest request) throws IOException {
        byte[] body = readBody(request);
        return audited(AuditAction.QUARANTINE_DELETE, customerId, null,
                forward("POST", customerId, "/delete", null, body));
    }

    /** {@code customerId} has already passed {@code TenantFilter}'s format check; {@code suffix} is built from a UUID. */
    private ResponseEntity<byte[]> forward(String method, String customerId, String suffix, String query, byte[] body) {
        if (!customers.existsById(customerId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "No such customer");
        }
        return gateway.forward(method, "api/v1/quarantine/" + customerId + suffix, query, body);
    }

    private static byte[] readBody(HttpServletRequest request) throws IOException {
        try (InputStream in = request.getInputStream()) {
            byte[] body = in.readNBytes(MAX_BODY_BYTES + 1);
            if (body.length > MAX_BODY_BYTES) {
                throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE,
                        "Request body is larger than " + MAX_BODY_BYTES + " bytes");
            }
            return body;
        }
    }

    /**
     * Logs who released or deleted what and, when quarantine-service carried it out, records it
     * in the audit log (Phase 9e). A bulk call is one entry with the ids that succeeded and a
     * count per result; nothing is recorded when no message was released or deleted.
     *
     * <p>The action has already happened upstream, so a failure to write the entry is logged and
     * the upstream answer still returned.
     *
     * @param id the single message's id, or null for a bulk call
     */
    private ResponseEntity<byte[]> audited(AuditAction action, String customerId, String id,
                                           ResponseEntity<byte[]> answer) {
        String actor = AuditService.currentActor();
        int status = answer.getStatusCode().value();
        log.info("[{}] quarantine {}{} by {} -> {}", customerId, action, id == null ? " (bulk)" : " id=" + id,
                actor, status);
        if (!answer.getStatusCode().is2xxSuccessful()) return answer;
        try {
            if (id != null) {
                audit.recordAs(actor, customerId, action, id, null);
            } else {
                Map<String, Object> details = bulkDetails(answer.getBody());
                if (details != null) audit.recordAs(actor, customerId, action, null, details);
            }
        } catch (RuntimeException e) {
            log.error("[{}] could not write the audit entry for quarantine {} by {}: {}",
                    customerId, action, actor, e.getMessage(), e);
        }
        return answer;
    }

    /** {@code {ids, requested, results}} from a bulk answer, or null when nothing succeeded. */
    static Map<String, Object> bulkDetails(byte[] body) {
        JsonNode results;
        try {
            results = body == null ? null : JSON.readTree(body).path("results");
        } catch (IOException e) {
            return AuditService.details("results", "unreadable");
        }
        if (results == null || !results.isArray()) return AuditService.details("results", "unreadable");
        List<String> done = new ArrayList<>();
        Map<String, Integer> counts = new TreeMap<>();
        for (JsonNode r : results) {
            String result = r.path("result").asText("");
            counts.merge(result, 1, Integer::sum);
            if (result.equals("RELEASED") || result.equals("DELETED")) done.add(r.path("id").asText());
        }
        if (done.isEmpty()) return null;
        return AuditService.details("ids", done, "requested", results.size(), "results", counts);
    }
}
