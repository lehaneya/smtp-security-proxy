package com.smtpproxy.management.policy;

import org.springdoc.core.annotations.ParameterObject;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.management.audit.AuditService;
import com.smtpproxy.management.customer.CustomerRepository;
import com.smtpproxy.management.deployment.TenantDeploymentEntity;
import com.smtpproxy.management.deployment.TenantDeploymentRepository;
import com.smtpproxy.management.policy.PolicyService.PreconditionFailedException;
import com.smtpproxy.management.policy.PolicyService.Written;
import com.smtpproxy.management.security.ApiPrincipal;
import com.smtpproxy.management.security.SecurityConfig;
import com.smtpproxy.management.web.SortAllowList;
import com.smtpproxy.policy.PolicyYamlLoader;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PagedModel;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * REST endpoints for per-customer policy CRUD. The body is stored verbatim (YAML or JSON,
 * comments and formatting kept) and served back with the {@code Content-Type} it was PUT
 * with; the proxy picks its parser from that type.
 *
 * <p>PUT parses the body with the same {@link PolicyYamlLoader} the proxy uses and rejects it
 * with 400 if it would not load there, or if its {@code customerId} is not the one in the path.
 * The 400 is {@code application/problem+json} with an {@code errors} list giving the field's
 * JSON Pointer and, for syntax errors, the line and column (see {@link PolicyProblem}).
 * Otherwise a bad policy would be accepted here and silently ignored by the proxy, which keeps
 * its last good policy.
 *
 * <p>Conditional GET via {@code If-None-Match} returns 304 when the stored ETag matches,
 * matching what {@link com.smtpproxy.policy.PolicyRefreshService} expects on the proxy side.
 *
 * <p>Every write also appends an immutable row to {@code customer_policy_versions}, with the
 * actor who made it, so the full history is preserved. Any version can be read back in full
 * and restored; a restore is a new version with the old body, so history is never rewritten.
 *
 * <p>Writes (PUT, restore, DELETE) honor {@code If-Match}: when it doesn't name the current
 * ETag the write is refused with 412 and the current ETag, so a client can't overwrite a
 * change it hasn't seen. PUT and restore also honor {@code If-None-Match: *} (write only when no
 * policy is stored yet), which is how a portal creates the first policy.
 *
 * <p>Portal logins (customer and operator users, Phase 9c) must send one of the two: a write
 * without them gets <b>428 Precondition Required</b>. Keys (scripts, CI) may still write
 * unconditionally.
 */
@RestController
@RequestMapping("/api/v1/policies")
public class PolicyController {

    /**
     * @param actor        who wrote the version; null for versions written before Phase 8e
     * @param restoredFrom the version this one was restored from, or null
     */
    public record PolicyVersionView(long version, String etag, String contentType, Instant createdAt,
                                    String actor, Long restoredFrom) {
        static PolicyVersionView from(CustomerPolicyVersionEntity e) {
            return new PolicyVersionView(e.getVersion(), e.getEtag(), e.getContentType(), e.getCreatedAt(),
                    e.getActor(), e.getRestoredFrom());
        }
    }

    /** Optional header naming the person behind an operator-key write; see {@link SecurityConfig#actorOf}. */
    static final String ACTOR_HEADER = AuditService.ACTOR_HEADER;

    private final CustomerPolicyRepository repo;
    private final CustomerPolicyVersionRepository versionRepo;
    private final CustomerRepository customerRepo;
    private final PolicyService policyService;
    private final WebhookTester webhookTester;
    private final RelayPqcChecker relayPqcChecker;
    private final TenantDeploymentRepository deploymentRepo;
    private final ProxyPolicySync sync;
    private final PolicyStatusService statusService;

    public PolicyController(CustomerPolicyRepository repo,
                            CustomerPolicyVersionRepository versionRepo,
                            CustomerRepository customerRepo,
                            PolicyService policyService,
                            WebhookTester webhookTester,
                            RelayPqcChecker relayPqcChecker,
                            TenantDeploymentRepository deploymentRepo,
                            ProxyPolicySync sync,
                            PolicyStatusService statusService) {
        this.repo = repo;
        this.versionRepo = versionRepo;
        this.customerRepo = customerRepo;
        this.policyService = policyService;
        this.webhookTester = webhookTester;
        this.relayPqcChecker = relayPqcChecker;
        this.deploymentRepo = deploymentRepo;
        this.sync = sync;
        this.statusService = statusService;
    }

    @ApiResponse(responseCode = "200", description = "The stored policy, verbatim, with its ETag and X-Policy-Version",
            content = {@Content(mediaType = "application/yaml", schema = @Schema(ref = PolicySchema.REF)),
                    @Content(mediaType = "application/json", schema = @Schema(ref = PolicySchema.REF))})
    @GetMapping("/{customerId}")
    public ResponseEntity<String> get(@PathVariable String customerId,
                                      @RequestHeader(value = HttpHeaders.IF_NONE_MATCH, required = false) String ifNoneMatch) {
        if (!customerRepo.existsById(customerId)) {
            return ResponseEntity.notFound().build();
        }
        CustomerPolicyEntity p = repo.findById(customerId).orElse(null);
        ResponseEntity<String> answer;
        if (p == null) {
            answer = ResponseEntity.notFound().build();
        } else {
            String quoted = "\"" + p.getEtag() + "\"";
            answer = ifNoneMatch != null && ifNoneMatch.equals(quoted)
                    ? ResponseEntity.status(HttpStatus.NOT_MODIFIED).eTag(quoted).build()
                    : ResponseEntity.ok()
                            .eTag(quoted)
                            .header("X-Policy-Version", Long.toString(p.getVersion()))
                            .contentType(MediaType.parseMediaType(p.getContentType()))
                            .body(p.getBody());
        }
        if (SecurityConfig.currentPrincipal() instanceof ApiPrincipal.TenantKey) {
            sync.observe(customerId, ifNoneMatch, p, answer.getStatusCode().value());
        }
        return answer;
    }

    /**
     * The current version next to the one the tenant's proxy runs, learned from the proxy's own
     * polls (Phase 9e; see {@link ProxyPolicySync} and {@link PolicyStatusService.State}).
     */
    @GetMapping("/{customerId}/status")
    public ResponseEntity<PolicyStatusService.PolicyStatusView> status(@PathVariable String customerId) {
        if (!customerRepo.existsById(customerId)) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(statusService.status(customerId));
    }

    static final SortAllowList VERSION_SORT = new SortAllowList(
            Map.of("version", "version", "createdAt", "createdAt"),
            Sort.by(Sort.Order.desc("version"), Sort.Order.desc("id")),
            "id");

    /** History, paged ({@code ?page&size&sort}, default newest version first). */
    @GetMapping("/{customerId}/versions")
    public ResponseEntity<PagedModel<PolicyVersionView>> versions(@PathVariable String customerId, @ParameterObject Pageable pageable) {
        if (!customerRepo.existsById(customerId)) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(new PagedModel<>(versionRepo
                .findByCustomerId(customerId, VERSION_SORT.apply(pageable))
                .map(PolicyVersionView::from)));
    }

    /** One version's full body, served with the {@code Content-Type} it was written with. */
    @GetMapping("/{customerId}/versions/{version}")
    public ResponseEntity<String> version(@PathVariable String customerId, @PathVariable long version) {
        if (!customerRepo.existsById(customerId)) {
            return ResponseEntity.notFound().build();
        }
        return versionRepo.findFirstByCustomerIdAndVersionOrderByIdDesc(customerId, version)
                .map(v -> ResponseEntity.ok()
                        .eTag("\"" + v.getEtag() + "\"")
                        .header("X-Policy-Version", Long.toString(v.getVersion()))
                        .contentType(MediaType.parseMediaType(v.getContentType()))
                        .body(v.getBody()))
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    @PutMapping("/{customerId}")
    public ResponseEntity<?> upsert(@PathVariable String customerId,
                                    @io.swagger.v3.oas.annotations.parameters.RequestBody(required = true,
                                            content = {@Content(mediaType = "application/yaml", schema = @Schema(ref = PolicySchema.REF)),
                                                    @Content(mediaType = "application/json", schema = @Schema(ref = PolicySchema.REF))})
                                    @RequestBody(required = false) String body,
                                    @RequestHeader(value = HttpHeaders.IF_MATCH, required = false) String ifMatch,
                                    @RequestHeader(value = HttpHeaders.IF_NONE_MATCH, required = false) String ifNoneMatch,
                                    HttpServletRequest request) {
        if (!customerRepo.existsById(customerId)) {
            return ResponseEntity.notFound().build();
        }
        boolean createOnly = PolicyService.isCreateOnly(ifNoneMatch);
        if (preconditionMissing(ifMatch, createOnly)) {
            return preconditionRequired();
        }
        String contentType = contentTypeOf(request);
        PolicyProblem problem = validateRequestBody(customerId, body, contentType);
        if (problem != null) {
            return badRequest(problem);
        }
        return write(customerId, body, contentType, ifMatch, createOnly, null, request);
    }

    /**
     * Dry run of PUT: the same checks, nothing stored. 200 when the proxy would load the
     * policy, otherwise 400 with the same message PUT would give.
     */
    @PostMapping("/{customerId}/validate")
    public ResponseEntity<?> validateOnly(@PathVariable String customerId,
                                          @io.swagger.v3.oas.annotations.parameters.RequestBody(required = true,
                                            content = {@Content(mediaType = "application/yaml", schema = @Schema(ref = PolicySchema.REF)),
                                                    @Content(mediaType = "application/json", schema = @Schema(ref = PolicySchema.REF))})
                                    @RequestBody(required = false) String body,
                                               HttpServletRequest request) {
        if (!customerRepo.existsById(customerId)) {
            return ResponseEntity.notFound().build();
        }
        PolicyProblem problem = validateRequestBody(customerId, body, contentTypeOf(request));
        if (problem != null) {
            return badRequest(problem);
        }
        return ResponseEntity.ok().contentType(MediaType.TEXT_PLAIN).body("OK");
    }

    /**
     * Rollback: writes {@code version}'s body and content type as a new version. The body is
     * validated again first, since it must still load on today's proxy; one that no longer
     * does is refused with 409 and nothing is stored.
     */
    @PostMapping("/{customerId}/versions/{version}/restore")
    public ResponseEntity<?> restore(@PathVariable String customerId,
                                     @PathVariable long version,
                                     @RequestHeader(value = HttpHeaders.IF_MATCH, required = false) String ifMatch,
                                     @RequestHeader(value = HttpHeaders.IF_NONE_MATCH, required = false) String ifNoneMatch,
                                     HttpServletRequest request) {
        if (!customerRepo.existsById(customerId)) {
            return ResponseEntity.notFound().build();
        }
        boolean createOnly = PolicyService.isCreateOnly(ifNoneMatch);
        if (preconditionMissing(ifMatch, createOnly)) {
            return preconditionRequired();
        }
        var old = versionRepo.findFirstByCustomerIdAndVersionOrderByIdDesc(customerId, version);
        if (old.isEmpty()) {
            return ResponseEntity.notFound().build();
        }
        PolicyProblem problem = validate(customerId, old.get().getBody(), old.get().getContentType());
        if (problem != null) {
            return ResponseEntity.status(HttpStatus.CONFLICT).body(new PolicyProblem(
                    "Version " + version + " can no longer be restored. " + problem.detail(),
                    problem.pointer(), problem.line(), problem.column())
                    .toProblemDetail(HttpStatus.CONFLICT, "Version can no longer be restored"));
        }
        return write(customerId, old.get().getBody(), old.get().getContentType(), ifMatch, createOnly, version, request);
    }

    /**
     * Sends a signed sample payload to the current policy's {@code webhook.url} and reports what
     * the receiver answered (see {@link WebhookTester}). Save the policy first: this tests what
     * the proxy will use. 409 when no policy or no webhook URL is stored; 429 when the tenant
     * tested a moment ago.
     */
    @ApiResponse(responseCode = "200", description = "What the receiver answered (never its body)",
            content = @Content(mediaType = "application/json", schema = @Schema(implementation = WebhookTester.Result.class)))
    @PostMapping("/{customerId}/webhook/test")
    public ResponseEntity<?> testWebhook(@PathVariable String customerId) {
        if (!customerRepo.existsById(customerId)) {
            return ResponseEntity.notFound().build();
        }
        var stored = repo.findById(customerId);
        if (stored.isEmpty()) {
            return conflict("No policy is stored; save one with a webhook.url first");
        }
        CustomerPolicy policy;
        try {
            policy = PolicyYamlLoader.parse(stored.get().getBody(), stored.get().getContentType());
        } catch (IOException | RuntimeException e) {
            return conflict("The stored policy no longer loads; save a valid one first");
        }
        if (policy == null || policy.webhook() == null || policy.webhook().url() == null) {
            return conflict("The policy has no webhook.url");
        }
        try {
            return ResponseEntity.ok(webhookTester.test(customerId, policy.webhook().url(), policy.webhook().secret()));
        } catch (WebhookTester.TooSoonException e) {
            ProblemDetail pd = ProblemDetail.forStatusAndDetail(HttpStatus.TOO_MANY_REQUESTS, e.getMessage());
            pd.setTitle("Too many webhook tests");
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .header(HttpHeaders.RETRY_AFTER, Long.toString(Math.max(1, e.retryAfter().toSeconds())))
                    .body(pd);
        }
    }

    /** Body of the relay pre-flight check: the host and port to check; port 0 or omitted means 25. */
    public record RelayCheckRequest(String host, Integer port) {}

    /**
     * Pre-flight check for {@code requirePqcKeyExchange} (see {@link RelayPqcChecker}): does
     * {@code host:port} complete a hybrid post-quantum key exchange over STARTTLS with a verified
     * certificate? Takes the host from the body, so a customer can check an unsaved edit. No mail
     * is sent. 429 when the tenant checked a moment ago.
     */
    @ApiResponse(responseCode = "200", description = "Whether the host is ready for requirePqcKeyExchange, and what it negotiated",
            content = @Content(mediaType = "application/json", schema = @Schema(implementation = RelayPqcChecker.Result.class)))
    @PostMapping(value = "/{customerId}/relay/pqc-check", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> checkRelayPqc(@PathVariable String customerId, @RequestBody RelayCheckRequest body) {
        if (!customerRepo.existsById(customerId)) {
            return ResponseEntity.notFound().build();
        }
        if (body == null || body.host() == null || body.host().isBlank()) {
            ProblemDetail pd = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, "host is required");
            pd.setTitle("Relay can't be checked");
            return ResponseEntity.badRequest().body(pd);
        }
        try {
            // Greet as the tenant's proxy does: some relays refuse an EHLO name like localhost.
            String ehlo = deploymentRepo.findById(customerId).map(TenantDeploymentEntity::getHostname).orElse(null);
            return ResponseEntity.ok(relayPqcChecker.check(customerId, ehlo, body.host(), body.port()));
        } catch (RelayPqcChecker.TooSoonException e) {
            ProblemDetail pd = ProblemDetail.forStatusAndDetail(HttpStatus.TOO_MANY_REQUESTS, e.getMessage());
            pd.setTitle("Too many relay checks");
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .header(HttpHeaders.RETRY_AFTER, Long.toString(Math.max(1, e.retryAfter().toSeconds())))
                    .body(pd);
        }
    }

    private static ResponseEntity<ProblemDetail> conflict(String detail) {
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(HttpStatus.CONFLICT, detail);
        pd.setTitle("Webhook can't be tested");
        return ResponseEntity.status(HttpStatus.CONFLICT).body(pd);
    }

    /** Deletes the current policy. History is kept, so it can be restored later. */
    @DeleteMapping("/{customerId}")
    public ResponseEntity<?> delete(@PathVariable String customerId,
                                    @RequestHeader(value = HttpHeaders.IF_MATCH, required = false) String ifMatch) {
        if (!customerRepo.existsById(customerId)) {
            return ResponseEntity.notFound().build();
        }
        if (preconditionMissing(ifMatch, false)) {
            return preconditionRequired();
        }
        try {
            return policyService.delete(customerId, ifMatch, AuditService.currentActor())
                    ? ResponseEntity.noContent().build()
                    : ResponseEntity.notFound().build();
        } catch (PreconditionFailedException e) {
            return preconditionFailed(e);
        }
    }

    private ResponseEntity<?> write(String customerId, String body, String contentType, String ifMatch,
                                    boolean createOnly, Long restoredFrom, HttpServletRequest request) {
        String actor = AuditService.currentActor();
        Written w;
        try {
            w = policyService.write(customerId, body, contentType, ifMatch, createOnly, actor, restoredFrom);
        } catch (PreconditionFailedException e) {
            return preconditionFailed(e);
        } catch (DataIntegrityViolationException e) {
            // Two first-ever writes for this tenant raced on the primary key; there was no row to lock.
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .contentType(MediaType.TEXT_PLAIN)
                    .body("The policy was written concurrently by another request; GET it and retry");
        }
        return ResponseEntity.ok()
                .eTag("\"" + w.etag() + "\"")
                .header("X-Policy-Version", Long.toString(w.version()))
                .body("OK");
    }

    /** 412 as problem details, with the current {@code ETag} when a policy is stored. */
    private static ResponseEntity<ProblemDetail> preconditionFailed(PreconditionFailedException e) {
        var b = ResponseEntity.status(HttpStatus.PRECONDITION_FAILED);
        String detail;
        if (e.currentEtag() == null) {
            detail = "If-Match does not match: no policy is stored";
        } else {
            b.eTag("\"" + e.currentEtag() + "\"");
            detail = "The policy has changed (If-Match does not match, or If-None-Match: * and a policy exists);"
                    + " GET it again and reapply your change";
        }
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(HttpStatus.PRECONDITION_FAILED, detail);
        pd.setTitle("Precondition failed");
        return b.body(pd);
    }

    /** True when a portal login writes without {@code If-Match} or {@code If-None-Match: *}. */
    private static boolean preconditionMissing(String ifMatch, boolean createOnly) {
        if (ifMatch != null || createOnly) return false;
        ApiPrincipal caller = SecurityConfig.currentPrincipal();
        return caller instanceof ApiPrincipal.CustomerUser || caller instanceof ApiPrincipal.OperatorUser;
    }

    private static ResponseEntity<ProblemDetail> preconditionRequired() {
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(HttpStatus.PRECONDITION_REQUIRED,
                "Send If-Match with the ETag of the policy you edited, or If-None-Match: * to create the first one");
        pd.setTitle("Precondition required");
        return ResponseEntity.status(HttpStatus.PRECONDITION_REQUIRED).body(pd);
    }

    private static ResponseEntity<ProblemDetail> badRequest(PolicyProblem problem) {
        return ResponseEntity.badRequest().body(problem.toProblemDetail(HttpStatus.BAD_REQUEST, "Invalid policy"));
    }

    private static String contentTypeOf(HttpServletRequest request) {
        return request.getContentType() != null ? request.getContentType() : "application/yaml";
    }

    /**
     * Why a policy body would not load on the proxy.
     *
     * @param detail  the whole message, as plain-text clients have always seen it
     * @param pointer JSON Pointer (RFC 6901) to the offending field, {@code ""} for the whole
     *                document; for a block whose own checks failed (say {@code quarantine}) it
     *                names the block, and {@code detail} names the field
     * @param line    1-based source line, or null when unknown
     * @param column  1-based source column, or null when unknown
     */
    public record PolicyProblem(String detail, String pointer, Integer line, Integer column) {

        /** The 400 body: RFC 9457 problem details with one {@code errors} entry. */
        ProblemDetail toProblemDetail(HttpStatus status, String title) {
            ProblemDetail pd = ProblemDetail.forStatusAndDetail(status, detail);
            pd.setTitle(title);
            Map<String, Object> error = new LinkedHashMap<>();
            error.put("pointer", pointer);
            error.put("message", detail);
            if (line != null) error.put("line", line);
            if (column != null) error.put("column", column);
            pd.setProperty("errors", List.of(error));
            return pd;
        }
    }

    /** {@link #validate} plus the empty-body check. */
    private static PolicyProblem validateRequestBody(String customerId, String body, String contentType) {
        if (body == null || body.isBlank()) {
            return new PolicyProblem("Empty policy body", "", null, null);
        }
        return validate(customerId, body, contentType);
    }

    /** @return why the policy is invalid, or null when the proxy would load it */
    static PolicyProblem validate(String customerId, String body, String contentType) {
        CustomerPolicy policy;
        try {
            policy = PolicyYamlLoader.parse(body, contentType);
        } catch (JsonProcessingException e) {
            Integer line = null, column = null;
            String where = "";
            if (e.getLocation() != null && e.getLocation().getLineNr() > 0) {
                line = e.getLocation().getLineNr();
                column = e.getLocation().getColumnNr();
                where = " (line " + line + ", column " + column + ")";
            }
            // getOriginalMessage() drops Jackson's source-snippet suffix; the location stays useful.
            Throwable root = e;
            while (root.getCause() != null && root.getCause() != root) root = root.getCause();
            String detail = root instanceof IllegalArgumentException ? root.getMessage() : e.getOriginalMessage();
            String pointer = e instanceof JsonMappingException m ? pointerOf(m.getPath()) : "";
            return new PolicyProblem("Invalid policy" + where + ": " + detail, pointer, line, column);
        } catch (IOException e) {
            return new PolicyProblem("Invalid policy: " + e.getMessage(), "", null, null);
        }
        if (policy == null) {
            return new PolicyProblem("Invalid policy: empty document", "", null, null);
        }
        if (policy.customerId() == null || policy.customerId().isBlank()) {
            return new PolicyProblem("Invalid policy: customerId is required and must be '" + customerId + "'",
                    "/customerId", null, null);
        }
        if (!policy.customerId().equals(customerId)) {
            return new PolicyProblem("Invalid policy: customerId '" + policy.customerId()
                    + "' does not match the URL customer '" + customerId + "'", "/customerId", null, null);
        }
        return null;
    }

    /** {@code [rules, 0, action]} as {@code /rules/0/action}. */
    static String pointerOf(List<JsonMappingException.Reference> path) {
        StringBuilder sb = new StringBuilder();
        for (JsonMappingException.Reference r : path) {
            sb.append('/');
            if (r.getFieldName() != null) {
                sb.append(r.getFieldName().replace("~", "~0").replace("/", "~1"));
            } else if (r.getIndex() >= 0) {
                sb.append(r.getIndex());
            }
        }
        return sb.toString();
    }
}
