package com.smtpproxy.quarantine.api;

import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.relay.SmtpRelayClient;
import com.smtpproxy.quarantine.release.ReleaseRelayResolver;
import com.smtpproxy.quarantine.store.QuarantineMessageEntity;
import com.smtpproxy.quarantine.store.QuarantineMessageEntity.Status;
import com.smtpproxy.quarantine.store.QuarantineMessageRepository;
import com.smtpproxy.quarantine.store.S3MessageStorage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PagedModel;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import software.amazon.awssdk.services.s3.model.NoSuchKeyException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutionException;

/**
 * Quarantine REST API: ingest, list, view (metadata and headers), release, and delete
 * per-customer messages.
 *
 * <p>Release re-injects the raw bytes via {@link SmtpRelayClient} to the upstream the
 * tenant's policy names for the message's direction ({@link ReleaseRelayResolver}), with
 * {@code quarantine.relay.*} as the fallback.
 *
 * <p>The list follows the Phase 9c paging contract: {@code ?page=0&size=25&sort=field,dir} plus
 * filters, answering {@code {"content": [...], "page": {size, number, totalElements, totalPages}}}.
 * Size is capped at 100; an unknown sort field is a 400.
 */
@RestController
@RequestMapping("/api/v1/quarantine")
public class QuarantineController {

    private static final Logger log = LoggerFactory.getLogger(QuarantineController.class);

    private final QuarantineMessageRepository repo;
    private final S3MessageStorage storage;
    private final ReleaseRelayResolver relays;
    private final Duration defaultRetention;
    private final BulkRateLimiter bulkLimiter;

    public QuarantineController(QuarantineMessageRepository repo,
                                S3MessageStorage storage,
                                ReleaseRelayResolver relays,
                                BulkRateLimiter bulkLimiter,
                                @Value("${quarantine.retention.days:30}") int retentionDays) {
        this.repo = repo;
        this.storage = storage;
        this.relays = relays;
        this.bulkLimiter = bulkLimiter;
        this.defaultRetention = Duration.ofDays(retentionDays);
    }

    @PostMapping("/{customerId}")
    public ResponseEntity<QuarantineMessageView> ingest(@PathVariable String customerId,
                                                        @RequestBody QuarantineIngestRequest request)
            throws ExecutionException, InterruptedException {
        if (request.sender() == null || request.recipients() == null
                || request.recipients().isEmpty() || request.rawMessageBase64() == null) {
            return ResponseEntity.badRequest().build();
        }

        byte[] body = Base64.getDecoder().decode(request.rawMessageBase64());
        UUID id = UUID.randomUUID();
        String storageKey = storage.store(customerId, id.toString(), body).get();

        Duration retention = request.retentionSeconds() != null && request.retentionSeconds() > 0
                ? Duration.ofSeconds(request.retentionSeconds())
                : defaultRetention;
        Instant now = Instant.now();

        QuarantineMessageEntity entity = new QuarantineMessageEntity();
        entity.setId(id);
        entity.setCustomerId(customerId);
        entity.setSender(request.sender());
        entity.setRecipients(String.join(",", request.recipients()));
        // The proxy doesn't send a subject; read it from the stored message for the list and search.
        String subject = request.subject() != null && !request.subject().isBlank()
                ? request.subject() : MessageHeaders.firstValue(body, "Subject");
        entity.setSubject(truncate(subject, 998));
        entity.setSizeBytes(request.sizeBytes() > 0 ? request.sizeBytes() : body.length);
        entity.setScanResultsJson(request.scanResultsJson() != null ? request.scanResultsJson() : "[]");
        entity.setMatchedRule(request.matchedRule());
        entity.setDirection(request.direction());
        entity.setTlsProtocol(truncate(request.tlsProtocol(), 16));
        entity.setTlsCipherSuite(truncate(request.tlsCipherSuite(), 64));
        entity.setTlsNamedGroup(truncate(request.tlsNamedGroup(), 32));
        entity.setStatus(Status.HELD);
        entity.setStorageKey(storageKey);
        entity.setReceivedAt(now);
        entity.setExpiresAt(now.plus(retention));
        repo.save(entity);

        log.info("[{}] Quarantined message id={} rule={} bytes={}",
                customerId, id, request.matchedRule(), body.length);
        return ResponseEntity.status(201).body(QuarantineMessageView.from(entity));
    }

    /** Sortable fields; the default is newest first. */
    static final SortAllowList SORT = new SortAllowList(
            Map.of("receivedAt", "receivedAt", "expiresAt", "expiresAt", "sender", "sender",
                    "sizeBytes", "sizeBytes", "matchedRule", "matchedRule"),
            Sort.by(Sort.Order.desc("receivedAt"), Sort.Order.desc("id")),
            "id");

    /** Most ids one bulk release or delete may name. */
    static final int MAX_BULK_IDS = 100;

    @GetMapping("/{customerId}")
    public PagedModel<QuarantineMessageView> list(
            @PathVariable String customerId,
            @RequestParam(defaultValue = "HELD") Status status,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
            @RequestParam(required = false) String sender,
            @RequestParam(required = false) String recipient,
            @RequestParam(required = false) String rule,
            @RequestParam(required = false) MailDirection direction,
            @RequestParam(required = false) String q,
            Pageable pageable) {
        var filter = new QuarantineFilter(status, from, to, sender, recipient, rule, direction, q);
        return new PagedModel<>(repo.findAll(filter.toSpecification(customerId), SORT.apply(pageable))
                .map(QuarantineMessageView::from));
    }

    @GetMapping("/{customerId}/{id}")
    public ResponseEntity<QuarantineMessageView> get(@PathVariable String customerId,
                                                     @PathVariable UUID id) {
        return repo.findById(id)
                .filter(m -> m.getCustomerId().equals(customerId))
                .map(m -> ResponseEntity.ok(QuarantineMessageView.from(m)))
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    /** The header section of a message (never its body), for the portal's header view (Phase 9d). */
    public record HeadersView(UUID id, List<MessageHeaders.Field> headers, boolean truncated) {}

    @GetMapping("/{customerId}/{id}/headers")
    public ResponseEntity<HeadersView> headers(@PathVariable String customerId, @PathVariable UUID id)
            throws InterruptedException {
        QuarantineMessageEntity entity = repo.findById(id)
                .filter(m -> m.getCustomerId().equals(customerId))
                .orElse(null);
        if (entity == null) return ResponseEntity.notFound().build();
        if (entity.getStatus() == Status.DELETED) {
            // The stored copy is gone (deleted or expired).
            throw new ResponseStatusException(HttpStatus.GONE, "message is DELETED");
        }
        byte[] prefix;
        try {
            prefix = storage.fetchPrefix(entity.getStorageKey(), MessageHeaders.MAX_HEADER_BYTES).get();
        } catch (ExecutionException e) {
            if (causedBy(e, NoSuchKeyException.class)) {
                throw new ResponseStatusException(HttpStatus.GONE, "the stored message no longer exists");
            }
            log.error("[{}] Reading headers failed id={}: {}", customerId, id, e.getMessage(), e);
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "storage error");
        }
        var parsed = MessageHeaders.parse(prefix, prefix.length < MessageHeaders.MAX_HEADER_BYTES);
        return ResponseEntity.ok(new HeadersView(id, parsed.headers(), parsed.truncated()));
    }

    @PostMapping("/{customerId}/{id}/release")
    public ResponseEntity<QuarantineMessageView> release(@PathVariable String customerId,
                                                         @PathVariable UUID id)
            throws ExecutionException, InterruptedException {
        Outcome o = releaseOne(customerId, id);
        return o.status() == 200 ? ResponseEntity.ok(o.view()) : ResponseEntity.status(o.status()).build();
    }

    @DeleteMapping("/{customerId}/{id}")
    public ResponseEntity<Void> delete(@PathVariable String customerId, @PathVariable UUID id)
            throws ExecutionException, InterruptedException {
        Outcome o = deleteOne(customerId, id);
        return o.status() == 200 ? ResponseEntity.noContent().build() : ResponseEntity.status(o.status()).build();
    }

    /** Body of the bulk endpoints: at most {@value #MAX_BULK_IDS} message ids. */
    public record BulkRequest(List<UUID> ids) {}

    /**
     * What happened to one id. {@code status} is what the single-message endpoint would have
     * answered (200, 404, 409, 502, 503 or 500); {@code result} names it.
     */
    public record BulkItemResult(UUID id, String result, int status, String message) {}

    public record BulkResponse(List<BulkItemResult> results) {}

    /**
     * Releases each id in turn; one failure doesn't stop the rest. Rate-limited per tenant
     * ({@link BulkRateLimiter}): 429 with {@code Retry-After} when the budget is spent.
     */
    @PostMapping("/{customerId}/release")
    public BulkResponse releaseMany(@PathVariable String customerId, @RequestBody BulkRequest request) {
        validate(request);
        bulkLimiter.acquire(customerId);
        return bulk(request, id -> releaseOne(customerId, id), "RELEASED");
    }

    /** Deletes each id in turn; one failure doesn't stop the rest. Rate-limited like release. */
    @PostMapping("/{customerId}/delete")
    public BulkResponse deleteMany(@PathVariable String customerId, @RequestBody BulkRequest request) {
        validate(request);
        bulkLimiter.acquire(customerId);
        return bulk(request, id -> deleteOne(customerId, id), "DELETED");
    }

    @ExceptionHandler(BulkRateLimiter.TooManyBulkCallsException.class)
    ResponseEntity<ProblemDetail> tooManyBulkCalls(BulkRateLimiter.TooManyBulkCallsException e) {
        ProblemDetail pd = ProblemDetail.forStatusAndDetail(HttpStatus.TOO_MANY_REQUESTS, e.getMessage());
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .header(HttpHeaders.RETRY_AFTER,
                        Long.toString(Math.max(1, BulkRateLimiter.ceilSeconds(e.retryAfter()))))
                .body(pd);
    }

    private interface Action {
        Outcome apply(UUID id) throws ExecutionException, InterruptedException;
    }

    private static void validate(BulkRequest request) {
        if (request == null || request.ids() == null || request.ids().isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "ids must name at least one message");
        }
        if (request.ids().size() > MAX_BULK_IDS) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "ids may name at most " + MAX_BULK_IDS + " messages");
        }
        if (request.ids().contains(null)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "ids must not contain null");
        }
    }

    private static BulkResponse bulk(BulkRequest request, Action action, String okResult) {
        List<BulkItemResult> results = new ArrayList<>();
        for (UUID id : new LinkedHashSet<>(request.ids())) {
            Outcome o;
            try {
                o = action.apply(id);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                o = Outcome.failed(500, "interrupted");
            } catch (ExecutionException | RuntimeException e) {
                log.error("Bulk action failed id={}: {}", id, e.getMessage(), e);
                o = Outcome.failed(500, "storage error");
            }
            results.add(new BulkItemResult(id, o.status() == 200 ? okResult : resultName(o.status()),
                    o.status(), o.message()));
        }
        return new BulkResponse(results);
    }

    private static String resultName(int status) {
        return switch (status) {
            case 404 -> "NOT_FOUND";
            case 409 -> "NOT_HELD";
            case 502 -> "RELAY_FAILED";
            case 503 -> "POLICY_UNAVAILABLE";
            default -> "ERROR";
        };
    }

    /** The result of acting on one message: an HTTP-style status, plus the view on success. */
    private record Outcome(int status, QuarantineMessageView view, String message) {
        static Outcome ok(QuarantineMessageEntity e) { return new Outcome(200, QuarantineMessageView.from(e), null); }
        static Outcome failed(int status, String message) { return new Outcome(status, null, message); }
    }

    private Outcome releaseOne(String customerId, UUID id) throws ExecutionException, InterruptedException {
        QuarantineMessageEntity entity = repo.findById(id).orElse(null);
        if (entity == null || !entity.getCustomerId().equals(customerId)) {
            return Outcome.failed(404, "no such message");
        }
        if (entity.getStatus() != Status.HELD) {
            return Outcome.failed(409, "message is " + entity.getStatus());
        }

        MailDirection dir = entity.getDirection() != null
                ? MailDirection.valueOf(entity.getDirection()) : MailDirection.INBOUND;
        SmtpRelayClient relayClient;
        try {
            relayClient = relays.resolve(customerId, dir);
        } catch (IOException e) {
            // Don't guess a host: the message stays HELD and the caller can retry.
            log.error("[{}] Release id={} deferred: tenant policy unavailable: {}", customerId, id, e.getMessage());
            return Outcome.failed(503, "tenant policy unavailable; retry later");
        }

        // Claim the message (HELD → RELEASED in one conditional UPDATE) before relaying, so
        // releases that arrive together deliver it once. A failed relay puts it back to HELD.
        if (repo.transition(id, Status.HELD, Status.RELEASED) == 0) {
            return Outcome.failed(409, "message is no longer HELD");
        }

        Path tempFile;
        try {
            byte[] bytes = storage.fetch(entity.getStorageKey()).get();
            tempFile = Files.createTempFile("quarantine-release-", ".eml");
            Files.write(tempFile, bytes);
        } catch (IOException | ExecutionException e) {
            unclaim(id);
            log.error("[{}] Failed to stage release temp file id={}: {}", customerId, id, e.getMessage());
            return Outcome.failed(500, "could not stage the message");
        } catch (InterruptedException e) {
            unclaim(id);
            throw e;
        }

        try {
            List<String> recipients = parseRecipients(entity.getRecipients());
            EmailEnvelope envelope = new EmailEnvelope(
                    entity.getCustomerId(),
                    dir,
                    entity.getSender(),
                    recipients,
                    id.toString(),
                    entity.getSizeBytes(),
                    Instant.now());

            List<String> releaseHeaders = List.of(
                    "X-SMTP-Proxy-Released: true",
                    "X-SMTP-Proxy-Released-At: " + Instant.now());

            relayClient.relay(envelope, tempFile, releaseHeaders);
        } catch (IOException | RuntimeException e) {
            unclaim(id);
            log.error("[{}] Release relay failed id={}: {}", customerId, id, e.getMessage(), e);
            return Outcome.failed(502, "the upstream relay refused or failed");
        } finally {
            try { Files.deleteIfExists(tempFile); } catch (IOException ignored) {}
        }

        entity.setStatus(Status.RELEASED);   // already stored by the claim
        log.info("[{}] Released message id={} to {} recipients", customerId, id,
                parseRecipients(entity.getRecipients()).size());
        return Outcome.ok(entity);
    }

    /** Undoes a release claim after a failure, so the message can be released again. */
    private void unclaim(UUID id) {
        repo.transition(id, Status.RELEASED, Status.HELD);
    }

    private Outcome deleteOne(String customerId, UUID id) throws ExecutionException, InterruptedException {
        QuarantineMessageEntity entity = repo.findById(id).orElse(null);
        if (entity == null || !entity.getCustomerId().equals(customerId)) {
            return Outcome.failed(404, "no such message");
        }
        storage.delete(entity.getStorageKey()).get();
        entity.setStatus(Status.DELETED);
        repo.save(entity);
        return Outcome.ok(entity);
    }

    private static boolean causedBy(Throwable t, Class<? extends Throwable> type) {
        for (Throwable c = t; c != null; c = c.getCause()) {
            if (type.isInstance(c)) return true;
        }
        return false;
    }

    private static List<String> parseRecipients(String joined) {
        if (joined == null || joined.isBlank()) return List.of();
        return Arrays.stream(joined.split(",")).map(String::trim).filter(s -> !s.isBlank()).toList();
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }

    public record QuarantineMessageView(
            UUID id, String customerId, String sender, String recipients, String subject,
            long sizeBytes, String matchedRule, Status status,
            Instant receivedAt, Instant expiresAt,
            List<AiFindingView> aiFindings
    ) {
        public static QuarantineMessageView from(QuarantineMessageEntity e) {
            return new QuarantineMessageView(
                    e.getId(), e.getCustomerId(), e.getSender(), e.getRecipients(),
                    e.getSubject(), e.getSizeBytes(), e.getMatchedRule(), e.getStatus(),
                    e.getReceivedAt(), e.getExpiresAt(), AiFindingView.fromScanResults(e.getScanResultsJson()));
        }
    }

    /**
     * An AI inspection finding (Phase 10) recorded with the message. The proxy stores its scan
     * results as JSON; the AI ones are the entries with a {@code findings} array. The reason names
     * the requested action and the claimed identity and never quotes the message.
     */
    public record AiFindingView(String category, double confidence, String severity, String reason) {
        private static final com.fasterxml.jackson.databind.ObjectMapper MAPPER =
                new com.fasterxml.jackson.databind.ObjectMapper();

        static List<AiFindingView> fromScanResults(String json) {
            if (json == null || json.isBlank()) return List.of();
            List<AiFindingView> out = new ArrayList<>();
            try {
                for (var result : MAPPER.readTree(json)) {
                    for (var f : result.path("findings")) {
                        out.add(new AiFindingView(f.path("category").asText(), f.path("confidence").asDouble(),
                                f.path("severity").asText(null), f.path("reason").asText(null)));
                    }
                }
            } catch (IOException e) {
                log.warn("Unreadable scan results on a quarantined message: {}", e.getMessage());
            }
            return List.copyOf(out);
        }
    }
}
