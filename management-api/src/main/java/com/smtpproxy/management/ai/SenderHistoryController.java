package com.smtpproxy.management.ai;

import com.smtpproxy.management.audit.AuditAction;
import com.smtpproxy.management.audit.AuditService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Sender-relationship history for the BEC checks (#96).
 * <ul>
 *   <li>{@code POST …/sender-history/lookup}: the tenant's proxy asks about an inbound message
 *       before its AI call (tenant key only);</li>
 *   <li>{@code POST …/sender-history/observations}: the proxy reports a message it delivered
 *       without an AI finding (tenant key only);</li>
 *   <li>{@code GET …/sender-history}: counts and warm-up state; {@code DELETE}: erase it all
 *       (operator or the tenant's portal users, audited).</li>
 * </ul>
 * Addresses travel in the body, never in a URL, so they stay out of access logs.
 */
@RestController
@Tag(name = "Sender history")
public class SenderHistoryController {

    static final int MAX_ADDRESSES = 50;
    static final int MAX_FINGERPRINTS = 10;
    private static final Pattern ADDRESS = Pattern.compile("[^\\s@<>\"]{1,64}@[a-z0-9.-]{1,255}");
    private static final Pattern DOMAIN = Pattern.compile("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+");
    private static final Pattern FINGERPRINT = Pattern.compile("(IBAN:[A-Z]{2}|ACCT|ROUTING|SORT):[A-Z0-9]{4}");

    private final SenderHistoryService history;
    private final AuditService audit;

    public SenderHistoryController(SenderHistoryService history, AuditService audit) {
        this.history = history;
        this.audit = audit;
    }

    @Operation(summary = "Ask what the history knows about an inbound message's sender (proxy, tenant key)")
    @PostMapping("/api/v1/customers/{customerId}/sender-history/lookup")
    public ResponseEntity<?> lookup(@PathVariable String customerId, @RequestBody SenderHistoryService.Lookup body) {
        SenderHistoryService.Lookup q;
        try {
            if (body == null) throw new IllegalArgumentException("body is missing");
            q = new SenderHistoryService.Lookup(address(body.sender(), "sender"),
                    addresses(body.recipients(), "recipients"), domain(body.senderDomain(), "senderDomain"),
                    domain(body.replyToDomain(), "replyToDomain"), domain(body.vendor(), "vendor"),
                    fingerprints(body.payment()));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
        return history.lookup(customerId, q)
                .<ResponseEntity<?>>map(a -> ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(a))
                .orElse(ResponseEntity.notFound().build());
    }

    @Operation(summary = "Record a delivered message's correspondents (proxy, tenant key)")
    @PostMapping("/api/v1/customers/{customerId}/sender-history/observations")
    public ResponseEntity<?> observe(@PathVariable String customerId,
                                     @RequestBody SenderHistoryService.Observation body) {
        SenderHistoryService.Observation o;
        try {
            if (body == null) throw new IllegalArgumentException("body is missing");
            List<String> external = addresses(body.external(), "external");
            List<String> internal = addresses(body.internal(), "internal");
            if (external.isEmpty() || internal.isEmpty()) {
                throw new IllegalArgumentException("external and internal must not be empty");
            }
            List<String> domains = new ArrayList<>();
            for (String d : list(body.domains(), "domains", MAX_ADDRESSES)) domains.add(domain(d, "domains"));
            o = new SenderHistoryService.Observation(external, internal, domains, domain(body.vendor(), "vendor"),
                    fingerprints(body.payment()));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        }
        return history.record(customerId, o) ? ResponseEntity.noContent().build() : ResponseEntity.notFound().build();
    }

    @Operation(summary = "Sender history counts and warm-up state")
    @GetMapping("/api/v1/customers/{customerId}/sender-history")
    public ResponseEntity<SenderHistoryService.Summary> summary(@PathVariable String customerId) {
        return history.summary(customerId)
                .map(s -> ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(s))
                .orElse(ResponseEntity.notFound().build());
    }

    @Operation(summary = "Erase the tenant's sender history")
    @DeleteMapping("/api/v1/customers/{customerId}/sender-history")
    public ResponseEntity<Void> clear(@PathVariable String customerId) {
        if (!history.clear(customerId)) return ResponseEntity.notFound().build();
        audit.record(customerId, AuditAction.SENDER_HISTORY_CLEAR, null, Map.of());
        return ResponseEntity.noContent().build();
    }

    // ---- validation ----

    private static List<String> list(List<String> in, String field, int max) {
        if (in == null) return List.of();
        if (in.size() > max) throw new IllegalArgumentException(field + " has more than " + max + " entries");
        return in;
    }

    private static List<String> addresses(List<String> in, String field) {
        List<String> out = new ArrayList<>();
        for (String a : list(in, field, MAX_ADDRESSES)) out.add(address(a, field));
        return out.stream().distinct().toList();
    }

    private static String address(String a, String field) {
        if (a == null) throw new IllegalArgumentException(field + " is missing");
        String s = a.strip().toLowerCase(Locale.ROOT);
        if (s.length() > 320 || !ADDRESS.matcher(s).matches()) {
            throw new IllegalArgumentException(field + " must be plain email addresses");
        }
        return s;
    }

    /** Null stays null. */
    private static String domain(String d, String field) {
        if (d == null || d.isBlank()) return null;
        String s = d.strip().toLowerCase(Locale.ROOT);
        if (s.length() > 255 || !DOMAIN.matcher(s).matches()) {
            throw new IllegalArgumentException(field + " must be domain names");
        }
        return s;
    }

    private static List<String> fingerprints(List<String> in) {
        List<String> out = list(in, "payment", MAX_FINGERPRINTS);
        for (String f : out) {
            if (f == null || !FINGERPRINT.matcher(f).matches()) {
                throw new IllegalArgumentException("payment entries must look like IBAN:GB:1234, ACCT:1234, "
                        + "ROUTING:1234 or SORT:1234; full numbers are never accepted");
            }
        }
        return out.stream().distinct().toList();
    }
}
