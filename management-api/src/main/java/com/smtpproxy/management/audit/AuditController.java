package com.smtpproxy.management.audit;

import org.springdoc.core.annotations.ParameterObject;
import com.smtpproxy.management.web.SortAllowList;
import io.swagger.v3.oas.annotations.Operation;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.data.web.PagedModel;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The audit log (Phase 9e), paged with the 9c contract, newest first.
 *
 * <ul>
 *   <li>{@code GET /api/v1/customers/{customerId}/audit}: one tenant's log, for operators and
 *       that tenant's customer users. Entries stay after the customer is deleted.</li>
 *   <li>{@code GET /admin/v1/audit}: every tenant's, operator-only, optionally filtered by
 *       {@code customerId}.</li>
 * </ul>
 *
 * Filters, combined with AND: {@code action} (repeatable, any of), {@code actor}
 * (case-insensitive substring), {@code from} (inclusive) and {@code to} (exclusive) as ISO-8601
 * instants.
 */
@RestController
public class AuditController {

    public record AuditEventView(long id, Instant occurredAt, String customerId, String actor,
                                 AuditAction action, String target, Map<String, Object> details) {
        static AuditEventView from(AuditEventEntity e) {
            return new AuditEventView(e.getId(), e.getOccurredAt(), e.getCustomerId(), e.getActor(),
                    e.getAction(), e.getTarget(), e.getDetails());
        }
    }

    static final SortAllowList SORT = new SortAllowList(
            Map.of("occurredAt", "occurredAt", "action", "action", "actor", "actor", "customerId", "customerId"),
            Sort.by(Sort.Order.desc("occurredAt"), Sort.Order.desc("id")),
            "id");

    private final AuditEventRepository repo;

    public AuditController(AuditEventRepository repo) {
        this.repo = repo;
    }

    @Operation(summary = "A tenant's audit log")
    @GetMapping("/api/v1/customers/{customerId}/audit")
    public PagedModel<AuditEventView> tenantLog(
            @PathVariable String customerId,
            @RequestParam(required = false) List<AuditAction> action,
            @RequestParam(required = false) String actor,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
            @ParameterObject Pageable pageable) {
        return find(customerId, action, actor, from, to, pageable);
    }

    @Operation(summary = "Every tenant's audit log (operators)")
    @GetMapping("/admin/v1/audit")
    public PagedModel<AuditEventView> allTenants(
            @RequestParam(required = false) String customerId,
            @RequestParam(required = false) List<AuditAction> action,
            @RequestParam(required = false) String actor,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) Instant to,
            @ParameterObject Pageable pageable) {
        return find(customerId == null || customerId.isBlank() ? null : customerId.trim(),
                action, actor, from, to, pageable);
    }

    private PagedModel<AuditEventView> find(String customerId, List<AuditAction> actions, String actor,
                                            Instant from, Instant to, Pageable pageable) {
        if (from != null && to != null && !from.isBefore(to)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "'from' must be before 'to'");
        }
        Specification<AuditEventEntity> spec = (root, query, cb) -> {
            List<Predicate> p = new ArrayList<>();
            if (customerId != null) p.add(cb.equal(root.get("customerId"), customerId));
            if (actions != null && !actions.isEmpty()) p.add(root.get("action").in(actions));
            if (actor != null && !actor.isBlank()) {
                p.add(cb.like(cb.lower(root.get("actor")), "%" + escapeLike(actor.trim().toLowerCase(Locale.ROOT)) + "%", '\\'));
            }
            if (from != null) p.add(cb.greaterThanOrEqualTo(root.get("occurredAt"), from));
            if (to != null) p.add(cb.lessThan(root.get("occurredAt"), to));
            return cb.and(p.toArray(Predicate[]::new));
        };
        return new PagedModel<>(repo.findAll(spec, SORT.apply(pageable)).map(AuditEventView::from));
    }

    private static String escapeLike(String s) {
        return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }
}
