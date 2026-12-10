package com.smtpproxy.quarantine.api;

import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.quarantine.store.QuarantineMessageEntity;
import com.smtpproxy.quarantine.store.QuarantineMessageEntity.Status;
import jakarta.persistence.criteria.CriteriaBuilder;
import jakarta.persistence.criteria.Expression;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.jpa.domain.Specification;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * List filters for {@code GET /api/v1/quarantine/{customerId}}, combined with AND.
 *
 * @param status    exact; the controller defaults it to {@code HELD}
 * @param from      {@code receivedAt >= from}
 * @param to        {@code receivedAt < to}
 * @param sender    case-insensitive substring of the envelope sender
 * @param recipient case-insensitive substring of any recipient
 * @param rule      exact matched rule name
 * @param direction {@code INBOUND} (which includes rows stored before direction was recorded,
 *                  as release treats them), {@code OUTBOUND}, or {@code ANY}/null for both
 * @param q         case-insensitive substring of the subject
 */
public record QuarantineFilter(Status status, Instant from, Instant to, String sender, String recipient,
                               String rule, MailDirection direction, String q) {

    Specification<QuarantineMessageEntity> toSpecification(String customerId) {
        return (root, query, cb) -> {
            List<Predicate> p = new ArrayList<>();
            p.add(cb.equal(root.get("customerId"), customerId));
            if (status != null) p.add(cb.equal(root.get("status"), status));
            if (from != null) p.add(cb.greaterThanOrEqualTo(root.get("receivedAt"), from));
            if (to != null) p.add(cb.lessThan(root.get("receivedAt"), to));
            if (hasText(sender)) p.add(contains(cb, root.get("sender"), sender));
            if (hasText(recipient)) p.add(contains(cb, root.get("recipients"), recipient));
            if (hasText(rule)) p.add(cb.equal(root.get("matchedRule"), rule.trim()));
            if (direction == MailDirection.INBOUND) {
                p.add(cb.or(cb.equal(root.get("direction"), MailDirection.INBOUND.name()),
                        cb.isNull(root.get("direction"))));
            } else if (direction == MailDirection.OUTBOUND) {
                p.add(cb.equal(root.get("direction"), MailDirection.OUTBOUND.name()));
            }
            if (hasText(q)) p.add(contains(cb, root.get("subject"), q));
            return cb.and(p.toArray(Predicate[]::new));
        };
    }

    private static Predicate contains(CriteriaBuilder cb, Expression<String> field, String text) {
        return cb.like(cb.lower(field), "%" + escapeLike(text.trim().toLowerCase(Locale.ROOT)) + "%", '\\');
    }

    /** Makes {@code %}, {@code _} and the escape character itself match literally. */
    static String escapeLike(String s) {
        return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    private static boolean hasText(String s) {
        return s != null && !s.isBlank();
    }
}
