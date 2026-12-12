package com.smtpproxy.management.ai;

import com.smtpproxy.common.tenant.TenantIds;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Sender-relationship history for the BEC checks (#96), in each tenant's own schema.
 *
 * <p>The tenant's proxy asks before its AI call ({@link #lookup}) and reports mail it delivered
 * without an AI finding ({@link #record}). Rows not seen for {@code retention-days} are purged
 * daily. For the first {@code warmup-days} after recording starts the history is "learning": the
 * proxy then only reports what has been seen, not what hasn't.
 */
@Service
public class SenderHistoryService {

    private static final Logger log = LoggerFactory.getLogger(SenderHistoryService.class);

    public record Lookup(String sender, List<String> recipients, String senderDomain, String replyToDomain,
                         String vendor, List<String> payment) {}

    public record Observation(List<String> external, List<String> internal, List<String> domains,
                              String vendor, List<String> payment) {}

    /**
     * @param contactKnown       the sender has exchanged delivered mail with at least one recipient
     * @param senderDomainKnown  null when no domain was asked about
     * @param vendorPayment      {@code KNOWN} (every fingerprint seen from this vendor before),
     *                           {@code CHANGED} (one is new, and the vendor has others on record), or
     *                           null (no vendor, no payment details, or nothing on record yet)
     */
    public record Answer(boolean learning, boolean contactKnown, Boolean senderDomainKnown,
                         Boolean replyToDomainKnown, String vendorPayment) {}

    public record Summary(Instant startedAt, boolean learning, long contacts, long domains, long vendorPaymentDetails,
                          int warmupDays, int retentionDays) {}

    private final JdbcTemplate jdbc;
    private final Clock clock;
    private final int warmupDays;
    private final int retentionDays;
    private final long purgeIntervalHours;
    private ScheduledExecutorService purger;

    @Autowired
    public SenderHistoryService(JdbcTemplate jdbc,
                                @Value("${management.sender-history.warmup-days:14}") int warmupDays,
                                @Value("${management.sender-history.retention-days:400}") int retentionDays,
                                @Value("${management.sender-history.purge-interval-hours:24}") long purgeIntervalHours) {
        this(jdbc, Clock.systemUTC(), warmupDays, retentionDays, purgeIntervalHours);
    }

    SenderHistoryService(JdbcTemplate jdbc, Clock clock, int warmupDays, int retentionDays, long purgeIntervalHours) {
        if (warmupDays < 0 || retentionDays < 1) {
            throw new IllegalArgumentException("sender-history warmup-days must be >= 0 and retention-days >= 1");
        }
        this.jdbc = jdbc;
        this.clock = clock;
        this.warmupDays = warmupDays;
        this.retentionDays = retentionDays;
        this.purgeIntervalHours = purgeIntervalHours;
    }

    @PostConstruct
    void startPurger() {
        if (purgeIntervalHours <= 0) return;
        purger = Executors.newSingleThreadScheduledExecutor(Thread.ofVirtual().name("sender-history-purge").factory());
        purger.scheduleWithFixedDelay(this::purgeAllSafe, 1, purgeIntervalHours * 60, TimeUnit.MINUTES);
    }

    @PreDestroy
    void stopPurger() {
        if (purger != null) purger.shutdownNow();
    }

    private static String t(String customerId, String table) {
        return "\"" + TenantIds.schemaName(customerId) + "\"." + table;
    }

    /** @return empty when the tenant has no schema */
    public Optional<Answer> lookup(String customerId, Lookup q) {
        try {
            boolean learning = learning(customerId);
            boolean contactKnown = !q.recipients().isEmpty() && Boolean.TRUE.equals(jdbc.queryForObject(
                    "SELECT EXISTS (SELECT 1 FROM " + t(customerId, "sender_contacts")
                            + " WHERE external_address = ? AND internal_address = ANY (?))",
                    Boolean.class, q.sender(), q.recipients().toArray(String[]::new)));
            Boolean senderDomainKnown = q.senderDomain() == null ? null : domainKnown(customerId, q.senderDomain());
            Boolean replyToKnown = q.replyToDomain() == null ? null : domainKnown(customerId, q.replyToDomain());
            String vendorPayment = null;
            if (q.vendor() != null && !q.payment().isEmpty()) {
                Set<String> known = new HashSet<>(jdbc.queryForList(
                        "SELECT fingerprint FROM " + t(customerId, "vendor_payment_details") + " WHERE vendor_domain = ?",
                        String.class, q.vendor()));
                if (!known.isEmpty()) vendorPayment = known.containsAll(q.payment()) ? "KNOWN" : "CHANGED";
            }
            return Optional.of(new Answer(learning, contactKnown, senderDomainKnown, replyToKnown, vendorPayment));
        } catch (DataAccessException e) {
            return missingSchema(customerId, e);
        }
    }

    private boolean domainKnown(String customerId, String domain) {
        return Boolean.TRUE.equals(jdbc.queryForObject(
                "SELECT EXISTS (SELECT 1 FROM " + t(customerId, "sender_domains") + " WHERE domain = ?)",
                Boolean.class, domain));
    }

    private boolean learning(String customerId) {
        List<Timestamp> started = jdbc.queryForList(
                "SELECT started_at FROM " + t(customerId, "sender_history_meta") + " WHERE id = 1", Timestamp.class);
        return started.isEmpty()
                || started.getFirst().toInstant().isAfter(clock.instant().minus(Duration.ofDays(warmupDays)));
    }

    /** @return false when the tenant has no schema */
    @Transactional
    public boolean record(String customerId, Observation o) {
        try {
            Timestamp now = Timestamp.from(clock.instant());
            jdbc.update("INSERT INTO " + t(customerId, "sender_history_meta")
                    + " (id, started_at) VALUES (1, ?) ON CONFLICT (id) DO NOTHING", now);
            for (String ext : o.external()) {
                for (String in : o.internal()) {
                    jdbc.update("INSERT INTO " + t(customerId, "sender_contacts")
                            + " (external_address, internal_address, first_seen, last_seen) VALUES (?, ?, ?, ?)"
                            + " ON CONFLICT (external_address, internal_address)"
                            + " DO UPDATE SET last_seen = EXCLUDED.last_seen, messages = sender_contacts.messages + 1",
                            ext, in, now, now);
                }
            }
            for (String d : o.domains()) {
                jdbc.update("INSERT INTO " + t(customerId, "sender_domains")
                        + " (domain, first_seen, last_seen) VALUES (?, ?, ?)"
                        + " ON CONFLICT (domain) DO UPDATE SET last_seen = EXCLUDED.last_seen,"
                        + " messages = sender_domains.messages + 1", d, now, now);
            }
            if (o.vendor() != null) {
                for (String f : o.payment()) {
                    jdbc.update("INSERT INTO " + t(customerId, "vendor_payment_details")
                            + " (vendor_domain, fingerprint, first_seen, last_seen) VALUES (?, ?, ?, ?)"
                            + " ON CONFLICT (vendor_domain, fingerprint) DO UPDATE SET last_seen = EXCLUDED.last_seen,"
                            + " messages = vendor_payment_details.messages + 1", o.vendor(), f, now, now);
                }
            }
            return true;
        } catch (DataAccessException e) {
            return missingSchema(customerId, e).isPresent();
        }
    }

    public Optional<Summary> summary(String customerId) {
        try {
            List<Timestamp> started = jdbc.queryForList(
                    "SELECT started_at FROM " + t(customerId, "sender_history_meta") + " WHERE id = 1", Timestamp.class);
            return Optional.of(new Summary(started.isEmpty() ? null : started.getFirst().toInstant(),
                    learning(customerId), count(customerId, "sender_contacts"), count(customerId, "sender_domains"),
                    count(customerId, "vendor_payment_details"), warmupDays, retentionDays));
        } catch (DataAccessException e) {
            return missingSchema(customerId, e);
        }
    }

    private long count(String customerId, String table) {
        Long n = jdbc.queryForObject("SELECT count(*) FROM " + t(customerId, table), Long.class);
        return n == null ? 0 : n;
    }

    /** Erases the tenant's history; recording (and warm-up) starts again with the next delivered message. */
    @Transactional
    public boolean clear(String customerId) {
        try {
            for (String table : List.of("sender_contacts", "sender_domains", "vendor_payment_details",
                    "sender_history_meta")) {
                jdbc.update("DELETE FROM " + t(customerId, table));
            }
            return true;
        } catch (DataAccessException e) {
            return missingSchema(customerId, e).isPresent();
        }
    }

    /** Deletes rows not seen for {@code retention-days}, for one tenant. */
    int purge(String customerId) {
        Timestamp cutoff = Timestamp.from(clock.instant().minus(Duration.ofDays(retentionDays)));
        int n = 0;
        for (String table : List.of("sender_contacts", "sender_domains", "vendor_payment_details")) {
            n += jdbc.update("DELETE FROM " + t(customerId, table) + " WHERE last_seen < ?", cutoff);
        }
        return n;
    }

    void purgeAllSafe() {
        List<String> customers;
        try {
            customers = jdbc.queryForList("SELECT customer_id FROM public.customers", String.class);
        } catch (DataAccessException e) {
            log.warn("sender history purge: could not list customers: {}", e.getMessage());
            return;
        }
        for (String c : customers) {
            try {
                int n = purge(c);
                if (n > 0) log.info("sender history purge customer={} removed={} (older than {} days)", c, n, retentionDays);
            } catch (RuntimeException e) {
                log.debug("sender history purge skipped customer={}: {}", c, e.getMessage());
            }
        }
    }

    /** A missing schema or table means an unknown (or not yet migrated) tenant: empty. Anything else is rethrown. */
    private static <T> Optional<T> missingSchema(String customerId, DataAccessException e) {
        String state = e.getMostSpecificCause() instanceof java.sql.SQLException sql ? sql.getSQLState() : null;
        if ("42P01".equals(state) || "3F000".equals(state)) {
            log.debug("sender history: no tables for customer={}", customerId);
            return Optional.empty();
        }
        throw e;
    }
}
