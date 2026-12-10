package com.smtpproxy.management.policy;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.sql.Timestamp;
import java.sql.Types;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Records which policy each tenant's smtp-proxy is running (Phase 9e), from the proxy's own
 * policy polls, so the portal can show "applied vs. current" without scraping Prometheus.
 *
 * <p>The proxy sends the ETag of its active policy as {@code If-None-Match}, and only sets it
 * after a policy loaded ({@code PolicyRefreshService}), so:
 * <ul>
 *   <li>304: the proxy runs the current policy.</li>
 *   <li>200: the proxy runs the version whose ETag it sent (or none, without the header) and has
 *       just been handed the current one; its next poll confirms it with a 304.</li>
 * </ul>
 * Only tenant-key polls count: portal users and quarantine-service read the policy too.
 *
 * <p>A row is written when what the proxy holds or was handed changes, and otherwise at most once
 * per {@code management.policy-sync.touch-interval}, which keeps {@code lastPolledAt} fresh
 * without a database write on every poll. Failures are logged and never affect the poll.
 * Several replicas of one proxy that hold different versions (mid-rollout) make the row follow
 * whichever polled last.
 */
@Service
public class ProxyPolicySync {

    private static final Logger log = LoggerFactory.getLogger(ProxyPolicySync.class);
    private static final Pattern ETAG = Pattern.compile("^\"([0-9a-f]{64})\"$");

    private record Written(String appliedEtag, Long deliveredVersion, Instant at) {}

    private final JdbcTemplate jdbc;
    private final CustomerPolicyVersionRepository versions;
    private final Duration touchInterval;
    private final ConcurrentHashMap<String, Written> lastWritten = new ConcurrentHashMap<>();

    public ProxyPolicySync(JdbcTemplate jdbc, CustomerPolicyVersionRepository versions,
                           @Value("${management.policy-sync.touch-interval:PT2M}") Duration touchInterval) {
        this.jdbc = jdbc;
        this.versions = versions;
        this.touchInterval = touchInterval;
    }

    /**
     * One proxy poll. Runs in the tenant's context (for the version lookup).
     *
     * @param current the stored policy, or null when none is stored (404)
     * @param status  the status the poll is answered with
     */
    public void observe(String customerId, String ifNoneMatch, CustomerPolicyEntity current, int status) {
        try {
            String held = heldEtag(ifNoneMatch);
            String appliedEtag;
            Long deliveredVersion = null;
            if (status == 304 && current != null) {
                appliedEtag = current.getEtag();
            } else {
                appliedEtag = held;
                if (status == 200 && current != null) deliveredVersion = current.getVersion();
            }
            Instant now = Instant.now();
            Written last = lastWritten.get(customerId);
            if (last != null && Objects.equals(last.appliedEtag(), appliedEtag)
                    && (deliveredVersion == null || deliveredVersion.equals(last.deliveredVersion()))
                    && last.at().plus(touchInterval).isAfter(now)) {
                return;
            }
            Long appliedVersion = appliedEtag == null ? null
                    : current != null && appliedEtag.equals(current.getEtag()) ? Long.valueOf(current.getVersion())
                    : versions.findFirstByCustomerIdAndEtagOrderByVersionDesc(customerId, appliedEtag)
                            .map(CustomerPolicyVersionEntity::getVersion).orElse(null);
            upsert(customerId, appliedEtag, appliedVersion, deliveredVersion, now);
            lastWritten.put(customerId, new Written(appliedEtag,
                    deliveredVersion != null ? deliveredVersion : last != null ? last.deliveredVersion() : null, now));
        } catch (RuntimeException e) {
            log.warn("[{}] could not record the proxy's policy poll: {}", customerId, e.getMessage());
        }
    }

    /** Drops what was recorded for a tenant whose storage is being removed. */
    public void forget(String customerId) {
        lastWritten.remove(customerId);
        jdbc.update("DELETE FROM public.proxy_policy_sync WHERE customer_id = ?", customerId);
    }

    /** The unquoted ETag from a single strong {@code If-None-Match} tag in our format, else null. */
    static String heldEtag(String ifNoneMatch) {
        if (ifNoneMatch == null) return null;
        var m = ETAG.matcher(ifNoneMatch.trim());
        return m.matches() ? m.group(1) : null;
    }

    private void upsert(String customerId, String appliedEtag, Long appliedVersion, Long deliveredVersion,
                        Instant now) {
        Timestamp ts = Timestamp.from(now);
        jdbc.update("""
                INSERT INTO public.proxy_policy_sync
                       (customer_id, applied_etag, applied_version, delivered_version, delivered_at, last_poll_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (customer_id) DO UPDATE SET
                       applied_etag      = EXCLUDED.applied_etag,
                       applied_version   = EXCLUDED.applied_version,
                       delivered_version = COALESCE(EXCLUDED.delivered_version, proxy_policy_sync.delivered_version),
                       delivered_at      = CASE
                           WHEN EXCLUDED.delivered_version IS NULL THEN proxy_policy_sync.delivered_at
                           WHEN EXCLUDED.delivered_version IS DISTINCT FROM proxy_policy_sync.delivered_version
                               THEN EXCLUDED.delivered_at
                           ELSE proxy_policy_sync.delivered_at END,
                       last_poll_at      = EXCLUDED.last_poll_at
                """,
                ps -> {
                    ps.setString(1, customerId);
                    ps.setString(2, appliedEtag);
                    if (appliedVersion == null) ps.setNull(3, Types.BIGINT); else ps.setLong(3, appliedVersion);
                    if (deliveredVersion == null) ps.setNull(4, Types.BIGINT); else ps.setLong(4, deliveredVersion);
                    if (deliveredVersion == null) ps.setNull(5, Types.TIMESTAMP); else ps.setTimestamp(5, ts);
                    ps.setTimestamp(6, ts);
                });
    }
}
