package com.smtpproxy.management.ai;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.sql.Date;
import java.time.Clock;
import java.time.LocalDate;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

/**
 * The AI add-on's meter (Phase 10e): each tenant's tier and monthly token budget, set by an
 * operator, and the tokens the ai-gateway reports per calendar month (UTC).
 *
 * <p>Budget tokens are input plus output tokens as the provider reports them; prompt-cache reads
 * are cheap and not counted. A tenant without a budget has no add-on: {@link Status#exhausted()}.
 */
@Service
public class AiUsageService {

    /** Thresholds, highest first, at which the tenant's webhook is told (once each per month). */
    static final List<Integer> ALERT_PERCENTS = List.of(100, 80);

    /**
     * @param month         {@code YYYY-MM}, UTC
     * @param monthlyTokens the budget; null when the tenant has no AI add-on
     */
    public record Status(String customerId, String month, String tier, Long monthlyTokens,
                         long inputTokens, long outputTokens, long requests) {
        public long usedTokens() {
            return inputTokens + outputTokens;
        }

        /** No add-on, or this month's budget is used up. */
        public boolean exhausted() {
            return monthlyTokens == null || usedTokens() >= monthlyTokens;
        }

        /** Whole percent of the budget used, or null without a budget. */
        public Integer percentUsed() {
            if (monthlyTokens == null) return null;
            if (monthlyTokens == 0) return 100;
            return (int) Math.min(100L * usedTokens() / monthlyTokens, 999);
        }
    }

    /** A threshold crossed by a report: the webhook to send. */
    public record Crossing(int percent, Status status) {}

    private record Plan(String tier, Long monthlyTokens) {}

    private final JdbcTemplate jdbc;
    private final Clock clock;

    @Autowired
    public AiUsageService(JdbcTemplate jdbc) {
        this(jdbc, Clock.systemUTC());
    }

    AiUsageService(JdbcTemplate jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.clock = clock;
    }

    /** @return empty when the customer doesn't exist */
    public Optional<Status> status(String customerId) {
        Optional<Plan> plan = plan(customerId);
        if (plan.isEmpty()) return Optional.empty();
        LocalDate month = month();
        List<long[]> rows = jdbc.query("""
                SELECT input_tokens, output_tokens, requests FROM public.ai_usage
                WHERE customer_id = ? AND month = ?""",
                (rs, i) -> new long[] {rs.getLong(1), rs.getLong(2), rs.getLong(3)},
                customerId, Date.valueOf(month));
        long[] u = rows.isEmpty() ? new long[3] : rows.getFirst();
        return Optional.of(status(customerId, month, plan.get(), u));
    }

    /**
     * Adds one call's tokens to this month's total.
     *
     * @return the new status, and the threshold this call crossed (if any, the highest), or empty
     *         when the customer doesn't exist
     */
    public Optional<Recorded> record(String customerId, long inputTokens, long outputTokens) {
        Optional<Plan> plan = plan(customerId);
        if (plan.isEmpty()) return Optional.empty();
        LocalDate month = month();
        long[] u = jdbc.queryForObject("""
                INSERT INTO public.ai_usage AS u (customer_id, month, input_tokens, output_tokens, requests)
                VALUES (?, ?, ?, ?, 1)
                ON CONFLICT (customer_id, month) DO UPDATE SET
                    input_tokens  = u.input_tokens + EXCLUDED.input_tokens,
                    output_tokens = u.output_tokens + EXCLUDED.output_tokens,
                    requests      = u.requests + 1,
                    updated_at    = now()
                RETURNING input_tokens, output_tokens, requests""",
                (rs, i) -> new long[] {rs.getLong(1), rs.getLong(2), rs.getLong(3)},
                customerId, Date.valueOf(month), inputTokens, outputTokens);
        Status status = status(customerId, month, plan.get(), u);
        Integer pct = status.percentUsed();
        if (pct != null) {
            for (int threshold : ALERT_PERCENTS) {
                if (pct < threshold) continue;
                // Atomic: of several concurrent reports, only one moves the mark and sends.
                int moved = jdbc.update("""
                        UPDATE public.ai_usage SET alerted_percent = ?
                        WHERE customer_id = ? AND month = ? AND alerted_percent < ?""",
                        threshold, customerId, Date.valueOf(month), threshold);
                return Optional.of(new Recorded(status, moved == 1 ? new Crossing(threshold, status) : null));
            }
        }
        return Optional.of(new Recorded(status, null));
    }

    public record Recorded(Status status, Crossing crossing) {}

    /**
     * Sets the tenant's add-on. Raising the budget mid-month re-arms the alerts above the new
     * level; a null budget removes the add-on.
     *
     * @return false when the customer doesn't exist
     */
    public boolean setPlan(String customerId, String tier, Long monthlyTokens) {
        int n = jdbc.update("UPDATE public.customers SET ai_tier = ?, ai_monthly_tokens = ?, updated_at = now() "
                + "WHERE customer_id = ?", tier, monthlyTokens, customerId);
        if (n == 0) return false;
        status(customerId).ifPresent(s -> {
            Integer pct = s.percentUsed();
            int keep = 0;
            if (pct != null) {
                for (int t : ALERT_PERCENTS) {
                    if (pct >= t) { keep = t; break; }
                }
            }
            jdbc.update("UPDATE public.ai_usage SET alerted_percent = LEAST(alerted_percent, ?) "
                    + "WHERE customer_id = ? AND month = ?", keep, customerId, Date.valueOf(month()));
        });
        return true;
    }

    private Optional<Plan> plan(String customerId) {
        try {
            return Optional.of(jdbc.queryForObject(
                    "SELECT ai_tier, ai_monthly_tokens FROM public.customers WHERE customer_id = ?",
                    (rs, i) -> new Plan(rs.getString(1), (Long) rs.getObject(2, Long.class)), customerId));
        } catch (EmptyResultDataAccessException e) {
            return Optional.empty();
        }
    }

    private LocalDate month() {
        return YearMonth.now(clock.withZone(ZoneOffset.UTC)).atDay(1);
    }

    private static Status status(String customerId, LocalDate month, Plan plan, long[] u) {
        return new Status(customerId, YearMonth.from(month).toString(), plan.tier(), plan.monthlyTokens(),
                u[0], u[1], u[2]);
    }
}
