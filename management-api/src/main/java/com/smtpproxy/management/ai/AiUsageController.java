package com.smtpproxy.management.ai;

import com.smtpproxy.management.audit.AuditAction;
import com.smtpproxy.management.audit.AuditService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.regex.Pattern;

/**
 * The AI add-on's usage and budget (Phase 10e).
 * <ul>
 *   <li>{@code GET /api/v1/customers/{id}/ai-usage}: this month's usage and budget, for the
 *       portal and for the ai-gateway (with the tenant's key) before it calls a model;</li>
 *   <li>{@code POST} the same path: the ai-gateway adds one call's tokens (tenant key only);</li>
 *   <li>{@code PUT /admin/v1/tenants/{id}/ai-plan}: the operator sets the tier and budget.</li>
 * </ul>
 */
@RestController
@Tag(name = "AI usage")
public class AiUsageController {

    /** One call can't plausibly report more: guards the meter against a bad report. */
    static final long MAX_TOKENS_PER_CALL = 2_000_000;
    private static final Pattern TIER = Pattern.compile("[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}");

    public record UsageReport(long inputTokens, long outputTokens) {}

    public record AiPlan(String tier, Long monthlyTokens) {}

    /** This month's usage. {@code monthlyTokens} null: the tenant has no AI add-on. */
    public record AiUsageView(String customerId, String month, String tier, Long monthlyTokens,
                              long inputTokens, long outputTokens, long usedTokens, long requests,
                              Integer percentUsed, boolean exhausted) {
        static AiUsageView of(AiUsageService.Status s) {
            return new AiUsageView(s.customerId(), s.month(), s.tier(), s.monthlyTokens(), s.inputTokens(),
                    s.outputTokens(), s.usedTokens(), s.requests(), s.percentUsed(), s.exhausted());
        }
    }

    private final AiUsageService usage;
    private final AiBudgetAlerter alerter;
    private final AuditService audit;

    public AiUsageController(AiUsageService usage, AiBudgetAlerter alerter, AuditService audit) {
        this.usage = usage;
        this.alerter = alerter;
        this.audit = audit;
    }

    @Operation(summary = "This month's AI usage and budget")
    @GetMapping("/api/v1/customers/{customerId}/ai-usage")
    public ResponseEntity<AiUsageView> get(@PathVariable String customerId) {
        return usage.status(customerId)
                .map(s -> ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(AiUsageView.of(s)))
                .orElse(ResponseEntity.notFound().build());
    }

    @Operation(summary = "Add one AI call's tokens (ai-gateway, with the tenant's key)")
    @PostMapping("/api/v1/customers/{customerId}/ai-usage")
    public ResponseEntity<?> report(@PathVariable String customerId, @RequestBody UsageReport report) {
        if (report == null || report.inputTokens() < 0 || report.outputTokens() < 0
                || report.inputTokens() > MAX_TOKENS_PER_CALL || report.outputTokens() > MAX_TOKENS_PER_CALL) {
            return ResponseEntity.badRequest().body(Map.of("error",
                    "inputTokens and outputTokens must be 0.." + MAX_TOKENS_PER_CALL));
        }
        var recorded = usage.record(customerId, report.inputTokens(), report.outputTokens());
        if (recorded.isEmpty()) return ResponseEntity.notFound().build();
        if (recorded.get().crossing() != null) alerter.alert(recorded.get().crossing());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(AiUsageView.of(recorded.get().status()));
    }

    @Operation(summary = "Set a tenant's AI add-on tier and monthly token budget (operator)")
    @PutMapping("/admin/v1/tenants/{customerId}/ai-plan")
    public ResponseEntity<?> setPlan(@PathVariable String customerId, @RequestBody AiPlan plan) {
        String tier = plan == null || plan.tier() == null || plan.tier().isBlank() ? null : plan.tier().strip();
        if (tier != null && !TIER.matcher(tier).matches()) {
            return ResponseEntity.badRequest().body(Map.of("error",
                    "tier: up to 40 letters, digits, spaces, '.', '_' or '-'"));
        }
        Long tokens = plan == null ? null : plan.monthlyTokens();
        if (tokens != null && tokens < 0) {
            return ResponseEntity.badRequest().body(Map.of("error", "monthlyTokens must be 0 or more"));
        }
        if (!usage.setPlan(customerId, tier, tokens)) return ResponseEntity.notFound().build();
        audit.record(customerId, AuditAction.AI_PLAN_UPDATE, tier,
                AuditService.details("tier", tier, "monthlyTokens", tokens));
        return ResponseEntity.ok(AiUsageView.of(usage.status(customerId).orElseThrow()));
    }
}
