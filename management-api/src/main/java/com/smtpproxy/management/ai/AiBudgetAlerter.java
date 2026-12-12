package com.smtpproxy.management.ai;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.management.policy.CustomerPolicyRepository;
import com.smtpproxy.management.policy.WebhookTester;
import com.smtpproxy.policy.PolicyYamlLoader;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Tells a tenant's policy webhook when its AI usage crosses 80% and 100% of the month's budget
 * (Phase 10e). The payload is signed like every other webhook. Best-effort: no webhook in the
 * policy, a refused URL or a failed send is only logged, and the threshold is not retried.
 */
@Service
public class AiBudgetAlerter {

    private static final Logger log = LoggerFactory.getLogger(AiBudgetAlerter.class);
    private static final ObjectMapper JSON = new ObjectMapper();

    private final CustomerPolicyRepository policies;
    private final WebhookTester webhooks;

    public AiBudgetAlerter(CustomerPolicyRepository policies, WebhookTester webhooks) {
        this.policies = policies;
        this.webhooks = webhooks;
    }

    /** Must run in the tenant's context (reads its policy); sends on a virtual thread. */
    public void alert(AiUsageService.Crossing crossing) {
        AiUsageService.Status s = crossing.status();
        CustomerPolicy.WebhookConfig hook;
        try {
            var stored = policies.findById(s.customerId());
            CustomerPolicy policy = stored.isEmpty() ? null
                    : PolicyYamlLoader.parse(stored.get().getBody(), stored.get().getContentType());
            hook = policy != null ? policy.webhook() : null;
        } catch (Exception e) {
            log.warn("[{}] AI budget at {}%: the policy doesn't load, no webhook sent", s.customerId(),
                    crossing.percent());
            return;
        }
        log.info("[{}] AI budget at {}% ({} of {} tokens, {})", s.customerId(), crossing.percent(),
                s.usedTokens(), s.monthlyTokens(), s.month());
        if (hook == null || hook.url() == null) return;
        String body = payload(crossing);
        Thread.ofVirtual().name("ai-budget-webhook").start(() -> {
            WebhookTester.Result r = webhooks.deliver(s.customerId(), hook.url(), hook.secret(), body);
            if (!r.delivered()) {
                log.warn("[{}] AI budget webhook not delivered: {}", s.customerId(), r.error());
            }
        });
    }

    static String payload(AiUsageService.Crossing c) {
        AiUsageService.Status s = c.status();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("event", "ai_budget");
        m.put("customerId", s.customerId());
        m.put("percent", c.percent());
        m.put("month", s.month());
        m.put("usedTokens", s.usedTokens());
        m.put("monthlyTokens", s.monthlyTokens());
        m.put("exhausted", c.percent() >= 100);
        m.put("timestamp", Instant.now().toString());
        try {
            return JSON.writeValueAsString(m);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }
}
