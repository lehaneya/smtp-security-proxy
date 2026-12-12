package com.smtpproxy.ai;

import com.smtpproxy.ai.api.InspectionService;
import com.smtpproxy.ai.auth.TenantKeyFilter;
import com.smtpproxy.ai.auth.TenantKeyVerifier;
import com.smtpproxy.ai.budget.BudgetGuard;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.beans.factory.annotation.Value;
import com.smtpproxy.ai.extract.MessageTextExtractor;
import com.smtpproxy.ai.llm.HttpLlmProvider;
import com.smtpproxy.ai.minimise.MessageMinimiser;
import com.smtpproxy.ai.minimise.PresidioRedactor;
import com.smtpproxy.ai.minimise.Redactor;
import com.smtpproxy.ai.prompt.PromptBuilder;
import com.smtpproxy.ai.routing.AiSettings;
import com.smtpproxy.ai.routing.ProviderRouter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;

@Configuration
public class GatewayConfig {

    private static final Logger log = LoggerFactory.getLogger(GatewayConfig.class);

    @Bean
    HttpClient providerHttpClient() {
        return HttpLlmProvider.defaultClient();
    }

    @Bean
    ProviderRouter providerRouter(AiSettings settings, HttpClient providerHttpClient, Environment env) {
        ProviderRouter router = new ProviderRouter(settings,
                ProviderRouter.loadOverrides(settings.tenantOverridesFile()), env::getProperty, providerHttpClient);
        ProviderRouter.Route d = router.defaultRoute();
        log.info("ai-gateway default provider={} model={}; per-tenant overrides for {}",
                d.provider().name(), d.model(), router.overriddenTenants());
        return router;
    }

    @Bean
    InspectionService inspectionService(AiSettings settings, ProviderRouter router, MeterRegistry meters,
                                        @Value("${ai.metering.enabled:true}") boolean metering) {
        BudgetGuard budget = null;
        if (metering) {
            budget = new BudgetGuard(settings.keyCheckUrl(), HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(3)).followRedirects(HttpClient.Redirect.NEVER).build(),
                    Clock.systemUTC());
        } else {
            log.warn("ai-gateway metering is off (AI_METERING_ENABLED=false): no budgets are enforced");
        }
        return new InspectionService(settings, router, new PromptBuilder(), new MessageMinimiser(
                new MessageTextExtractor(settings.maxBodyChars()), redactor(settings), settings.maxInputTokens()),
                budget, meters);
    }

    /** Redaction is on unless the operator turns it off; on without a Presidio URL stops the service. */
    static Redactor redactor(AiSettings settings) {
        AiSettings.Redaction r = settings.redaction() == null ? AiSettings.Redaction.off() : settings.redaction();
        if (!r.enabled()) {
            log.warn("ai-gateway PII redaction is OFF (AI_REDACT_PII=false): subject and body reach the provider "
                    + "as written");
            return Redactor.NONE;
        }
        if (r.presidioUrl() == null || r.presidioUrl().isBlank()) {
            throw new IllegalStateException("AI_PRESIDIO_URL is required while AI_REDACT_PII is on");
        }
        if (r.timeoutSeconds() <= 0) throw new IllegalStateException("AI_PRESIDIO_TIMEOUT_SECONDS must be positive");
        log.info("ai-gateway PII redaction via {} for {} (score >= {})", r.presidioUrl(), r.entities(),
                r.scoreThreshold());
        return new PresidioRedactor(r.presidioUrl(), PresidioRedactor.defaultClient(),
                Duration.ofSeconds(r.timeoutSeconds()), r.entities(), r.scoreThreshold());
    }

    @Bean
    FilterRegistrationBean<TenantKeyFilter> tenantKeyFilter(AiSettings settings) {
        TenantKeyVerifier verifier = new TenantKeyVerifier(settings.keyCheckUrl(),
                HttpClient.newBuilder().connectTimeout(java.time.Duration.ofSeconds(5))
                        .followRedirects(HttpClient.Redirect.NEVER).build(),
                Clock.systemUTC());
        FilterRegistrationBean<TenantKeyFilter> reg = new FilterRegistrationBean<>(new TenantKeyFilter(verifier));
        reg.addUrlPatterns("/v1/*");
        reg.setOrder(0);
        return reg;
    }
}
