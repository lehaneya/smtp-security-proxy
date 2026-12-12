package com.smtpproxy.proxy.metrics;

import com.smtpproxy.common.model.MailDirection;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ProxyMetricsAiTest {

    @Test
    void unscannedIsCountedWithABoundedReason() {
        ProxyMetrics m = new ProxyMetrics("acme");
        m.incAiUnscanned(MailDirection.INBOUND, "gateway HTTP 402 BUDGET_EXHAUSTED");
        m.incAiUnscanned(MailDirection.INBOUND, "gateway timed out");
        m.incAiUnscanned(MailDirection.OUTBOUND, "something new: " + "x".repeat(50));

        String scrape = m.registry().scrape();
        assertThat(scrape)
                .contains("smtp_ai_unscanned_total{customer=\"acme\",direction=\"inbound\",reason=\"budget_exhausted\"} 1.0")
                .contains("reason=\"timeout\"")
                .contains("direction=\"outbound\",reason=\"other\"");
    }
}
