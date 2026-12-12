package com.smtpproxy.scan.ai;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.MailDirection;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class ContentPreChecksTest {

    private static final CustomerPolicy.AiConfig AI = new CustomerPolicy.AiConfig(true, null, null, null, null, null,
            List.of("Project Falcon", "falcon-core", "Zürich plan"), List.of("guaranteed returns", "!!!"),
            "Plain English, no hype.", List.of("Support hours are 9-5 ET"), List.of("Pro plan $49/user/month"));

    private static Map<String, Object> run(String message, MailDirection direction, Set<String> trusted)
            throws Exception {
        MessageView view = MessageView.parse(new ByteArrayInputStream(message.getBytes(StandardCharsets.UTF_8)));
        return ContentPreChecks.compute(view, direction, AI, trusted);
    }

    @Test
    void outboundFindsTermsAndPhrasesAsTheTenantWroteThem() throws Exception {
        Map<String, Object> f = run("""
                From: sales@acme.test
                Subject: PROJECT  falcon update

                Our falcon-core engine gives Guaranteed Returns. See the zurich plan.
                """, MailDirection.OUTBOUND, Set.of());
        assertThat(f.get("proprietaryTermsFound")).isEqualTo(List.of("Project Falcon", "falcon-core", "Zürich plan"));
        assertThat(f.get("forbiddenPhrasesFound")).isEqualTo(List.of("guaranteed returns"));
    }

    @Test
    void termsMatchWholeWordsOnlyAndNotInbound() throws Exception {
        assertThat(run("From: a@b.test\n\nThe falcon-cores are fine; Project Falconry is not ours.\n",
                MailDirection.OUTBOUND, Set.of())).isEmpty();
        assertThat(run("From: a@b.test\n\nTell me about Project Falcon\n", MailDirection.INBOUND, Set.of())).isEmpty();
        assertThat(ContentPreChecks.found("wow!!! great", List.of("!!!"))).containsExactly("!!!");
    }

    @Test
    void authResultsOnlyFromTheTopmostTrustedServer() throws Exception {
        String msg = """
                Authentication-Results: mx.acme.test; spf=fail smtp.mailfrom=evil.test;
                  dkim=none (no signature); dmarc=fail header.from=acme-supplies.test
                Authentication-Results: forged.example; spf=pass; dkim=pass; dmarc=pass
                From: ar@acme-supplies.test

                hi
                """;
        assertThat(run(msg, MailDirection.INBOUND, Set.of("mx.acme.test")).get("authResults"))
                .isEqualTo(Map.of("spf", "fail", "dkim", "none", "dmarc", "fail"));
        assertThat(run(msg, MailDirection.INBOUND, Set.of())).doesNotContainKey("authResults");
        assertThat(run(msg, MailDirection.INBOUND, Set.of("other.test"))).doesNotContainKey("authResults");
    }

    @Test
    void anyPassingDkimSignatureWins() {
        assertThat(ContentPreChecks.authResults(
                List.of("mx.acme.test 1; dkim=fail header.d=x.test; dkim=pass header.d=y.test; spf=softfail"),
                Set.of("mx.acme.test"))).isEqualTo(Map.of("dkim", "pass", "spf", "softfail"));
    }
}
