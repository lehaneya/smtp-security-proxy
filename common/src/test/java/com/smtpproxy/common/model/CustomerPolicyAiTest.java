package com.smtpproxy.common.model;

import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.model.CustomerPolicy.AiChecks;
import com.smtpproxy.common.model.CustomerPolicy.AiConfig;
import com.smtpproxy.common.model.CustomerPolicy.BecContext;
import com.smtpproxy.common.model.CustomerPolicy.BecVip;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static com.smtpproxy.common.ai.AiCategory.BEC_ACCOUNT_TAKEOVER;
import static com.smtpproxy.common.ai.AiCategory.BEC_IMPERSONATION;
import static com.smtpproxy.common.ai.AiCategory.BEC_PAYMENT_FRAUD;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CustomerPolicyAiTest {

    @Test
    void defaultsAreOpenWithNoChecksAndEmptyContext() {
        var ai = new AiConfig(true, null, null, null, null, null);
        assertThat(ai.failMode()).isEqualTo(AiConfig.FailMode.OPEN);
        assertThat(ai.checksFor(MailDirection.INBOUND)).isEmpty();
        assertThat(ai.bec().vips()).isEmpty();
        assertThat(ai.checksFor(MailDirection.ANY)).isEmpty();
    }

    @Test
    void checksArePerDirectionAndDeduplicated() {
        var checks = new AiChecks(List.of(BEC_PAYMENT_FRAUD, BEC_PAYMENT_FRAUD, BEC_IMPERSONATION),
                List.of(BEC_ACCOUNT_TAKEOVER));
        var ai = new AiConfig(true, null, null, checks, null, null);
        assertThat(ai.checksFor(MailDirection.INBOUND)).containsExactly(BEC_PAYMENT_FRAUD, BEC_IMPERSONATION);
        assertThat(ai.checksFor(MailDirection.OUTBOUND)).containsExactly(BEC_ACCOUNT_TAKEOVER);
    }

    @Test
    void aCategoryOfTheOtherDirectionFailsTheLoad() {
        assertThatThrownBy(() -> new AiChecks(List.of(BEC_ACCOUNT_TAKEOVER), null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("BEC_ACCOUNT_TAKEOVER");
        assertThatThrownBy(() -> new AiChecks(null, List.of(BEC_PAYMENT_FRAUD)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void becContextIsNormalisedAndChecked() {
        var bec = new BecContext(
                List.of(new BecVip(" Dana Ruiz ", " CEO ", List.of("Dana.Ruiz@Example.com"))),
                List.of("Acme-Supplies.com"), List.of(" AP@example.com "));
        assertThat(bec.vips().getFirst().name()).isEqualTo("Dana Ruiz");
        assertThat(bec.vips().getFirst().title()).isEqualTo("CEO");
        assertThat(bec.vips().getFirst().addresses()).containsExactly("dana.ruiz@example.com");
        assertThat(bec.knownVendors()).containsExactly("acme-supplies.com");
        assertThat(bec.financeContacts()).containsExactly("ap@example.com");

        assertThatThrownBy(() -> new BecContext(null, List.of("not a domain"), null))
                .hasMessageContaining("scanning.ai.bec.knownVendors");
        assertThatThrownBy(() -> new BecContext(null, null, List.of("nobody")))
                .hasMessageContaining("financeContacts");
        assertThatThrownBy(() -> new BecVip(" ", null, null)).hasMessageContaining("name");
    }

    @Test
    void contextOverTheCapFailsTheLoad() {
        List<String> vendors = new ArrayList<>();
        for (int i = 0; i < 199; i++) vendors.add("a-rather-long-vendor-name-number-" + i + ".example.com");
        var bec = new BecContext(null, vendors, null);
        assertThatThrownBy(() -> new AiConfig(true, null, null, null, bec, null))
                .hasMessageContaining("over the cap");
    }

    @Test
    void outboundContextListsAreCappedAndCounted() {
        assertThatThrownBy(() -> new AiConfig(true, null, null, null, null, null,
                List.of("x".repeat(301)), null, null, null, null)).hasMessageContaining("300 characters");
        assertThatThrownBy(() -> new AiConfig(true, null, null, null, null, null,
                null, null, "x".repeat(1001), null, null)).hasMessageContaining("brandVoice");
        List<String> facts = new ArrayList<>();
        for (int i = 0; i < 40; i++) facts.add("A fairly long published fact about the service, number " + i + " ".repeat(200).strip() + "x".repeat(200));
        assertThatThrownBy(() -> new AiConfig(true, null, null, null, null, null, null, null, null, facts, null))
                .hasMessageContaining("over the cap");
    }

    @Test
    void ruleAiFieldsAreCheckedAgainstConditionAndDirection() {
        var rule = new PolicyRule("bec", MailDirection.INBOUND, PolicyRule.RuleCondition.AI_FINDING, null, null,
                PolicyAction.QUARANTINE, null, null, null, true, null, null,
                List.of(BEC_PAYMENT_FRAUD), 0.8);
        assertThat(rule.acceptsAiFinding(BEC_PAYMENT_FRAUD, 0.8)).isTrue();
        assertThat(rule.acceptsAiFinding(BEC_PAYMENT_FRAUD, 0.79)).isFalse();
        assertThat(rule.acceptsAiFinding(BEC_IMPERSONATION, 0.99)).isFalse();

        assertThatThrownBy(() -> new PolicyRule("x", MailDirection.INBOUND, PolicyRule.RuleCondition.AI_FINDING,
                null, null, PolicyAction.QUARANTINE, null, null, null, false, null, null,
                List.of(AiCategory.BEC_ACCOUNT_TAKEOVER), null))
                .hasMessageContaining("OUTBOUND only");
        assertThatThrownBy(() -> new PolicyRule("x", null, PolicyRule.RuleCondition.MALWARE_FOUND,
                null, null, PolicyAction.REJECT, null, null, null, false, null, null, null, 0.5))
                .hasMessageContaining("only to AI_FINDING");
        assertThatThrownBy(() -> new PolicyRule("x", null, PolicyRule.RuleCondition.AI_FINDING,
                null, null, PolicyAction.REJECT, null, null, null, false, null, null, null, 1.5))
                .hasMessageContaining("0..1");
    }
}
