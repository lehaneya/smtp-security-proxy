package com.smtpproxy.policy;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.PolicyAction;
import com.smtpproxy.common.model.PolicyRule.RuleCondition;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PolicyYamlLoaderTest {

    private static final String YAML = """
            customerId: cust-42
            version: 7
            updatedAt: "2026-04-12T10:00:00Z"
            scanning:
              clamav:
                enabled: true
                timeout: PT5S
              presidio:
                enabled: true
                entities: [CREDIT_CARD, EMAIL_ADDRESS]
                confidenceThreshold: 0.8
                timeout: PT5S
              opennlp:
                enabled: false
                timeout: PT5S
              tika:
                enabled: true
                maxAttachmentBytes: 10485760
                blockedMimeTypes: [application/x-msdownload]
            rules:
              - name: block-malware
                condition: MALWARE_FOUND
                action: REJECT
                rejectCode: 550
                rejectMessage: "Malware detected"
                webhookAlert: false
              - name: quarantine-cc
                condition: PII_DETECTED
                entities: [CREDIT_CARD]
                action: QUARANTINE
                webhookAlert: true
            relay:
              upstreamHost: mx.example.com
              upstreamPort: 25
              useTls: true
              requireStartTls: false
            quarantine:
              retentionDays: 30
              adminNotificationEmail: admin@example.com
            """;

    @Test
    void optionalListsMayBeOmitted() throws Exception {
        // no presidio.entities, no tika.blockedMimeTypes, no rules
        CustomerPolicy policy = PolicyYamlLoader.loadYaml("""
                customerId: dev
                version: 1
                updatedAt: "2026-01-01T00:00:00Z"
                scanning:
                  clamav:   { enabled: false }
                  presidio: { enabled: false }
                  opennlp:  { enabled: false }
                  tika:     { enabled: true, maxAttachmentBytes: 10485760 }
                relay:
                  upstreamHost: localhost
                  upstreamPort: 2526
                quarantine:
                  retentionDays: 1
                """);

        assertThat(policy.scanning().presidio().entities()).isEmpty();
        assertThat(policy.scanning().tika().blockedMimeTypes()).isEmpty();
        assertThat(policy.rules()).isEmpty();
    }

    @Test
    void blankListEntriesAreDropped() throws Exception {
        CustomerPolicy policy = PolicyYamlLoader.loadYaml("""
                customerId: dev
                version: 1
                scanning:
                  tika:
                    enabled: true
                    blockedMimeTypes:
                      - application/x-sh
                      -
                rules:
                relay: { upstreamHost: localhost, upstreamPort: 25 }
                """);

        assertThat(policy.scanning().tika().blockedMimeTypes()).containsExactly("application/x-sh");
        assertThat(policy.rules()).isEmpty();
    }

    @Test
    void deserializesYamlPolicy() throws Exception {
        CustomerPolicy policy = PolicyYamlLoader.loadYaml(YAML);
        assertThat(policy.customerId()).isEqualTo("cust-42");
        assertThat(policy.version()).isEqualTo(7);
        assertThat(policy.rules()).hasSize(2);
        assertThat(policy.rules().get(0).action()).isEqualTo(PolicyAction.REJECT);
        assertThat(policy.rules().get(0).rejectCode()).isEqualTo(550);
        assertThat(policy.rules().get(1).condition()).isEqualTo(RuleCondition.PII_DETECTED);
        assertThat(policy.rules().get(1).entities()).containsExactly("CREDIT_CARD");
        assertThat(policy.rules().get(1).webhookAlert()).isTrue();
        assertThat(policy.scanning().presidio().confidenceThreshold()).isEqualTo(0.8);
        assertThat(policy.relay().upstreamHost()).isEqualTo("mx.example.com");
        assertThat(policy.quarantine().retentionDays()).isEqualTo(30);
        // Rules without direction default to ANY
        assertThat(policy.rules().get(0).direction()).isEqualTo(MailDirection.ANY);
        assertThat(policy.rules().get(1).direction()).isEqualTo(MailDirection.ANY);
    }

    private static final String YAML_WITH_DIRECTION = """
            customerId: cust-99
            version: 1
            updatedAt: "2026-04-18T12:00:00Z"
            scanning:
              clamav:
                enabled: true
                timeout: PT5S
              presidio:
                enabled: false
                entities: []
                confidenceThreshold: 0.5
                timeout: PT5S
              opennlp:
                enabled: false
                timeout: PT5S
              tika:
                enabled: false
                maxAttachmentBytes: 10485760
                blockedMimeTypes: []
            rules:
              - name: outbound-dlp
                direction: OUTBOUND
                condition: PII_DETECTED
                action: QUARANTINE
                webhookAlert: false
              - name: any-malware
                condition: MALWARE_FOUND
                action: REJECT
                rejectCode: 550
                rejectMessage: "Malware detected"
                webhookAlert: false
            relay:
              upstreamHost: mx.example.com
              upstreamPort: 25
              useTls: false
              requireStartTls: false
            quarantine:
              retentionDays: 14
              adminNotificationEmail: admin@example.com
            """;

    @Test
    void deserializesDirectionOnRules() throws Exception {
        CustomerPolicy policy = PolicyYamlLoader.loadYaml(YAML_WITH_DIRECTION);
        assertThat(policy.rules()).hasSize(2);
        assertThat(policy.rules().get(0).direction()).isEqualTo(MailDirection.OUTBOUND);
        assertThat(policy.rules().get(0).name()).isEqualTo("outbound-dlp");
        // Rule without direction defaults to ANY
        assertThat(policy.rules().get(1).direction()).isEqualTo(MailDirection.ANY);
    }

    @Test
    void relayBlocksLoadWithTlsFlagsAndDefaultPort() throws Exception {
        CustomerPolicy policy = PolicyYamlLoader.loadYaml("""
                customerId: acme
                version: 1
                relay:
                  upstreamHost: mta.acme.test
                  useTls: true
                outboundRelay:
                  upstreamHost: smarthost.acme.test
                  upstreamPort: 587
                  requireStartTls: true
                """);
        assertThat(policy.relay().upstreamPort()).isEqualTo(CustomerPolicy.RelayConfig.DEFAULT_PORT);
        assertThat(policy.relay().useTls()).isTrue();
        assertThat(policy.outboundRelay().upstreamHost()).isEqualTo("smarthost.acme.test");
        assertThat(policy.outboundRelay().upstreamPort()).isEqualTo(587);
        assertThat(policy.outboundRelay().requireStartTls()).isTrue();
        assertThat(policy.relay().allowUnverifiedTls()).isFalse();
    }

    @Test
    void tlsBlockLoadsAndDefaultsToOff() throws Exception {
        CustomerPolicy with = PolicyYamlLoader.loadYaml("""
                customerId: acme
                version: 1
                tls:
                  requireInbound: true
                """);
        assertThat(with.requiresInboundTls()).isTrue();
        CustomerPolicy without = PolicyYamlLoader.loadYaml("customerId: acme\nversion: 1\n");
        assertThat(without.requiresInboundTls()).isFalse();
    }

    @Test
    void relayAllowUnverifiedTlsLoads() throws Exception {
        CustomerPolicy policy = PolicyYamlLoader.loadYaml("""
                customerId: acme
                version: 1
                relay:
                  upstreamHost: lab-mta.test
                  useTls: true
                  allowUnverifiedTls: true
                """);
        assertThat(policy.relay().allowUnverifiedTls()).isTrue();
    }

    @Test
    void requirePqcKeyExchangeAndTlsNotPqcLoad() throws Exception {
        CustomerPolicy policy = PolicyYamlLoader.loadYaml("""
                customerId: acme
                version: 1
                relay:
                  upstreamHost: mx.acme.test
                  requirePqcKeyExchange: true
                rules:
                  - name: tag-classical-tls
                    direction: INBOUND
                    condition: TLS_NOT_PQC
                    action: TAG_AND_FORWARD
                    headerTag: "X-PQC-Transport: no"
                """);
        assertThat(policy.relay().requirePqcKeyExchange()).isTrue();
        assertThat(com.smtpproxy.common.relay.RelayRouter.fromPolicy(policy.relay(), "proxy.test").config().tls())
                .isEqualTo(com.smtpproxy.common.relay.SmtpRelayConfig.TlsMode.REQUIRED);
        assertThat(policy.rules().getFirst().condition())
                .isEqualTo(com.smtpproxy.common.model.PolicyRule.RuleCondition.TLS_NOT_PQC);
    }

    @Test
    void requirePqcWithUnverifiedTlsFailsTheLoad() {
        assertThatThrownBy(() -> PolicyYamlLoader.loadYaml("""
                customerId: acme
                version: 1
                relay:
                  upstreamHost: mx.acme.test
                  requirePqcKeyExchange: true
                  allowUnverifiedTls: true
                """)).isInstanceOf(Exception.class).hasMessageContaining("allowUnverifiedTls");
    }

    @Test
    void relayWithoutHostFailsTheLoad() {
        // A failed load keeps the last good policy, rather than breaking delivery at relay time.
        assertThatThrownBy(() -> PolicyYamlLoader.loadYaml("""
                customerId: acme
                version: 1
                relay:
                  upstreamPort: 25
                """)).isInstanceOf(Exception.class).hasMessageContaining("upstreamHost");
    }

    @Test
    void relayWithBadPortFailsTheLoad() {
        assertThatThrownBy(() -> PolicyYamlLoader.loadYaml("""
                customerId: acme
                version: 1
                outboundRelay:
                  upstreamHost: smarthost.acme.test
                  upstreamPort: 70000
                """)).isInstanceOf(Exception.class).hasMessageContaining("upstreamPort");
    }

    @Test
    void webhookBlockLoadsAndSecretStaysOutOfToString() throws Exception {
        CustomerPolicy policy = PolicyYamlLoader.loadYaml("""
                customerId: acme
                version: 1
                webhook:
                  url: https://hooks.acme.test/smtp
                  secret: s3cr3t-value
                """);
        assertThat(policy.webhook().url()).isEqualTo("https://hooks.acme.test/smtp");
        assertThat(policy.webhook().secret()).isEqualTo("s3cr3t-value");
        assertThat(policy.toString()).doesNotContain("s3cr3t-value");
    }

    @Test
    void webhookWithNonHttpUrlFailsTheLoad() {
        assertThatThrownBy(() -> PolicyYamlLoader.loadYaml("""
                customerId: acme
                version: 1
                webhook:
                  url: file:///etc/passwd
                """)).isInstanceOf(Exception.class).hasMessageContaining("webhook url");
    }

    @Test
    void invalidQuarantineSettingsFailTheLoad() {
        assertThatThrownBy(() -> PolicyYamlLoader.loadYaml("""
                customerId: acme
                version: 1
                quarantine:
                  retentionDays: -1
                """)).isInstanceOf(Exception.class).hasMessageContaining("retentionDays");
        assertThatThrownBy(() -> PolicyYamlLoader.loadYaml("""
                customerId: acme
                version: 1
                quarantine:
                  adminNotificationEmail: "admin@example.com\\r\\nBcc: x@evil.test"
                """)).isInstanceOf(Exception.class).hasMessageContaining("adminNotificationEmail");
    }

    @Test
    void blankAdminNotificationEmailMeansNone() throws Exception {
        CustomerPolicy policy = PolicyYamlLoader.loadYaml("""
                customerId: acme
                version: 1
                quarantine:
                  retentionDays: 7
                  adminNotificationEmail: "  "
                """);
        assertThat(policy.quarantine().retentionDays()).isEqualTo(7);
        assertThat(policy.quarantine().adminNotificationEmail()).isNull();
    }

    @Test
    void domainsAndLimitsLoad() throws Exception {
        CustomerPolicy policy = PolicyYamlLoader.loadYaml("""
                customerId: acme
                version: 1
                domains:
                  inbound: [acme.com, "*.acme.com"]
                  outbound: [acme.com]
                limits:
                  maxMessageBytes: 10485760
                """);
        assertThat(policy.domains().inbound()).containsExactly("acme.com", "*.acme.com");
        assertThat(policy.domains().outbound()).containsExactly("acme.com");
        assertThat(policy.limits().maxMessageBytes()).isEqualTo(10_485_760L);
    }

    @Test
    void badDomainFailsTheLoad() {
        assertThatThrownBy(() -> PolicyYamlLoader.loadYaml("""
                customerId: acme
                version: 1
                domains:
                  inbound: ["not a domain"]
                """)).isInstanceOf(Exception.class).hasMessageContaining("domains.inbound");
    }
}
