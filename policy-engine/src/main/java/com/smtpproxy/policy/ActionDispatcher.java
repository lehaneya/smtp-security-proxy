package com.smtpproxy.policy;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.PolicyAction;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.ScanResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Executes a {@link PolicyDecision}: relays, quarantines, tags+forwards, or rejects, and
 * fires webhook notifications when requested. Returns an {@link ActionOutcome} with the
 * SMTP code/message that the session handler must write back to the client.
 *
 * <p>WEBHOOK_ALERT is a meta-action: by the time the dispatcher is invoked, the
 * evaluator has already collapsed it to its secondary action and set
 * {@link PolicyDecision#fireWebhook()}.
 */
public class ActionDispatcher {

    private static final Logger log = LoggerFactory.getLogger(ActionDispatcher.class);

    private final MessageRelay relay;
    private final QuarantineStore quarantine;
    private final WebhookNotifier webhookNotifier;
    private final QuarantineNotifier quarantineNotifier;   // null: admin notices disabled

    public ActionDispatcher(MessageRelay relay, QuarantineStore quarantine,
                            WebhookNotifier webhookNotifier) {
        this(relay, quarantine, webhookNotifier, null);
    }

    /**
     * @param quarantineNotifier emails {@code quarantine.adminNotificationEmail} on QUARANTINE;
     *                           {@code null} disables the notices
     */
    public ActionDispatcher(MessageRelay relay, QuarantineStore quarantine,
                            WebhookNotifier webhookNotifier, QuarantineNotifier quarantineNotifier) {
        this.relay = relay;
        this.quarantine = quarantine;
        this.webhookNotifier = webhookNotifier;
        this.quarantineNotifier = quarantineNotifier;
    }

    public ActionOutcome dispatch(EmailEnvelope envelope, Path dataFile, PolicyDecision decision) {
        if (decision.fireWebhook()) {
            webhookNotifier.notifyAsync(decision.webhookUrl(), envelope, decision);
        }

        PolicyRule rule = decision.matchedRule();
        try {
            return switch (decision.action()) {
                case ALLOW -> {
                    relay.relay(envelope, dataFile, List.of());
                    yield ActionOutcome.accepted(PolicyAction.ALLOW);
                }
                case TAG_AND_FORWARD -> {
                    List<String> headers = buildTagHeaders(rule, decision.scanResults());
                    relay.relay(envelope, dataFile, headers);
                    yield ActionOutcome.accepted(PolicyAction.TAG_AND_FORWARD);
                }
                case QUARANTINE -> {
                    CustomerPolicy.QuarantineConfig qc = decision.quarantine();
                    Duration retention = qc != null && qc.retentionDays() > 0
                            ? Duration.ofDays(qc.retentionDays()) : null;
                    String id = quarantine.store(envelope, dataFile,
                            decision.scanResults(), rule, retention);
                    if (quarantineNotifier != null && qc != null && qc.adminNotificationEmail() != null) {
                        quarantineNotifier.notifyAsync(qc.adminNotificationEmail(), envelope, id,
                                rule, decision.scanResults());
                    }
                    yield ActionOutcome.quarantined(id);
                }
                case REJECT -> {
                    int code = (rule != null && rule.rejectCode() != null) ? rule.rejectCode() : 550;
                    String msg = (rule != null && rule.rejectMessage() != null)
                            ? rule.rejectMessage()
                            : "Message rejected by security policy";
                    log.info("[{}] REJECT from={} rule={} code={}",
                            envelope.customerId(), envelope.sender(),
                            rule != null ? rule.name() : "<none>", code);
                    yield ActionOutcome.rejected(code, msg);
                }
                case WEBHOOK_ALERT -> {
                    // Should never reach here — evaluator collapses WEBHOOK_ALERT to its
                    // secondary action. Treat defensively as ALLOW.
                    relay.relay(envelope, dataFile, List.of());
                    yield ActionOutcome.accepted(PolicyAction.ALLOW);
                }
            };
        } catch (IOException e) {
            log.error("[{}] Action {} failed for message from {}: {}",
                    envelope.customerId(), decision.action(), envelope.sender(), e.getMessage());
            return ActionOutcome.temporaryFailure();
        }
    }

    private static List<String> buildTagHeaders(PolicyRule rule, List<ScanResult> results) {
        List<String> headers = new ArrayList<>();
        if (rule != null && rule.headerTag() != null && !rule.headerTag().isBlank()) {
            headers.add(rule.headerTag());
        }
        headers.add("X-SmtpProxy-Scan: " + summarizeScans(results));
        return headers;
    }

    private static String summarizeScans(List<ScanResult> results) {
        StringBuilder sb = new StringBuilder();
        for (ScanResult r : results) {
            if (sb.length() > 0) sb.append("; ");
            switch (r) {
                case ScanResult.Clean c -> sb.append(c.engineName()).append("=clean");
                case ScanResult.MalwareFound mf ->
                        sb.append(mf.engineName()).append("=malware:").append(mf.signature());
                case ScanResult.PiiDetected pii ->
                        sb.append(pii.engineName()).append("=pii:").append(pii.entityTypes());
                case ScanResult.BlockedMimeType bm ->
                        sb.append(bm.engineName()).append("=blocked-mime:").append(bm.mimeType());
                case ScanResult.SuspiciousContent sc ->
                        sb.append(sc.engineName()).append("=suspicious:").append(sc.reason());
                case ScanResult.EngineFailed ef ->
                        sb.append(ef.engineName()).append("=unscanned");
            }
        }
        return sb.toString();
    }
}
