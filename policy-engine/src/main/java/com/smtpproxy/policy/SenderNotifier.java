package com.smtpproxy.policy;

import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.PolicyRule.SenderNotice;
import com.smtpproxy.common.model.ScanResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.Normalizer;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

/**
 * Tells the sender of a held outbound message what happened (Phase 10d, per-rule
 * {@code notifySender}), and builds the reason a REJECT puts in its 550 reply.
 *
 * <p>Who is told, and what:
 * <ul>
 *   <li>only for outbound mail, never inbound: an attacker must learn nothing about the filter;</li>
 *   <li>only a sender at one of the tenant's own domains ({@code domains}), so a notice never goes
 *       to an outside address (backscatter) and nothing is sent when the domains are not known;</li>
 *   <li>never when a finding is a business email compromise: the sender may be the attacker;</li>
 *   <li>{@code GENERIC}: "held for review by your security team", no reason, which is what a leak
 *       rule should say (telling an insider what was detected teaches them to evade it);</li>
 *   <li>{@code REASON}: the rule's {@code senderReason}, or a fixed sentence for the category or
 *       condition. Never the model's own text, and never message content.</li>
 * </ul>
 *
 * <p>The notice is delivered like the admin notice, through the tenant's inbound relay, so it does
 * not pass back through the proxy. Best-effort: a failure is only logged.
 */
public class SenderNotifier {

    private static final Logger log = LoggerFactory.getLogger(SenderNotifier.class);
    private static final int MAX_SUBJECT_CHARS = 200;
    private static final int MAX_HEADER_BYTES = 64 * 1024;

    private final MessageRelay relay;
    private final String fromAddress;
    private final Path tempDir;

    public SenderNotifier(MessageRelay relay, String fromAddress, Path tempDir) {
        this.relay = relay;
        this.fromAddress = fromAddress;
        this.tempDir = tempDir;
    }

    /** The notice the decision's rule asks for, or {@link SenderNotice#NONE} when the sender may not be told. */
    static SenderNotice noticeFor(EmailEnvelope envelope, PolicyDecision decision) {
        PolicyRule rule = decision.matchedRule();
        if (rule == null || rule.notifySender() == SenderNotice.NONE) return SenderNotice.NONE;
        if (envelope.direction() != MailDirection.OUTBOUND) return SenderNotice.NONE;
        if (QuarantineNotifier.isBec(decision.scanResults())) return SenderNotice.NONE;
        return rule.notifySender();
    }

    /** Whether a notice may be mailed to this sender: a real address at one of the tenant's domains. */
    static boolean mayMail(String sender, CustomerPolicy.DomainsConfig domains) {
        return sender != null && !sender.isBlank() && domains != null && domains.owns(sender);
    }

    /**
     * Sends the quarantine notice, if the rule asks for one and the sender may get it. The original
     * Subject is read now, before the caller deletes the message file.
     */
    public CompletableFuture<Boolean> notifyQuarantined(EmailEnvelope envelope, Path dataFile,
                                                        PolicyDecision decision, String quarantineId) {
        SenderNotice notice = noticeFor(envelope, decision);
        if (notice == SenderNotice.NONE) return CompletableFuture.completedFuture(false);
        if (!mayMail(envelope.sender(), decision.domains())) {
            log.info("[{}] No sender notice for quarantine id={}: {} is not at one of the tenant's domains",
                    envelope.customerId(), quarantineId, envelope.sender());
            return CompletableFuture.completedFuture(false);
        }
        String subject = originalSubject(dataFile);
        String reason = notice == SenderNotice.REASON ? reason(decision) : null;
        CompletableFuture<Boolean> done = new CompletableFuture<>();
        Thread.ofVirtual().name("sender-notify").start(() -> {
            try {
                send(envelope, quarantineId, subject, reason);
                done.complete(true);
            } catch (Exception e) {
                log.warn("[{}] Sender notice to {} failed: {}", envelope.customerId(), envelope.sender(), e.getMessage());
                done.complete(false);
            }
        });
        return done;
    }

    void send(EmailEnvelope q, String quarantineId, String subject, String reason) throws IOException {
        String body = buildMessage(q, quarantineId, subject, reason);
        Path file = Files.createTempFile(tempDir, "sender-notice-", ".eml");
        try {
            Files.writeString(file, body, StandardCharsets.UTF_8);
            EmailEnvelope notice = new EmailEnvelope(q.customerId(), MailDirection.INBOUND, fromAddress,
                    List.of(q.sender()), "<" + UUID.randomUUID() + "@smtp-proxy>", Files.size(file), Instant.now());
            relay.relay(notice, file, List.of());
            log.info("[{}] Sender notice ({}) sent to {} for id={}", q.customerId(),
                    reason == null ? "generic" : "reason", q.sender(), quarantineId);
        } finally {
            Files.deleteIfExists(file);
        }
    }

    String buildMessage(EmailEnvelope q, String quarantineId, String subject, String reason) {
        String oneLine = QuarantineNotifier.oneLine(subject);
        StringBuilder sb = new StringBuilder();
        sb.append("From: ").append(QuarantineNotifier.oneLine(fromAddress)).append("\r\n");
        sb.append("To: ").append(QuarantineNotifier.oneLine(q.sender())).append("\r\n");
        sb.append("Subject: Held for review").append(subject == null ? "" : ": " + oneLine).append("\r\n");
        sb.append("Date: ").append(DateTimeFormatter.RFC_1123_DATE_TIME.format(ZonedDateTime.now())).append("\r\n");
        sb.append("Message-ID: <").append(UUID.randomUUID()).append("@smtp-proxy>\r\n");
        sb.append("Auto-Submitted: auto-generated\r\n");
        sb.append("MIME-Version: 1.0\r\n");
        sb.append("Content-Type: text/plain; charset=UTF-8\r\n");
        sb.append("Content-Transfer-Encoding: 8bit\r\n");
        sb.append("\r\n");
        sb.append("Your message was not delivered yet: it is held for review by your security team.\r\n\r\n");
        sb.append("To:        ").append(QuarantineNotifier.oneLine(String.join(", ", q.recipients()))).append("\r\n");
        if (subject != null) sb.append("Subject:   ").append(oneLine).append("\r\n");
        sb.append("Sent:      ").append(q.receivedAt()).append("\r\n");
        sb.append("Reference: ").append(QuarantineNotifier.oneLine(quarantineId)).append("\r\n\r\n");
        if (reason != null) {
            sb.append("Why: ").append(QuarantineNotifier.oneLine(reason)).append(".\r\n\r\n");
            sb.append("If you can, correct the message and send it again. If you think it is fine as it is,\r\n")
              .append("ask your security team to release it, quoting the reference above.\r\n");
        } else {
            sb.append("You don't need to do anything. If it is urgent, contact your security team and\r\n")
              .append("quote the reference above.\r\n");
        }
        return sb.toString();
    }

    /**
     * The 550 text for a REJECT: the rule's {@code rejectMessage} (or the default), followed by the
     * reason when the rule says {@code notifySender: REASON} and the sender may be told. ASCII only.
     */
    static String rejectText(EmailEnvelope envelope, PolicyDecision decision, String base) {
        if (noticeFor(envelope, decision) != SenderNotice.REASON) return base;
        return ascii(base + ": " + reason(decision) + ". Correct it and send again");
    }

    /** The rule's {@code senderReason}, else a fixed sentence for what matched. */
    static String reason(PolicyDecision decision) {
        PolicyRule rule = decision.matchedRule();
        if (rule.senderReason() != null) return stripStop(rule.senderReason());
        Set<String> parts = new LinkedHashSet<>();
        for (ScanResult r : decision.scanResults()) {
            switch (r) {
                case ScanResult.AiFinding ai when rule.condition() == PolicyRule.RuleCondition.AI_FINDING -> {
                    for (ScanResult.AiFinding.Finding f : ai.findings()) {
                        if (rule.acceptsAiFinding(f.category(), f.confidence())) parts.add(sentence(f.category()));
                    }
                }
                case ScanResult.MalwareFound m when rule.condition() == PolicyRule.RuleCondition.MALWARE_FOUND ->
                        parts.add("it contains malware");
                case ScanResult.PiiDetected p when rule.condition() == PolicyRule.RuleCondition.PII_DETECTED ->
                        parts.add("it contains personal data (" + String.join(", ", p.entityTypes()) + ")");
                case ScanResult.BlockedMimeType b when rule.condition() == PolicyRule.RuleCondition.BLOCKED_MIME_TYPE ->
                        parts.add("it has an attachment of a type that may not be sent (" + b.mimeType() + ")");
                case ScanResult.SuspiciousContent s when rule.condition() == PolicyRule.RuleCondition.SUSPICIOUS_CONTENT ->
                        parts.add("it looks suspicious to the mail scanner");
                default -> { }
            }
        }
        if (rule.condition() == PolicyRule.RuleCondition.TLS_NOT_PQC) {
            parts.add("it was not sent over a quantum-safe connection");
        }
        if (parts.isEmpty()) parts.add("it breaks the company's mail policy");
        return String.join("; ", new ArrayList<>(parts));
    }

    /** One fixed sentence per category the sender may be told about. */
    static String sentence(AiCategory c) {
        return switch (c) {
            case SOURCE_CODE_LEAK -> "it appears to contain source code, keys or passwords";
            case FINANCIAL_DATA_LEAK -> "it appears to contain non-public financial information";
            case PROPRIETARY_LEAK -> "it appears to contain confidential company information";
            case TONE -> "its tone may come across as hostile or unprofessional";
            case OFF_BRAND -> "its wording does not match the company's writing style";
            case UNAPPROVED_PRICING -> "it quotes a price, discount or term that is not on the approved price list";
            case UNSUPPORTED_CLAIM -> "it makes a promise (such as an SLA, date, feature or certification) "
                    + "that the company's published facts don't support";
            default -> "it breaks the company's mail policy";
        };
    }

    private static String stripStop(String s) {
        return s.endsWith(".") ? s.substring(0, s.length() - 1) : s;
    }

    /** SMTP reply text: printable ASCII, accents dropped, at most 400 characters. */
    static String ascii(String s) {
        String folded = Normalizer.normalize(s, Normalizer.Form.NFKD).replaceAll("\\p{M}", "");
        StringBuilder out = new StringBuilder();
        for (char c : folded.toCharArray()) {
            out.append(c >= 0x20 && c < 0x7f ? c : (c == '’' ? '\'' : '?'));
        }
        return out.length() > 400 ? out.substring(0, 400) : out.toString();
    }

    /** The raw top-level Subject, unfolded, or {@code null}. Encoded words stay encoded: the notice's own Subject decodes them. */
    static String originalSubject(Path dataFile) {
        if (dataFile == null) return null;
        try (BufferedReader in = new BufferedReader(new InputStreamReader(
                Files.newInputStream(dataFile), StandardCharsets.ISO_8859_1))) {
            StringBuilder subject = null;
            int read = 0;
            String line;
            while ((line = in.readLine()) != null && !line.isEmpty() && read < MAX_HEADER_BYTES) {
                read += line.length() + 2;
                boolean continuation = line.charAt(0) == ' ' || line.charAt(0) == '\t';
                if (continuation) {
                    if (subject != null) subject.append(' ').append(line.strip());
                    continue;
                }
                if (subject != null) break;
                if (line.regionMatches(true, 0, "Subject:", 0, 8)) {
                    subject = new StringBuilder(line.substring(8).strip());
                }
            }
            if (subject == null) return null;
            String s = new String(subject.toString().getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8);
            return s.length() > MAX_SUBJECT_CHARS ? s.substring(0, MAX_SUBJECT_CHARS) : s;
        } catch (IOException e) {
            return null;
        }
    }
}
