package com.smtpproxy.policy;

import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.PolicyRule;
import com.smtpproxy.common.model.ScanResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

/**
 * Emails the policy's {@code quarantine.adminNotificationEmail} when a message is quarantined.
 *
 * <p>The notice holds only metadata (sender, recipients, rule, quarantine id, scan verdicts),
 * never the quarantined content. It is delivered through the tenant's inbound relay (the
 * customer's own MTA) and does not pass back through the proxy, so it is never scanned or
 * quarantined itself.
 *
 * <p>Best-effort, like webhooks: it runs on a virtual thread after the SMTP response and a
 * failure is only logged.
 */
public class QuarantineNotifier {

    private static final Logger log = LoggerFactory.getLogger(QuarantineNotifier.class);

    private final MessageRelay relay;
    private final String fromAddress;
    private final Path tempDir;

    /**
     * @param relay       delivers the notice (direction INBOUND → the tenant's {@code relay})
     * @param fromAddress envelope and header sender, e.g. {@code postmaster@<SMTP_HOSTNAME>}
     * @param tempDir     where the notice is written before relaying
     */
    public QuarantineNotifier(MessageRelay relay, String fromAddress, Path tempDir) {
        this.relay = relay;
        this.fromAddress = fromAddress;
        this.tempDir = tempDir;
    }

    public CompletableFuture<Void> notifyAsync(String adminAddress, EmailEnvelope quarantined,
                                               String quarantineId, PolicyRule rule,
                                               List<ScanResult> scanResults) {
        CompletableFuture<Void> done = new CompletableFuture<>();
        Thread.ofVirtual().name("quarantine-notify").start(() -> {
            try {
                send(adminAddress, quarantined, quarantineId, rule, scanResults);
            } catch (Exception e) {
                log.warn("[{}] Quarantine notification to {} failed: {}",
                        quarantined.customerId(), adminAddress, e.getMessage());
            } finally {
                done.complete(null);
            }
        });
        return done;
    }

    void send(String adminAddress, EmailEnvelope quarantined, String quarantineId,
              PolicyRule rule, List<ScanResult> scanResults) throws IOException {
        String body = buildMessage(adminAddress, quarantined, quarantineId, rule, scanResults);
        Path file = Files.createTempFile(tempDir, "quarantine-notice-", ".eml");
        try {
            Files.writeString(file, body, StandardCharsets.UTF_8);
            EmailEnvelope notice = new EmailEnvelope(
                    quarantined.customerId(), MailDirection.INBOUND, fromAddress,
                    List.of(adminAddress), "<" + UUID.randomUUID() + "@smtp-proxy>",
                    Files.size(file), java.time.Instant.now());
            relay.relay(notice, file, List.of());
            log.info("[{}] Quarantine notification sent to {} for id={}",
                    quarantined.customerId(), adminAddress, quarantineId);
        } finally {
            Files.deleteIfExists(file);
        }
    }

    /** RFC 5322 message with CRLF line endings. Every interpolated value is flattened to one line. */
    String buildMessage(String adminAddress, EmailEnvelope q, String quarantineId,
                        PolicyRule rule, List<ScanResult> scanResults) {
        StringBuilder sb = new StringBuilder();
        sb.append("From: ").append(oneLine(fromAddress)).append("\r\n");
        sb.append("To: ").append(oneLine(adminAddress)).append("\r\n");
        sb.append("Subject: [smtp-proxy] Message quarantined\r\n");
        sb.append("Date: ").append(DateTimeFormatter.RFC_1123_DATE_TIME.format(ZonedDateTime.now()))
                .append("\r\n");
        sb.append("Message-ID: <").append(UUID.randomUUID()).append("@smtp-proxy>\r\n");
        sb.append("Auto-Submitted: auto-generated\r\n");
        sb.append("MIME-Version: 1.0\r\n");
        sb.append("Content-Type: text/plain; charset=UTF-8\r\n");
        sb.append("Content-Transfer-Encoding: 8bit\r\n");
        sb.append("\r\n");
        sb.append("A message was quarantined by your mail security policy.\r\n\r\n");
        sb.append("Quarantine id: ").append(oneLine(quarantineId)).append("\r\n");
        sb.append("Customer:      ").append(oneLine(q.customerId())).append("\r\n");
        sb.append("Direction:     ").append(q.direction() != null ? q.direction().name() : "-").append("\r\n");
        sb.append("From:          ").append(oneLine(q.sender())).append("\r\n");
        sb.append("To:            ").append(oneLine(String.join(", ", q.recipients()))).append("\r\n");
        sb.append("Received:      ").append(q.receivedAt()).append("\r\n");
        sb.append("Size:          ").append(q.sizeBytes()).append(" bytes\r\n");
        sb.append("Rule:          ").append(rule != null ? oneLine(rule.name()) : "-").append("\r\n");
        sb.append("\r\nScan results:\r\n");
        for (ScanResult r : scanResults) {
            sb.append("  - ").append(oneLine(describe(r))).append("\r\n");
        }
        if (isBec(scanResults)) {
            sb.append("\r\nPossible business email compromise. Before releasing, check with the person\r\n")
              .append("who supposedly sent it, by phone on a number you already have, never one\r\n")
              .append("given in the message.\r\n");
        }
        sb.append("\r\nReview or release it through the quarantine API or portal.\r\n");
        return sb.toString();
    }

    /** Whether an AI finding names a business email compromise category. */
    static boolean isBec(List<ScanResult> results) {
        return results.stream().anyMatch(r -> r instanceof ScanResult.AiFinding ai
                && ai.findings().stream().anyMatch(f -> f.category().name().startsWith("BEC_")));
    }

    private static String describe(ScanResult r) {
        return switch (r) {
            case ScanResult.Clean c -> c.engineName() + ": clean";
            case ScanResult.MalwareFound mf -> mf.engineName() + ": malware " + mf.signature();
            case ScanResult.PiiDetected pii -> pii.engineName() + ": PII " + pii.entityTypes()
                    + " (confidence " + pii.maxConfidence() + ")";
            case ScanResult.BlockedMimeType bm -> bm.engineName() + ": blocked type " + bm.mimeType();
            case ScanResult.SuspiciousContent sc -> sc.engineName() + ": suspicious, " + sc.reason();
            case ScanResult.EngineFailed ef -> ef.engineName() + ": not scanned, " + ef.reason();
            case ScanResult.Unscanned u -> u.engineName() + ": not scanned (fail open), " + u.reason();
            case ScanResult.AiFinding ai -> ai.engineName() + ": " + String.join("; ", ai.findings().stream()
                    .map(f -> f.category() + " (confidence " + String.format(java.util.Locale.ROOT, "%.2f",
                            f.confidence()) + ", " + f.severity() + "): " + f.reason())
                    .toList());
        };
    }

    /** Replaces CR, LF and other control characters so no value can start a new line. */
    static String oneLine(String s) {
        if (s == null) return "-";
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            out.append(c < 0x20 || c == 0x7f ? ' ' : c);
        }
        return out.toString();
    }
}
