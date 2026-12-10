package com.smtpproxy.scan;

import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.EmailEnvelope;
import com.smtpproxy.common.model.MailDirection;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.assertj.core.api.Assertions.assertThat;

class TikaScanEngineTest {

    private static final String CRLF = "\r\n";

    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    private final TikaScanEngine engine = new TikaScanEngine(executor);

    // ---- clean mail ----

    @Test
    void plainTextMessageIsClean(@TempDir Path tmp) throws Exception {
        ScanResult result = scan(tmp, "Subject: Hello" + CRLF + CRLF + "Just a plain text message." + CRLF, null);

        assertThat(result).isEqualTo(new ScanResult.Clean("tika"));
    }

    @Test
    void htmlAndPdfAttachmentAreClean(@TempDir Path tmp) throws Exception {
        String msg = multipart(
                part("text/html; charset=utf-8", null, "<html><body>Hello world</body></html>".getBytes()),
                part("application/pdf", "report.pdf", pdfBytes()));

        assertThat(scan(tmp, msg, null)).isInstanceOf(ScanResult.Clean.class);
    }

    // ---- blocked types, default blocklist ----

    @Test
    void base64ExecutableAttachmentIsBlocked(@TempDir Path tmp) throws Exception {
        String msg = multipart(
                part("text/plain", null, "See attached.".getBytes()),
                part("application/octet-stream", "setup.bin", peBytes()));

        ScanResult result = scan(tmp, msg, null);

        assertThat(result).isInstanceOf(ScanResult.BlockedMimeType.class);
        assertThat(((ScanResult.BlockedMimeType) result).mimeType()).startsWith("application/");
    }

    @Test
    void executableDisguisedAsPdfIsBlockedByContent(@TempDir Path tmp) throws Exception {
        String msg = multipart(
                part("text/plain", null, "Invoice attached.".getBytes()),
                part("application/pdf", "invoice.pdf", peBytes()));

        assertThat(scan(tmp, msg, null)).isInstanceOf(ScanResult.BlockedMimeType.class);
    }

    @Test
    void doubleExtensionIsBlockedByFilename(@TempDir Path tmp) throws Exception {
        String msg = multipart(
                part("text/plain", null, "Invoice attached.".getBytes()),
                part("application/octet-stream", "invoice.pdf.exe", "not really a binary".getBytes()));

        assertThat(scan(tmp, msg, null)).isInstanceOf(ScanResult.BlockedMimeType.class);
    }

    @Test
    void declaredContentTypeIsBlocked(@TempDir Path tmp) throws Exception {
        String msg = multipart(
                part("text/plain", null, "Run this.".getBytes()),
                part("application/x-sh", null, "echo hi".getBytes()));

        ScanResult result = scan(tmp, msg, null);

        assertThat(result).isEqualTo(new ScanResult.BlockedMimeType("tika", "application/x-sh"));
    }

    // Tika 3.1 has no PowerShell type and doesn't tie Mach-O or .class files to the names on the
    // built-in list; custom-mimetypes.xml fills the gaps (#67).

    @Test
    void powerShellScriptIsBlockedByFilename(@TempDir Path tmp) throws Exception {
        for (String name : List.of("run.ps1", "Module.PSM1", "manifest.psd1")) {
            String msg = multipart(
                    part("text/plain", null, "Run this.".getBytes()),
                    part("application/octet-stream", name, "Write-Host 'hi'\r\n".getBytes()));

            assertThat(scan(tmp, msg, null)).as(name)
                    .isEqualTo(new ScanResult.BlockedMimeType("tika", "application/x-powershell"));
        }
    }

    @Test
    void policyListingPowerShellBlocksPs1(@TempDir Path tmp) throws Exception {
        String msg = multipart(
                part("text/plain", null, "Run this.".getBytes()),
                part("text/plain", "run.ps1", "Get-ChildItem\r\n".getBytes()));

        assertThat(scan(tmp, msg, tika(List.of("application/x-powershell"), 0)))
                .isInstanceOf(ScanResult.BlockedMimeType.class);
    }

    @Test
    void machOExecutableIsBlockedByContent(@TempDir Path tmp) throws Exception {
        byte[] machO = new byte[64];
        // 64-bit little-endian magic 0xFEEDFACF, filetype 2 (MH_EXECUTE) at offset 12
        machO[0] = (byte) 0xCF; machO[1] = (byte) 0xFA; machO[2] = (byte) 0xED; machO[3] = (byte) 0xFE;
        machO[12] = 2;
        String msg = multipart(
                part("text/plain", null, "See attached.".getBytes()),
                part("application/octet-stream", "tool.dat", machO));

        assertThat(scan(tmp, msg, tika(List.of("application/x-mach-binary"), 0)))
                .isInstanceOf(ScanResult.BlockedMimeType.class);
    }

    @Test
    void javaClassFileIsBlocked(@TempDir Path tmp) throws Exception {
        byte[] clazz = {(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0, 65};
        String msg = multipart(
                part("text/plain", null, "See attached.".getBytes()),
                part("application/octet-stream", "Applet.class", clazz));

        assertThat(scan(tmp, msg, tika(List.of("application/x-java-applet"), 0)))
                .isInstanceOf(ScanResult.BlockedMimeType.class);
    }

    @Test
    void executableInsideForwardedMessageIsBlocked(@TempDir Path tmp) throws Exception {
        String inner = multipart(
                part("text/plain", null, "inner".getBytes()),
                part("application/octet-stream", "tool.dat", peBytes()));
        String msg = multipart(
                part("text/plain", null, "FYI, forwarding.".getBytes()),
                "Content-Type: message/rfc822" + CRLF + CRLF + inner);

        assertThat(scan(tmp, msg, null)).isInstanceOf(ScanResult.BlockedMimeType.class);
    }

    // ---- policy blocklist ----

    @Test
    void emptyPolicyBlocklistUsesDefaults(@TempDir Path tmp) throws Exception {
        String msg = multipart(
                part("text/plain", null, "See attached.".getBytes()),
                part("application/octet-stream", "setup.exe", peBytes()));

        assertThat(scan(tmp, msg, tika(List.of(), 0))).isInstanceOf(ScanResult.BlockedMimeType.class);
    }

    @Test
    void nonEmptyPolicyBlocklistReplacesDefaults(@TempDir Path tmp) throws Exception {
        // the executable is on the default list but not on the policy's list
        String msg = multipart(
                part("text/plain", null, "See attached.".getBytes()),
                part("application/octet-stream", "setup.exe", peBytes()));

        assertThat(scan(tmp, msg, tika(List.of("application/pdf"), 0))).isInstanceOf(ScanResult.Clean.class);
    }

    @Test
    void policyBlocklistReplacesDefaults(@TempDir Path tmp) throws Exception {
        String msg = multipart(
                part("text/plain", null, "Report attached.".getBytes()),
                part("application/pdf", "report.pdf", pdfBytes()));

        ScanResult result = scan(tmp, msg, tika(List.of("Application/PDF"), 0));

        assertThat(result).isEqualTo(new ScanResult.BlockedMimeType("tika", "application/pdf"));
    }

    // ---- attachment size ----

    @Test
    void attachmentOverLimitIsSuspicious(@TempDir Path tmp) throws Exception {
        String msg = multipart(
                part("text/plain", null, "Big file.".getBytes()),
                part("application/pdf", "big.pdf", pdfBytes(2_000)));

        ScanResult result = scan(tmp, msg, tika(List.of(), 1_000));

        assertThat(result).isInstanceOf(ScanResult.SuspiciousContent.class);
        assertThat(((ScanResult.SuspiciousContent) result).reason())
                .contains("big.pdf").contains("maxAttachmentBytes");
    }

    @Test
    void sizeLimitAppliesToDecodedBytesNotTheMessageBody(@TempDir Path tmp) throws Exception {
        // 900 decoded bytes is ~1.2 KB base64: under the limit; a 5 KB text body is not an attachment
        String msg = multipart(
                part("text/plain", null, "x".repeat(5_000).getBytes()),
                part("application/pdf", "small.pdf", pdfBytes(900)));

        assertThat(scan(tmp, msg, tika(List.of(), 1_000))).isInstanceOf(ScanResult.Clean.class);
    }

    @Test
    void blockedTypeTakesPrecedenceOverEarlierOversizeAttachment(@TempDir Path tmp) throws Exception {
        String msg = multipart(
                part("application/pdf", "big.pdf", pdfBytes(2_000)),
                part("application/x-sh", "run.sh", "echo hi".getBytes()));

        ScanResult result = scan(tmp, msg, tika(List.of("application/x-sh"), 1_000));

        assertThat(result).isInstanceOf(ScanResult.BlockedMimeType.class);
    }

    @Test
    void tooManyPartsFailsClosed(@TempDir Path tmp) throws Exception {
        String[] parts = new String[TikaScanEngine.MAX_PARTS + 1];
        for (int i = 0; i < parts.length; i++) parts[i] = part("text/plain", null, "p".getBytes());

        assertThat(scan(tmp, multipart(parts), null)).isInstanceOf(ScanResult.SuspiciousContent.class);
    }

    // ---- helpers ----

    private ScanResult scan(Path tmp, String message, CustomerPolicy.TikaConfig tika) throws Exception {
        Path file = tmp.resolve("message.eml");
        Files.writeString(file, message, StandardCharsets.ISO_8859_1);
        EmailEnvelope envelope = new EmailEnvelope(
                "test-customer", MailDirection.INBOUND,
                "sender@test.com", List.of("rcpt@test.com"),
                "<test@msg>", Files.size(file), Instant.now());
        CustomerPolicy.ScanningConfig scanning = tika == null ? null
                : new CustomerPolicy.ScanningConfig(null, null, null, tika);
        return engine.scan(new ScanRequest(envelope, file, scanning)).get();
    }

    private static CustomerPolicy.TikaConfig tika(List<String> blocked, long maxAttachmentBytes) {
        return new CustomerPolicy.TikaConfig(true, maxAttachmentBytes, blocked);
    }

    private static String multipart(String... parts) {
        String boundary = "b-" + System.nanoTime();
        StringBuilder sb = new StringBuilder()
                .append("From: sender@test.com").append(CRLF)
                .append("Subject: test").append(CRLF)
                .append("MIME-Version: 1.0").append(CRLF)
                .append("Content-Type: multipart/mixed; boundary=\"").append(boundary).append('"').append(CRLF)
                .append(CRLF);
        for (String p : parts) {
            sb.append("--").append(boundary).append(CRLF).append(p).append(CRLF);
        }
        return sb.append("--").append(boundary).append("--").append(CRLF).toString();
    }

    /** A base64-encoded part; a filename adds Content-Disposition: attachment. */
    private static String part(String contentType, String filename, byte[] body) {
        StringBuilder sb = new StringBuilder("Content-Type: ").append(contentType).append(CRLF)
                .append("Content-Transfer-Encoding: base64").append(CRLF);
        if (filename != null) {
            sb.append("Content-Disposition: attachment; filename=\"").append(filename).append('"').append(CRLF);
        }
        return sb.append(CRLF).append(Base64.getMimeEncoder().encodeToString(body)).append(CRLF).toString();
    }

    /** Minimal PE header: MZ stub pointing at a PE signature. */
    private static byte[] peBytes() {
        byte[] pe = new byte[256];
        pe[0] = 'M';
        pe[1] = 'Z';
        pe[0x3C] = 0x40;
        pe[0x40] = 'P';
        pe[0x41] = 'E';
        return pe;
    }

    private static byte[] pdfBytes() {
        return pdfBytes(64);
    }

    private static byte[] pdfBytes(int size) {
        byte[] b = new byte[size];
        byte[] header = "%PDF-1.7\n".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(header, 0, b, 0, header.length);
        for (int i = header.length; i < size; i++) b[i] = ' ';
        return b;
    }
}
