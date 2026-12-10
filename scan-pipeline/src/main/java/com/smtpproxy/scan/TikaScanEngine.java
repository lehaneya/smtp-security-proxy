package com.smtpproxy.scan;

import com.smtpproxy.common.engine.ScanEngine;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.ScanRequest;
import com.smtpproxy.common.model.ScanResult;
import org.apache.james.mime4j.message.DefaultBodyDescriptorBuilder;
import org.apache.james.mime4j.message.MaximalBodyDescriptor;
import org.apache.james.mime4j.stream.EntityState;
import org.apache.james.mime4j.stream.MimeConfig;
import org.apache.james.mime4j.stream.MimeTokenStream;
import org.apache.james.mime4j.stream.RecursionMode;
import org.apache.tika.Tika;
import org.apache.tika.mime.MediaType;
import org.apache.tika.mime.MediaTypeRegistry;
import org.apache.tika.mime.MimeTypes;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;

/**
 * Scan engine that walks every MIME part of the message and checks each one with Apache Tika.
 *
 * <p>The message is streamed with mime4j: multipart bodies and nested {@code message/rfc822}
 * parts are followed, and base64 / quoted-printable bodies are decoded before inspection. Each
 * leaf part is checked against the blocklist three ways, so a mislabelled attachment is still
 * caught:
 * <ul>
 *   <li>the type Tika detects from the decoded content (magic bytes, plus the filename),</li>
 *   <li>the declared {@code Content-Type},</li>
 *   <li>the type implied by the filename alone (catches {@code invoice.pdf.exe}).</li>
 * </ul>
 * A type matches a blocklist entry when it is the same type, an alias of it, or a
 * specialisation of it in Tika's type registry (so blocking {@code application/x-msdownload}
 * also blocks {@code application/x-msdownload; format=pe32}).
 *
 * <p>Results, in order of precedence:
 * <ol>
 *   <li>{@link ScanResult.BlockedMimeType} for the first part whose type is blocked;</li>
 *   <li>{@link ScanResult.SuspiciousContent} when an attachment exceeds
 *       {@code maxAttachmentBytes}, or the message cannot be parsed (fail closed);</li>
 *   <li>{@link ScanResult.Clean} otherwise.</li>
 * </ol>
 *
 * <p>Settings come from the policy's {@code scanning.tika} section on the request. A non-empty
 * {@code blockedMimeTypes} list <em>replaces</em> the built-in defaults; an empty or missing list,
 * or no policy at all, uses {@link #DEFAULT_BLOCKED_MIME_TYPES}. To block no types, disable Tika
 * in the policy. Without a policy, attachment size is unlimited.
 *
 * <p>Thread-safe: {@link Tika} and the type registry are thread-safe; parser state is per scan.
 */
public class TikaScanEngine implements ScanEngine {

    private static final Logger log = LoggerFactory.getLogger(TikaScanEngine.class);
    private static final String ENGINE_NAME = "tika";

    /** Parts beyond this count fail the scan closed, so a crafted message can't keep a scan thread busy. */
    static final int MAX_PARTS = 1_000;

    /**
     * Blocklist used when no policy is attached to the request. The portal lists these as the
     * built-in types (portal/src/policy/catalogs.ts); its catalogs.test.ts fails if they differ.
     */
    public static final Set<String> DEFAULT_BLOCKED_MIME_TYPES = Set.of(
            "application/x-msdownload",          // .exe, .dll
            "application/x-executable",           // ELF binaries
            "application/x-mach-binary",          // macOS Mach-O
            "application/x-dosexec",              // PE executables
            "application/x-sh",                   // shell scripts
            "application/x-bat",                  // Windows batch files
            "application/x-msdos-program",        // MS-DOS
            "application/vnd.microsoft.portable-executable", // PE
            "application/x-iso9660-image",        // .iso disk images
            "application/x-vhd",                  // virtual disk
            "application/x-vmdk",                 // VMware disk
            "application/java-archive",           // .jar
            "application/x-java-applet",          // Java applet
            "application/javascript",             // .js
            "application/x-powershell",           // .ps1
            "text/x-python",                      // .py
            "application/x-msi"                   // Windows installer
    );

    private static final MediaTypeRegistry REGISTRY = MimeTypes.getDefaultMimeTypes().getMediaTypeRegistry();

    /** Lenient parsing (real-world mail is often malformed) with header limits against abuse. */
    private static final MimeConfig MIME_CONFIG = MimeConfig.custom()
            .setStrictParsing(false)
            .setMaxLineLen(-1)          // long base64 lines are common
            .setMaxHeaderCount(1_000)
            .setMaxHeaderLen(64 * 1024)
            .setMaxContentLen(-1)       // overall size is capped by SMTP_MAX_MESSAGE_BYTES
            .build();

    private final Tika tika;
    private final ExecutorService executor;

    public TikaScanEngine(ExecutorService executor) {
        this.tika = new Tika();
        this.executor = executor;
    }

    @Override
    public String engineName() {
        return ENGINE_NAME;
    }

    @Override
    public CompletableFuture<ScanResult> scan(ScanRequest request) {
        return CompletableFuture.supplyAsync(() -> doScan(request), executor);
    }

    private ScanResult doScan(ScanRequest request) {
        String customer = request.envelope().customerId();
        CustomerPolicy.TikaConfig cfg = request.scanning() != null ? request.scanning().tika() : null;
        List<MediaType> blocked = normalize(
                cfg != null && cfg.blockedMimeTypes() != null && !cfg.blockedMimeTypes().isEmpty()
                        ? cfg.blockedMimeTypes() : DEFAULT_BLOCKED_MIME_TYPES);
        long maxAttachmentBytes = cfg != null ? cfg.maxAttachmentBytes() : 0;

        MimeTokenStream parser = new MimeTokenStream(MIME_CONFIG, new DefaultBodyDescriptorBuilder());
        parser.setRecursionMode(RecursionMode.M_RECURSE); // descend into attached messages

        try (InputStream raw = request.openDataStream()) {
            parser.parse(raw);
            int parts = 0;
            ScanResult oversize = null;

            for (EntityState state = parser.getState();
                 state != EntityState.T_END_OF_STREAM;
                 state = parser.next()) {
                if (state != EntityState.T_BODY) continue;

                if (++parts > MAX_PARTS) {
                    return new ScanResult.SuspiciousContent(ENGINE_NAME,
                            "Too many MIME parts (limit " + MAX_PARTS + ")");
                }

                MaximalBodyDescriptor desc = (MaximalBodyDescriptor) parser.getBodyDescriptor();
                String filename = filenameOf(desc);
                String declared = desc.getMimeType();

                try (InputStream body = new BufferedInputStream(parser.getDecodedInputStream())) {
                    // detect() reads a prefix and resets the stream (needs mark support)
                    String detected = tika.detect(body, filename);
                    String byName = filename != null ? tika.detect(filename) : null;

                    String hit = firstBlocked(blocked, detected, declared, byName);
                    if (hit != null) {
                        log.info("[{}] Tika: blocked MIME type {} (part {}, file={}, declared={}, detected={})",
                                customer, hit, parts, filename, declared, detected);
                        return new ScanResult.BlockedMimeType(ENGINE_NAME, hit);
                    }

                    if (oversize == null && maxAttachmentBytes > 0 && isAttachment(desc, filename)) {
                        long size = countUpTo(body, maxAttachmentBytes + 1);
                        if (size > maxAttachmentBytes) {
                            log.info("[{}] Tika: attachment over {} bytes (part {}, file={})",
                                    customer, maxAttachmentBytes, parts, filename);
                            // keep walking: a blocked type later in the message takes precedence
                            oversize = new ScanResult.SuspiciousContent(ENGINE_NAME,
                                    "Attachment " + (filename != null ? filename : "#" + parts)
                                            + " exceeds maxAttachmentBytes " + maxAttachmentBytes);
                        }
                    }
                    log.debug("[{}] Tika: part {} file={} declared={} detected={}",
                            customer, parts, filename, declared, detected);
                }
            }

            if (oversize != null) return oversize;
            log.debug("[{}] Tika: {} part(s) clean", customer, parts);
            return new ScanResult.Clean(ENGINE_NAME);
        } catch (Exception e) {
            log.error("[{}] Tika scan failed: {}", customer, e.getMessage());
            return new ScanResult.EngineFailed(ENGINE_NAME, "Scan engine error: " + e.getMessage());
        }
    }

    /** Filename from Content-Disposition, falling back to the Content-Type {@code name} parameter. */
    private static String filenameOf(MaximalBodyDescriptor desc) {
        String name = desc.getContentDispositionFilename();
        if (name == null || name.isBlank()) {
            name = desc.getContentTypeParameters().get("name");
        }
        return name == null || name.isBlank() ? null : name.trim();
    }

    /**
     * Whether a part counts against {@code maxAttachmentBytes}: anything named, marked as an
     * attachment, or not text. The message's own text/html body does not.
     */
    private static boolean isAttachment(MaximalBodyDescriptor desc, String filename) {
        return filename != null
                || "attachment".equalsIgnoreCase(desc.getContentDispositionType())
                || !"text".equalsIgnoreCase(desc.getMediaType());
    }

    /** Returns the first candidate type that is, aliases, or specialises a blocked type. */
    static String firstBlocked(List<MediaType> blocked, String... candidates) {
        for (String candidate : candidates) {
            MediaType type = parse(candidate);
            if (type == null) continue;
            for (MediaType b : blocked) {
                if (type.equals(b) || REGISTRY.isSpecializationOf(type, b)) {
                    return type.toString();
                }
            }
        }
        return null;
    }

    static List<MediaType> normalize(Collection<String> types) {
        List<MediaType> out = new ArrayList<>(types.size());
        for (String t : types) {
            MediaType m = parse(t);
            if (m != null) out.add(m);
        }
        return out;
    }

    /** Parses a type, drops parameters and resolves aliases; null for blank or unparseable input. */
    private static MediaType parse(String type) {
        if (type == null || type.isBlank()) return null;
        MediaType m = MediaType.parse(type.trim().toLowerCase(Locale.ROOT));
        return m == null ? null : REGISTRY.normalize(m.getBaseType());
    }

    /** Reads up to {@code limit} bytes and returns how many were read. */
    private static long countUpTo(InputStream in, long limit) throws IOException {
        byte[] buf = new byte[8192];
        long total = 0;
        int n;
        while (total < limit && (n = in.read(buf, 0, (int) Math.min(buf.length, limit - total))) != -1) {
            total += n;
        }
        return total;
    }
}
