package com.smtpproxy.common.model;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Input to a scan engine. Each engine opens the data stream independently
 * via the supplier so multiple engines can stream the same temp file in parallel
 * without holding it in heap memory.
 */
public record ScanRequest(
        EmailEnvelope envelope,
        Path dataPath,
        /** The customer's scanning settings, or {@code null} when no policy applies (engines use their defaults). */
        CustomerPolicy.ScanningConfig scanning,
        /** The customer's own domains, or {@code null}; the AI pre-checks use them to tell internal from external senders. */
        CustomerPolicy.DomainsConfig domains
) {
    public ScanRequest(EmailEnvelope envelope, Path dataPath) {
        this(envelope, dataPath, null, null);
    }

    public ScanRequest(EmailEnvelope envelope, Path dataPath, CustomerPolicy.ScanningConfig scanning) {
        this(envelope, dataPath, scanning, null);
    }

    /** Returns a copy of this request carrying the given scanning settings. */
    public ScanRequest withScanning(CustomerPolicy.ScanningConfig scanning) {
        return new ScanRequest(envelope, dataPath, scanning, domains);
    }

    /** Returns a copy of this request carrying the customer's domains. */
    public ScanRequest withDomains(CustomerPolicy.DomainsConfig domains) {
        return new ScanRequest(envelope, dataPath, scanning, domains);
    }

    /** Opens a new InputStream over the message data. Caller must close it. */
    public InputStream openDataStream() throws IOException {
        return Files.newInputStream(dataPath);
    }
}
