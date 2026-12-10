package com.smtpproxy.proxy;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Mutable per-connection SMTP session state. Not thread-safe — only accessed
 * from the single Netty channel event loop thread for this connection.
 */
final class SmtpSession {

    private SmtpSessionState state = SmtpSessionState.CONNECTED;
    private String sender;
    private final List<String> recipients = new ArrayList<>();
    private Path dataFile;          // temp file receiving the DATA content
    private java.io.OutputStream dataStream; // open stream to dataFile during DATA phase
    private boolean tlsActive;      // true after TLS handshake (STARTTLS or implicit)
    private boolean authenticated;  // true after successful AUTH exchange
    private String pendingAuthMechanism;  // "PLAIN" or "LOGIN" while mid-sequence; null otherwise
    private String pendingAuthUsername;   // collected during AUTH LOGIN step 1
    private boolean authInProgress;       // credentials are being checked off the event loop
    private int authFailures;             // failed AUTH attempts on this connection
    private long dataLimit;               // max message bytes for the current DATA, fixed at DATA
    private long dataBytes;               // bytes received so far in the current DATA
    private boolean dataOversize;         // DATA passed dataLimit; the rest is discarded
    // The previous DATA line ended in CRLF (true at the start of DATA). Only CRLF "." CRLF
    // ends DATA; a bare-LF variant is content, which blocks SMTP smuggling.
    private boolean lastDataLineCrlf = true;

    SmtpSessionState state() { return state; }
    void state(SmtpSessionState s) { this.state = s; }

    String sender() { return sender; }
    void sender(String s) { this.sender = s; }

    List<String> recipients() { return recipients; }
    void addRecipient(String r) { recipients.add(r); }

    Path dataFile() { return dataFile; }
    void dataFile(Path p) { this.dataFile = p; }

    java.io.OutputStream dataStream() { return dataStream; }
    void dataStream(java.io.OutputStream os) { this.dataStream = os; }

    boolean tlsActive() { return tlsActive; }
    void tlsActive(boolean active) { this.tlsActive = active; }
    private com.smtpproxy.common.tls.TlsInfo tlsInfo;   // what the handshake negotiated
    com.smtpproxy.common.tls.TlsInfo tlsInfo() { return tlsInfo; }
    void tlsInfo(com.smtpproxy.common.tls.TlsInfo info) { this.tlsInfo = info; }

    private String heloName = "";         // the last EHLO/HELO argument (kept across transactions)
    private boolean extendedHelo;         // the last greeting was EHLO, not HELO
    String heloName() { return heloName; }
    boolean extendedHelo() { return extendedHelo; }
    void greeting(String name, boolean extended) { this.heloName = name; this.extendedHelo = extended; }

    boolean authenticated() { return authenticated; }
    void authenticated(boolean a) { this.authenticated = a; }

    String pendingAuthMechanism() { return pendingAuthMechanism; }
    void pendingAuthMechanism(String m) { this.pendingAuthMechanism = m; }

    String pendingAuthUsername() { return pendingAuthUsername; }
    void pendingAuthUsername(String u) { this.pendingAuthUsername = u; }

    int authFailures() { return authFailures; }
    int incAuthFailures() { return ++authFailures; }

    boolean authInProgress() { return authInProgress; }
    void authInProgress(boolean b) { this.authInProgress = b; }

    long dataLimit() { return dataLimit; }
    void dataLimit(long l) { this.dataLimit = l; }

    long dataBytes() { return dataBytes; }
    void addDataBytes(long n) { this.dataBytes += n; }

    boolean dataOversize() { return dataOversize; }
    void dataOversize(boolean b) { this.dataOversize = b; }

    boolean lastDataLineCrlf() { return lastDataLineCrlf; }
    void lastDataLineCrlf(boolean b) { this.lastDataLineCrlf = b; }

    /** Reset envelope fields after RSET or successful delivery. Keeps TLS and auth state. */
    void resetEnvelope() {
        sender = null;
        recipients.clear();
        dataFile = null;
        dataStream = null;
        dataLimit = 0;
        dataBytes = 0;
        dataOversize = false;
        lastDataLineCrlf = true;
        // Abort any in-progress auth exchange (but keep 'authenticated' for the session)
        pendingAuthMechanism = null;
        pendingAuthUsername = null;
        if (state != SmtpSessionState.CONNECTED) {
            state = SmtpSessionState.EHLO_RECEIVED;
        }
    }
}
