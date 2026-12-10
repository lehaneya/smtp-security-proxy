package com.smtpproxy.proxy;

/**
 * TLS mode for an SMTP listener.
 */
enum TlsMode {
    /** No TLS — plaintext only. */
    NONE,

    /** STARTTLS upgrade on port 25: starts plaintext, client issues STARTTLS to upgrade. */
    STARTTLS,

    /** Implicit TLS on port 587: TLS handshake before any SMTP dialogue. */
    IMPLICIT
}
