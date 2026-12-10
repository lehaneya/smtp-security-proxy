package com.smtpproxy.proxy;

enum SmtpSessionState {
    /** TCP connected, server greeting sent. Waiting for EHLO/HELO. */
    CONNECTED,

    /** EHLO/HELO received. Waiting for MAIL FROM. */
    EHLO_RECEIVED,

    /** MAIL FROM received. Waiting for RCPT TO. */
    MAIL_FROM_RECEIVED,

    /** At least one RCPT TO received. Waiting for DATA or more RCPT TO. */
    RCPT_TO_RECEIVED,

    /** DATA command received, 354 sent. Accumulating message body to temp file. */
    DATA_RECEIVING,

    /** End-of-data (CRLF.CRLF) received. Scanning / relay in progress. */
    DATA_COMPLETE,

    /** QUIT received or connection closing. */
    QUIT
}
