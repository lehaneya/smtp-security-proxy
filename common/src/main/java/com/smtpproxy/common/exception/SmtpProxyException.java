package com.smtpproxy.common.exception;

public class SmtpProxyException extends RuntimeException {
    public SmtpProxyException(String message) { super(message); }
    public SmtpProxyException(String message, Throwable cause) { super(message, cause); }
}
