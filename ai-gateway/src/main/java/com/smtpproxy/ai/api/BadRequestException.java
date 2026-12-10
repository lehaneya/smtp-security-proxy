package com.smtpproxy.ai.api;

/** A request the gateway won't send to a provider. The message is ours, never mail content. */
public class BadRequestException extends RuntimeException {
    private final int status;

    public BadRequestException(String message) {
        this(400, message);
    }

    public BadRequestException(int status, String message) {
        super(message);
        this.status = status;
    }

    public int status() { return status; }
}
