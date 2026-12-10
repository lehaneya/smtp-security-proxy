package com.smtpproxy.common.tenant;

import java.util.Optional;
import java.util.concurrent.Callable;

public final class TenantContext {

    private static final ThreadLocal<String> CURRENT = new ThreadLocal<>();

    private TenantContext() {}

    public static void set(String customerId) {
        TenantIds.validate(customerId);
        CURRENT.set(customerId);
    }

    public static Optional<String> get() {
        return Optional.ofNullable(CURRENT.get());
    }

    public static String require() {
        String value = CURRENT.get();
        if (value == null) {
            throw new IllegalStateException("TenantContext is not set on this thread");
        }
        return value;
    }

    public static void clear() {
        CURRENT.remove();
    }

    public static void runAs(String customerId, Runnable body) {
        String prior = CURRENT.get();
        try {
            set(customerId);
            body.run();
        } finally {
            if (prior == null) {
                CURRENT.remove();
            } else {
                CURRENT.set(prior);
            }
        }
    }

    public static <T> T callAs(String customerId, Callable<T> body) throws Exception {
        String prior = CURRENT.get();
        try {
            set(customerId);
            return body.call();
        } finally {
            if (prior == null) {
                CURRENT.remove();
            } else {
                CURRENT.set(prior);
            }
        }
    }
}
