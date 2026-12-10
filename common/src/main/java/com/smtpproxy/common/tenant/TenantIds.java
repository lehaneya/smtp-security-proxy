package com.smtpproxy.common.tenant;

import java.util.regex.Pattern;

public final class TenantIds {

    public static final String SCHEMA_PREFIX = "tenant_";

    public static final Pattern CUSTOMER_ID_PATTERN = Pattern.compile("^[a-z][a-z0-9_]{1,62}$");

    private TenantIds() {}

    public static void validate(String customerId) {
        if (customerId == null || !CUSTOMER_ID_PATTERN.matcher(customerId).matches()) {
            throw new IllegalArgumentException(
                    "customerId must match " + CUSTOMER_ID_PATTERN.pattern() + " — got: " + customerId);
        }
    }

    public static String schemaName(String customerId) {
        validate(customerId);
        return SCHEMA_PREFIX + customerId;
    }
}
