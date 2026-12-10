package com.smtpproxy.management.security;

/**
 * Who is calling the management API. Every authenticated request carries exactly one of these
 * as its {@code Authentication} principal; {@link SecurityConfig} decides access from it.
 *
 * <p>Two families:
 * <ul>
 *   <li><b>Keys</b> ({@code X-API-Key}) for machines: the operator key, a tenant's proxy key,
 *       quarantine-service's policy-reader key and the tenant-provisioner key.</li>
 *   <li><b>Logins</b> (OIDC bearer JWT, Phase 9a) for people in the portal: operators (owner
 *       and sales) and customer users bound to one tenant.</li>
 * </ul>
 */
public sealed interface ApiPrincipal {

    /** Short role name, also returned by {@code GET /api/v1/me}. */
    Role role();

    enum Role { OPERATOR, CUSTOMER, TENANT_KEY, POLICY_READER, PROVISIONER, NONE }

    /** The shared operator key ({@code MANAGEMENT_API_KEY}). */
    record OperatorKey() implements ApiPrincipal {
        public Role role() { return Role.OPERATOR; }
    }

    /** A person in the operator group of the identity provider. Same rights as the operator key. */
    record OperatorUser(String subject, String username) implements ApiPrincipal {
        public Role role() { return Role.OPERATOR; }
    }

    /** A tenant's proxy key: read-only, only what that tenant's smtp-proxy needs. */
    record TenantKey(String customerId) implements ApiPrincipal {
        public Role role() { return Role.TENANT_KEY; }
    }

    /** A portal login bound to one tenant by the token's customer-id claim. */
    record CustomerUser(String customerId, String subject, String username) implements ApiPrincipal {
        public Role role() { return Role.CUSTOMER; }
    }

    /** quarantine-service's read-only policy key. */
    record PolicyReader() implements ApiPrincipal {
        public Role role() { return Role.POLICY_READER; }
    }

    /**
     * The tenant-provisioner Jobs' key ({@code MANAGEMENT_PROVISIONER_KEY}, Phase 9b): may only
     * issue a tenant key, for the proxy it is installing.
     */
    record Provisioner() implements ApiPrincipal {
        public Role role() { return Role.PROVISIONER; }
    }

    /**
     * A valid token from the identity provider that is neither in the operator group nor
     * carries a valid customer id. Authenticated, but allowed nothing beyond {@code /api/v1/me},
     * so the portal can tell the user their account isn't set up yet.
     */
    record UnassignedUser(String subject, String username) implements ApiPrincipal {
        public Role role() { return Role.NONE; }
    }

    /** True for an operator key or operator login. */
    default boolean isOperator() { return role() == Role.OPERATOR; }

    /** The tenant this principal is bound to, or null for operators, the reader and unassigned users. */
    default String boundCustomerId() {
        return switch (this) {
            case TenantKey t -> t.customerId();
            case CustomerUser c -> c.customerId();
            default -> null;
        };
    }
}
