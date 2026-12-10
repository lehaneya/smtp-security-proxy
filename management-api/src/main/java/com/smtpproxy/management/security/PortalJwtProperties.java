package com.smtpproxy.management.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

/**
 * OIDC settings for portal logins (Phase 9a), under {@code management.auth.jwt}.
 *
 * <p>Logins are off while {@code issuerUri} is blank: bearer tokens are then not accepted and
 * only {@code X-API-Key} works.
 *
 * @param issuerUri       token issuer, e.g. {@code https://cognito-idp.<region>.amazonaws.com/<poolId>};
 *                        checked against the {@code iss} claim
 * @param jwkSetUri       signing keys; blank means discover them from the issuer's
 *                        {@code /.well-known/openid-configuration}
 * @param audiences       accepted app clients; a token passes if its {@code aud} or its
 *                        {@code client_id} (Cognito access tokens) is one of these. Required
 *                        when logins are on, so a token minted for another app of the same
 *                        issuer is refused
 * @param customerIdClaim claim that binds a customer user to a tenant. It must be set only by
 *                        the identity provider, never writable by the user
 * @param groupsClaim     claim listing the user's groups
 * @param operatorGroup   group whose members are operators (owner and sales)
 * @param usernameClaim   claim recorded as the actor in audit history; falls back to
 *                        {@code email}, then {@code sub}
 */
@ConfigurationProperties("management.auth.jwt")
public record PortalJwtProperties(
        String issuerUri,
        String jwkSetUri,
        List<String> audiences,
        String customerIdClaim,
        String groupsClaim,
        String operatorGroup,
        String usernameClaim) {

    public PortalJwtProperties {
        audiences = audiences == null ? List.of()
                : audiences.stream().map(String::trim).filter(s -> !s.isEmpty()).toList();
        customerIdClaim = orDefault(customerIdClaim, "customer_id");
        groupsClaim = orDefault(groupsClaim, "cognito:groups");
        operatorGroup = orDefault(operatorGroup, "operators");
        usernameClaim = orDefault(usernameClaim, "username");
    }

    public boolean enabled() {
        return issuerUri != null && !issuerUri.isBlank();
    }

    private static String orDefault(String v, String d) {
        return v == null || v.isBlank() ? d : v.trim();
    }
}
