package com.smtpproxy.management.security;

import com.smtpproxy.common.tenant.TenantIds;
import com.smtpproxy.management.security.ApiPrincipal.CustomerUser;
import com.smtpproxy.management.security.ApiPrincipal.OperatorUser;
import com.smtpproxy.management.security.ApiPrincipal.UnassignedUser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Portal logins (Phase 9a): validates OIDC access tokens and maps them to an {@link ApiPrincipal}.
 *
 * <p>A token in the operator group becomes {@link OperatorUser}; otherwise a valid customer-id
 * claim makes it a {@link CustomerUser} for that tenant; otherwise {@link UnassignedUser}, which
 * is allowed nothing. The group wins over the claim, so an operator who also carries a customer
 * id is still an operator.
 */
@Configuration
@EnableConfigurationProperties(PortalJwtProperties.class)
public class PortalJwtConfig {

    private static final Logger log = LoggerFactory.getLogger(PortalJwtConfig.class);

    /** Same characters as an {@code X-Actor} label, so the audit column stays plain text. */
    private static final Pattern USERNAME = Pattern.compile("^[A-Za-z0-9._@+-]{1,100}$");

    /** The decoder, or null when logins are off ({@code issuer-uri} blank). */
    @Bean
    public PortalJwtDecoderHolder portalJwtDecoder(PortalJwtProperties props) {
        if (!props.enabled()) {
            log.info("portal logins disabled: management.auth.jwt.issuer-uri is not set; X-API-Key only");
            return new PortalJwtDecoderHolder(null);
        }
        if (props.audiences().isEmpty()) {
            throw new IllegalStateException("management.auth.jwt.audiences (PORTAL_OIDC_AUDIENCES) must list "
                    + "the portal's app client id(s) when issuer-uri is set");
        }
        // Both builders fetch keys lazily, so startup doesn't depend on the identity provider.
        NimbusJwtDecoder decoder = props.jwkSetUri() == null || props.jwkSetUri().isBlank()
                ? NimbusJwtDecoder.withIssuerLocation(props.issuerUri()).build()
                : NimbusJwtDecoder.withJwkSetUri(props.jwkSetUri()).build();
        decoder.setJwtValidator(validator(props.issuerUri(), props.audiences()));
        log.info("portal logins enabled: issuer={} audiences={}", props.issuerUri(), props.audiences());
        return new PortalJwtDecoderHolder(decoder);
    }

    /** Wrapper so "no decoder" can be a bean, and Boot's own JwtDecoder auto-config is untouched. */
    public record PortalJwtDecoderHolder(JwtDecoder decoder) {}

    /** Expiry/not-before, issuer, and audience-or-client_id. */
    public static OAuth2TokenValidator<Jwt> validator(String issuer, List<String> audiences) {
        return new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefaultWithIssuer(issuer),
                audienceValidator(audiences));
    }

    static OAuth2TokenValidator<Jwt> audienceValidator(List<String> audiences) {
        OAuth2Error error = new OAuth2Error("invalid_token", "token is not for this application", null);
        return jwt -> {
            List<String> aud = jwt.getAudience();
            String clientId = jwt.getClaimAsString("client_id");
            boolean ok = (aud != null && aud.stream().anyMatch(audiences::contains))
                    || (clientId != null && audiences.contains(clientId));
            return ok ? OAuth2TokenValidatorResult.success() : OAuth2TokenValidatorResult.failure(error);
        };
    }

    /**
     * Maps a validated token to its principal. Deliberately not a bean: Spring MVC would register
     * any {@code Converter} bean in its conversion service.
     */
    static Converter<Jwt, AbstractAuthenticationToken> converter(PortalJwtProperties props) {
        return jwt -> {
            ApiPrincipal principal = principalOf(jwt, props);
            List<GrantedAuthority> authorities = switch (principal.role()) {
                case OPERATOR -> List.of(new SimpleGrantedAuthority("ROLE_ADMIN"));
                case CUSTOMER -> List.of(new SimpleGrantedAuthority("ROLE_CUSTOMER"));
                default -> List.of();
            };
            return new SecurityConfig.PrincipalAuthentication(principal, authorities, jwt);
        };
    }

    static ApiPrincipal principalOf(Jwt jwt, PortalJwtProperties props) {
        String subject = jwt.getSubject();
        String username = usernameOf(jwt, props.usernameClaim());
        if (groupsOf(jwt, props.groupsClaim()).contains(props.operatorGroup())) {
            return new OperatorUser(subject, username);
        }
        Object customerId = jwt.getClaims().get(props.customerIdClaim());
        if (customerId instanceof String id && TenantIds.CUSTOMER_ID_PATTERN.matcher(id).matches()) {
            return new CustomerUser(id, subject, username);
        }
        if (customerId != null) {
            log.warn("token for sub={} has an invalid {} claim; treating as unassigned",
                    subject, props.customerIdClaim());
        }
        return new UnassignedUser(subject, username);
    }

    private static List<String> groupsOf(Jwt jwt, String claim) {
        Object v = jwt.getClaims().get(claim);
        if (v instanceof Collection<?> c) return c.stream().map(String::valueOf).toList();
        if (v instanceof String s) return List.of(s);
        return List.of();
    }

    /** A plain label for audit history: the username claim, else email, else sub. */
    private static String usernameOf(Jwt jwt, String claim) {
        return Optional.ofNullable(jwt.getClaimAsString(claim))
                .filter(s -> USERNAME.matcher(s).matches())
                .or(() -> Optional.ofNullable(jwt.getClaimAsString("email"))
                        .filter(s -> USERNAME.matcher(s).matches()))
                .orElseGet(() -> {
                    String sub = jwt.getSubject();
                    return sub != null && USERNAME.matcher(sub).matches() ? sub : "unknown";
                });
    }
}
