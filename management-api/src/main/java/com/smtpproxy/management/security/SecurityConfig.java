package com.smtpproxy.management.security;

import com.smtpproxy.management.apikey.TenantApiKeyService;
import com.smtpproxy.management.multitenancy.TenantFilter;
import com.smtpproxy.management.security.ApiPrincipal.CustomerUser;
import com.smtpproxy.management.security.ApiPrincipal.OperatorKey;
import com.smtpproxy.management.security.ApiPrincipal.OperatorUser;
import com.smtpproxy.management.security.ApiPrincipal.PolicyReader;
import com.smtpproxy.management.security.ApiPrincipal.Provisioner;
import com.smtpproxy.management.security.ApiPrincipal.TenantKey;
import com.smtpproxy.management.security.ApiPrincipal.UnassignedUser;
import com.smtpproxy.management.security.PortalJwtConfig.PortalJwtDecoderHolder;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collection;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Stateless authentication and the access rules for every endpoint.
 *
 * <p><b>Keys</b> ({@code X-API-Key}), for machines:
 * <ul>
 *   <li><b>Operator key</b> ({@code MANAGEMENT_API_KEY}): full access. Held by owner/sales tooling.</li>
 *   <li><b>Tenant key</b> (issued through {@code /admin/v1/tenants/{id}/api-keys}): what that
 *       tenant's smtp-proxy needs, read-only: its own policy and SMTP credential hashes.</li>
 *   <li><b>Policy-reader key</b> ({@code MANAGEMENT_POLICY_READER_KEY}): {@code GET} any policy.
 *       Held by quarantine-service for release routing. Blank disables it.</li>
 *   <li><b>Provisioner key</b> ({@code MANAGEMENT_PROVISIONER_KEY}, Phase 9b): only
 *       {@code POST /admin/v1/tenants/{id}/api-keys}, to issue the key for the proxy a
 *       tenant-provisioner Job installs. Blank disables it.</li>
 * </ul>
 *
 * <p><b>Logins</b> ({@code Authorization: Bearer}, Phase 9a), for people in the portal; on only
 * when {@code management.auth.jwt.issuer-uri} is set (see {@link PortalJwtConfig}):
 * <ul>
 *   <li><b>Operator user</b> (operator group): same rights as the operator key. The only role,
 *       with that key, that may create or delete customers and proxies ({@code /admin/v1/**},
 *       customer PUT/DELETE) or list all tenants.</li>
 *   <li><b>Customer user</b> (customer-id claim): reads and writes its <em>own</em> tenant only:
 *       its customer record (read), policy (read, write, validate, history, restore, webhook
 *       test send, relay post-quantum check; the policy also holds domains, limits and webhook settings), SMTP users and
 *       quarantine (list, view, headers, release, delete; passed through to quarantine-service,
 *       Phase 9d). Never another tenant, never
 *       provisioning, never the SMTP credential hashes, and not policy DELETE (which would leave
 *       the tenant's proxy without a policy). Also reads its own audit log and policy status
 *       (Phase 9e).</li>
 * </ul>
 * A request may carry a key or a bearer token, not both (400).
 *
 * <p>Health, metrics scrape, OpenAPI paths and the policy JSON Schema are open. Browsers on the
 * origins in {@code management.cors.allowed-origins} may call the API with a bearer token
 * ({@link PortalCors}).
 */
@Configuration
public class SecurityConfig {

    /** Who may pass an endpoint's rule. Tenant-bound kinds only pass for the path's own {@code customerId}. */
    enum Allow { OPERATOR, POLICY_READER, PROVISIONER, OWN_TENANT_KEY, OWN_CUSTOMER_USER, ANY_AUTHENTICATED }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http,
                                           @Value("${management.api.key:}") String adminKey,
                                           @Value("${management.api.policy-reader-key:}") String readerKey,
                                           @Value("${management.api.provisioner-key:}") String provisionerKey,
                                           @Value("${management.cors.allowed-origins:}") String corsOrigins,
                                           TenantApiKeyService tenantKeys,
                                           PortalJwtDecoderHolder jwt,
                                           PortalJwtProperties jwtProps) throws Exception {
        ApiKeyFilter apiKeyFilter = new ApiKeyFilter(requireKey(adminKey), readerKey, provisionerKey, tenantKeys);
        String policy = "/api/v1/policies/{customerId}";
        String smtpUsers = "/api/v1/customers/{customerId}/smtp-users";
        String quarantine = "/api/v1/quarantine/{customerId}";
        http
                // Before authentication, so preflights from an allowed portal origin are answered.
                .cors(c -> c.configurationSource(PortalCors.source(corsOrigins)))
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(reg -> reg
                        .requestMatchers("/actuator/health", "/actuator/health/**",
                                "/actuator/info", "/actuator/prometheus",
                                "/v3/api-docs/**", "/swagger-ui/**", "/swagger-ui.html",
                                "/error").permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/v1/schemas/**").permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/v1/me").access(allow(Allow.ANY_AUTHENTICATED))

                        // Policy: the proxy's tenant key and the reader read it; customer users manage it.
                        .requestMatchers(HttpMethod.GET, policy)
                                .access(allow(Allow.OPERATOR, Allow.OWN_TENANT_KEY, Allow.POLICY_READER,
                                        Allow.OWN_CUSTOMER_USER))
                        .requestMatchers(HttpMethod.PUT, policy).access(operatorOrCustomerUser())
                        .requestMatchers(HttpMethod.POST, policy + "/validate").access(operatorOrCustomerUser())
                        .requestMatchers(HttpMethod.GET, policy + "/versions", policy + "/versions/{version}")
                                .access(operatorOrCustomerUser())
                        .requestMatchers(HttpMethod.POST, policy + "/versions/{version}/restore")
                                .access(operatorOrCustomerUser())
                        .requestMatchers(HttpMethod.POST, policy + "/webhook/test").access(operatorOrCustomerUser())
                        .requestMatchers(HttpMethod.POST, policy + "/relay/pqc-check").access(operatorOrCustomerUser())
                        // Applied vs. current version (9e).
                        .requestMatchers(HttpMethod.GET, policy + "/status").access(operatorOrCustomerUser())

                        // SMTP users: hashes for the proxy only; management for customer users.
                        .requestMatchers(HttpMethod.GET, smtpUsers + "/credentials")
                                .access(allow(Allow.OPERATOR, Allow.OWN_TENANT_KEY))
                        .requestMatchers(HttpMethod.GET, smtpUsers).access(operatorOrCustomerUser())

                        // Tenant key check for shared services (ai-gateway, 10a): only the key itself.
                        .requestMatchers(HttpMethod.GET, "/api/v1/customers/{customerId}/key-check")
                                .access(allow(Allow.OWN_TENANT_KEY))
                        .requestMatchers(HttpMethod.POST, smtpUsers).access(operatorOrCustomerUser())
                        .requestMatchers(HttpMethod.PUT, smtpUsers + "/{username}/password")
                                .access(operatorOrCustomerUser())
                        .requestMatchers(HttpMethod.DELETE, smtpUsers + "/{username}")
                                .access(operatorOrCustomerUser())

                        // Quarantine, passed through to quarantine-service (9d). No tenant key: proxies
                        // talk to quarantine-service directly.
                        .requestMatchers(HttpMethod.GET, quarantine, quarantine + "/{id}", quarantine + "/{id}/headers")
                                .access(operatorOrCustomerUser())
                        .requestMatchers(HttpMethod.POST, quarantine + "/{id}/release", quarantine + "/release",
                                quarantine + "/delete").access(operatorOrCustomerUser())
                        .requestMatchers(HttpMethod.DELETE, quarantine + "/{id}").access(operatorOrCustomerUser())

                        // Own audit log (9e); the cross-tenant /admin/v1/audit is operator-only.
                        .requestMatchers(HttpMethod.GET, "/api/v1/customers/{customerId}/audit")
                                .access(operatorOrCustomerUser())

                        // AI usage (10e): the gateway reads and reports with the tenant's key; the portal reads.
                        .requestMatchers(HttpMethod.GET, "/api/v1/customers/{customerId}/ai-usage")
                                .access(allow(Allow.OPERATOR, Allow.OWN_TENANT_KEY, Allow.OWN_CUSTOMER_USER))
                        .requestMatchers(HttpMethod.POST, "/api/v1/customers/{customerId}/ai-usage")
                                .access(allow(Allow.OWN_TENANT_KEY))

                        // Sender history (#96): the proxy asks and reports with its tenant key; people
                        // see the counts and may erase it.
                        .requestMatchers(HttpMethod.POST, "/api/v1/customers/{customerId}/sender-history/lookup",
                                "/api/v1/customers/{customerId}/sender-history/observations")
                                .access(allow(Allow.OWN_TENANT_KEY))
                        .requestMatchers(HttpMethod.GET, "/api/v1/customers/{customerId}/sender-history")
                                .access(operatorOrCustomerUser())
                        .requestMatchers(HttpMethod.DELETE, "/api/v1/customers/{customerId}/sender-history")
                                .access(operatorOrCustomerUser())

                        // Own customer record, read-only. List, create/update and delete stay operator-only.
                        .requestMatchers(HttpMethod.GET, "/api/v1/customers/{customerId}")
                                .access(operatorOrCustomerUser())

                        // The provisioner Job issues the key for the proxy it installs (9b).
                        .requestMatchers(HttpMethod.POST, "/admin/v1/tenants/{customerId}/api-keys")
                                .access(allow(Allow.OPERATOR, Allow.PROVISIONER))

                        // Everything else, including /admin/v1/** (provisioning, tenant keys).
                        .anyRequest().hasRole("ADMIN"))
                .addFilterBefore(apiKeyFilter, UsernamePasswordAuthenticationFilter.class)
                // After the bearer filter, so TenantFilter sees portal logins too.
                .addFilterAfter(new TenantFilter(), BearerTokenAuthenticationFilter.class);
        if (jwt.decoder() != null) {
            http.oauth2ResourceServer(o -> o.jwt(j -> j
                    .decoder(jwt.decoder())
                    .jwtAuthenticationConverter(PortalJwtConfig.converter(jwtProps))));
        }
        return http.build();
    }

    /**
     * The operator key has no built-in value: a missing {@code MANAGEMENT_API_KEY} would otherwise
     * hand full access to anyone who knows the default.
     */
    public static String requireKey(String key) {
        if (key == null || key.isBlank()) {
            throw new IllegalStateException(
                    "management.api.key (MANAGEMENT_API_KEY) must be set; there is no default");
        }
        return key;
    }

    private static AuthorizationManager<RequestAuthorizationContext> operatorOrCustomerUser() {
        return allow(Allow.OPERATOR, Allow.OWN_CUSTOMER_USER);
    }

    /** Passes if the caller's principal matches one of {@code kinds}. */
    static AuthorizationManager<RequestAuthorizationContext> allow(Allow... kinds) {
        Set<Allow> allowed = EnumSet.copyOf(List.of(kinds));
        return (Supplier<Authentication> auth, RequestAuthorizationContext ctx) -> {
            Authentication a = auth.get();
            if (a == null || !a.isAuthenticated() || !(a.getPrincipal() instanceof ApiPrincipal p)) {
                return new AuthorizationDecision(false);
            }
            String pathTenant = ctx.getVariables().get("customerId");
            boolean ok = switch (p) {
                case OperatorKey k -> allowed.contains(Allow.OPERATOR);
                case OperatorUser u -> allowed.contains(Allow.OPERATOR);
                case PolicyReader r -> allowed.contains(Allow.POLICY_READER);
                case Provisioner r -> allowed.contains(Allow.PROVISIONER);
                case TenantKey t -> allowed.contains(Allow.OWN_TENANT_KEY) && t.customerId().equals(pathTenant);
                case CustomerUser c -> allowed.contains(Allow.OWN_CUSTOMER_USER) && c.customerId().equals(pathTenant);
                case UnassignedUser u -> false;
            };
            return new AuthorizationDecision(ok || allowed.contains(Allow.ANY_AUTHENTICATED));
        };
    }

    /** Characters allowed in an {@code X-Actor} header; anything else is ignored. */
    private static final Pattern ACTOR_LABEL = Pattern.compile("^[A-Za-z0-9._@+-]{1,100}$");

    /**
     * The name recorded as the author of a change in audit history.
     *
     * <ul>
     *   <li>Operator key: {@code operator}, or {@code operator:<X-Actor>} when the shared-key
     *       caller names the person (a plain label, {@code [A-Za-z0-9._@+-]{1,100}}).</li>
     *   <li>Operator login: {@code operator:<username>} from the token. {@code X-Actor} is
     *       ignored: the token already says who it is.</li>
     *   <li>Customer login: {@code user:<username>}.</li>
     * </ul>
     */
    public static String actorOf(Authentication auth, String actorHeader) {
        if (auth == null || !(auth.getPrincipal() instanceof ApiPrincipal p)) return "anonymous";
        return switch (p) {
            case OperatorKey k -> actorHeader != null && ACTOR_LABEL.matcher(actorHeader).matches()
                    ? "operator:" + actorHeader : "operator";
            case OperatorUser u -> "operator:" + u.username();
            case CustomerUser c -> "user:" + c.username();
            case TenantKey t -> "tenant:" + t.customerId();
            case PolicyReader r -> "policy-reader";
            case Provisioner r -> "provisioner";
            case UnassignedUser u -> "unassigned:" + u.username();
        };
    }

    /** The current request's principal, or null. */
    public static ApiPrincipal currentPrincipal() {
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        return a != null && a.isAuthenticated() && a.getPrincipal() instanceof ApiPrincipal p ? p : null;
    }

    private static class ApiKeyFilter extends OncePerRequestFilter {
        private final byte[] adminKey;
        private final byte[] readerKey;        // null: no reader key configured
        private final byte[] provisionerKey;   // null: no provisioner key configured
        private final TenantApiKeyService tenantKeys;

        ApiKeyFilter(String adminKey, String readerKey, String provisionerKey, TenantApiKeyService tenantKeys) {
            this.adminKey = adminKey.getBytes(StandardCharsets.UTF_8);
            this.readerKey = bytesOrNull(readerKey);
            this.provisionerKey = bytesOrNull(provisionerKey);
            this.tenantKeys = tenantKeys;
        }

        private static byte[] bytesOrNull(String key) {
            return key == null || key.isBlank() ? null : key.getBytes(StandardCharsets.UTF_8);
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            String presented = request.getHeader("X-API-Key");
            if (presented != null && !presented.isEmpty()) {
                String authz = request.getHeader(HttpHeaders.AUTHORIZATION);
                if (authz != null && authz.regionMatches(true, 0, "Bearer ", 0, 7)) {
                    // Which identity would win depends on filter order; refuse rather than guess.
                    response.sendError(HttpServletResponse.SC_BAD_REQUEST,
                            "send either X-API-Key or a bearer token, not both");
                    return;
                }
                byte[] presentedBytes = presented.getBytes(StandardCharsets.UTF_8);
                if (MessageDigest.isEqual(adminKey, presentedBytes)) {
                    authenticate(new OperatorKey(), "ROLE_ADMIN");
                } else if (readerKey != null && MessageDigest.isEqual(readerKey, presentedBytes)) {
                    authenticate(new PolicyReader(), "ROLE_POLICY_READER");
                } else if (provisionerKey != null && MessageDigest.isEqual(provisionerKey, presentedBytes)) {
                    authenticate(new Provisioner(), "ROLE_PROVISIONER");
                } else {
                    tenantKeys.authenticate(presented)
                            .ifPresent(customerId -> authenticate(new TenantKey(customerId), "ROLE_TENANT"));
                }
            }
            chain.doFilter(request, response);
        }

        private static void authenticate(ApiPrincipal principal, String role) {
            SecurityContextHolder.getContext().setAuthentication(
                    new PrincipalAuthentication(principal, List.of(new SimpleGrantedAuthority(role)), "N/A"));
        }
    }

    /** An authenticated request whose principal is an {@link ApiPrincipal}. */
    public static final class PrincipalAuthentication extends AbstractAuthenticationToken {
        private final ApiPrincipal principal;
        private final Object credentials;

        PrincipalAuthentication(ApiPrincipal principal, Collection<? extends GrantedAuthority> authorities,
                                Object credentials) {
            super(authorities);
            this.principal = principal;
            this.credentials = credentials;
            setAuthenticated(true);
        }
        @Override public Object getCredentials() { return credentials; }
        @Override public ApiPrincipal getPrincipal() { return principal; }
    }
}
