package com.smtpproxy.management.multitenancy;

import com.smtpproxy.common.tenant.TenantContext;
import com.smtpproxy.common.tenant.TenantIds;
import com.smtpproxy.management.security.ApiPrincipal;
import com.smtpproxy.management.security.SecurityConfig;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Sets {@link TenantContext} from the {@code customerId} in tenant-scoped paths, so JPA reads and
 * writes that tenant's schema.
 *
 * <p>Runs after authentication. A caller bound to one tenant (a tenant key or a portal customer
 * user) is refused here with 403 when the path names another tenant, before any tenant schema
 * is touched. The per-endpoint rules in {@link SecurityConfig} check the same thing again.
 */
public class TenantFilter extends OncePerRequestFilter {

    private static final AntPathMatcher MATCHER = new AntPathMatcher();

    private static final List<String> TENANT_SCOPED_PATTERNS = List.of(
            "/api/v1/policies/{customerId}",
            "/api/v1/policies/{customerId}/**",
            "/api/v1/customers/{customerId}/smtp-users",
            "/api/v1/customers/{customerId}/smtp-users/**",
            // Audit entries are in public, but the same format and own-tenant checks (9e).
            "/api/v1/customers/{customerId}/audit",
            // AI usage is in public too; the context lets a budget alert read the tenant's webhook (10e).
            "/api/v1/customers/{customerId}/ai-usage",
            // Sender history for the BEC checks, in the tenant schema (#96).
            "/api/v1/customers/{customerId}/sender-history",
            "/api/v1/customers/{customerId}/sender-history/**",
            // No tenant schema here (passed through to quarantine-service, 9d), but the same
            // format and own-tenant checks.
            "/api/v1/quarantine/{customerId}",
            "/api/v1/quarantine/{customerId}/**"
    );

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = request.getRequestURI();
        String customerId = extractCustomerId(path);
        if (customerId == null) {
            chain.doFilter(request, response);
            return;
        }
        if (!TenantIds.CUSTOMER_ID_PATTERN.matcher(customerId).matches()) {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST,
                    "customerId must match " + TenantIds.CUSTOMER_ID_PATTERN.pattern());
            return;
        }
        ApiPrincipal caller = SecurityConfig.currentPrincipal();
        if (caller != null && caller.boundCustomerId() != null && !caller.boundCustomerId().equals(customerId)) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN);
            return;
        }
        try {
            TenantContext.set(customerId);
            chain.doFilter(request, response);
        } finally {
            TenantContext.clear();
        }
    }

    private static String extractCustomerId(String path) {
        for (String pattern : TENANT_SCOPED_PATTERNS) {
            if (MATCHER.match(pattern, path)) {
                return MATCHER.extractUriTemplateVariables(pattern, path).get("customerId");
            }
        }
        return null;
    }
}
