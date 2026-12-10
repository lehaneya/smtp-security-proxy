package com.smtpproxy.quarantine.multitenancy;

import com.smtpproxy.common.tenant.TenantContext;
import com.smtpproxy.common.tenant.TenantIds;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

public class TenantFilter extends OncePerRequestFilter {

    private static final AntPathMatcher MATCHER = new AntPathMatcher();

    private static final List<String> TENANT_SCOPED_PATTERNS = List.of(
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
