package com.smtpproxy.ai.auth;

import com.smtpproxy.common.tenant.TenantIds;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Authenticates every {@code /v1/**} call: {@code X-Customer-Id} names the tenant and
 * {@code X-API-Key} must be that tenant's live key. The verified tenant id is put in the
 * {@value #TENANT_ATTRIBUTE} request attribute; nothing downstream reads the header itself.
 */
public class TenantKeyFilter extends OncePerRequestFilter {

    public static final String TENANT_ATTRIBUTE = "ai.tenant";
    /** The verified tenant key, for calls the gateway makes to the management API on the tenant's behalf (10e). */
    public static final String KEY_ATTRIBUTE = "ai.tenantKey";
    private static final Logger log = LoggerFactory.getLogger(TenantKeyFilter.class);

    private final TenantKeyVerifier verifier;

    public TenantKeyFilter(TenantKeyVerifier verifier) {
        this.verifier = verifier;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith("/v1/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String tenant = request.getHeader("X-Customer-Id");
        String key = request.getHeader("X-API-Key");
        if (tenant == null || !TenantIds.CUSTOMER_ID_PATTERN.matcher(tenant).matches() || key == null) {
            error(response, 401, "UNAUTHENTICATED");
            return;
        }
        try {
            if (!verifier.verify(tenant, key)) {
                log.warn("refused tenant key for {}", tenant);
                error(response, 401, "UNAUTHENTICATED");
                return;
            }
        } catch (TenantKeyVerifier.Unavailable e) {
            log.error("cannot verify tenant key for {}: {}", tenant, e.getMessage());
            error(response, 503, "KEY_CHECK_UNAVAILABLE");
            return;
        }
        request.setAttribute(TENANT_ATTRIBUTE, tenant);
        request.setAttribute(KEY_ATTRIBUTE, key);
        chain.doFilter(request, response);
    }

    private static void error(HttpServletResponse response, int status, String code) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"" + code + "\"}");
    }
}
