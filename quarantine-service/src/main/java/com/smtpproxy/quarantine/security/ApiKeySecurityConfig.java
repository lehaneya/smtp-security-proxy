package com.smtpproxy.quarantine.security;

import com.smtpproxy.quarantine.multitenancy.TenantFilter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;

@Configuration
public class ApiKeySecurityConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http,
                                           @Value("${quarantine.api.key:}") String apiKey) throws Exception {
        ApiKeyFilter apiKeyFilter = new ApiKeyFilter(requireKey(apiKey));
        http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(reg -> reg
                        .requestMatchers("/actuator/health", "/actuator/health/**",
                                "/actuator/info", "/actuator/prometheus",
                                "/error").permitAll()
                        .anyRequest().authenticated())
                .addFilterBefore(apiKeyFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterAfter(new TenantFilter(), ApiKeyFilter.class);
        return http.build();
    }

    /**
     * The service has no built-in key: a missing {@code QUARANTINE_API_KEY} would otherwise
     * leave every tenant's quarantine behind a well-known value.
     */
    public static String requireKey(String key) {
        if (key == null || key.isBlank()) {
            throw new IllegalStateException(
                    "quarantine.api.key (QUARANTINE_API_KEY) must be set; there is no default");
        }
        return key;
    }

    private static class ApiKeyFilter extends OncePerRequestFilter {
        private final byte[] expected;

        ApiKeyFilter(String expected) { this.expected = expected.getBytes(StandardCharsets.UTF_8); }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            String presented = request.getHeader("X-API-Key");
            // Constant-time comparison: response timing must not reveal how much of a key matched.
            if (presented != null
                    && MessageDigest.isEqual(presented.getBytes(StandardCharsets.UTF_8), expected)) {
                SecurityContextHolder.getContext().setAuthentication(new ApiKeyAuthentication());
            }
            chain.doFilter(request, response);
        }
    }

    private static class ApiKeyAuthentication extends AbstractAuthenticationToken {
        ApiKeyAuthentication() {
            super(List.of(new SimpleGrantedAuthority("ROLE_API")));
            setAuthenticated(true);
        }
        @Override public Object getCredentials() { return "N/A"; }
        @Override public Object getPrincipal() { return "api-key"; }
    }
}
