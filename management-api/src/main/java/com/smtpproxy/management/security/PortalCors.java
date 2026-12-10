package com.smtpproxy.management.security;

import org.springframework.http.HttpHeaders;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * CORS for the customer portal (Phase 9c), from {@code management.cors.allowed-origins}
 * ({@code PORTAL_CORS_ALLOWED_ORIGINS}): a comma-separated list of exact origins such as
 * {@code https://portal.example.com}. Blank (the default) allows no cross-origin calls; the lean
 * deployment serves the portal from the API's own host and needs none.
 *
 * <ul>
 *   <li>Each entry must be a bare {@code http(s)://host[:port]} origin. {@code *}, paths and
 *       anything else fail startup, so a typo can't quietly open the API to every site.</li>
 *   <li>Browsers may send only {@code Authorization} (the portal's bearer token),
 *       {@code Content-Type}, {@code If-Match} and {@code If-None-Match}. {@code X-API-Key} is
 *       deliberately not allowed: keys are for machines and never belong in a browser.</li>
 *   <li>No credentials mode: the token travels in a header, never in a cookie.</li>
 *   <li>{@code ETag}, {@code X-Policy-Version}, {@code Location} and {@code Retry-After} are
 *       readable by the portal, for {@code If-Match}, version display and back-off.</li>
 * </ul>
 */
final class PortalCors {

    static final List<String> ALLOWED_METHODS = List.of("GET", "POST", "PUT", "DELETE");
    static final List<String> ALLOWED_HEADERS = List.of(
            HttpHeaders.AUTHORIZATION, HttpHeaders.CONTENT_TYPE, HttpHeaders.IF_MATCH, HttpHeaders.IF_NONE_MATCH);
    static final List<String> EXPOSED_HEADERS = List.of(
            HttpHeaders.ETAG, "X-Policy-Version", HttpHeaders.LOCATION, HttpHeaders.RETRY_AFTER);

    private PortalCors() {}

    static CorsConfigurationSource source(String allowedOrigins) {
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        List<String> origins = parseOrigins(allowedOrigins);
        if (origins.isEmpty()) {
            return source;   // no mapping: no CORS headers, preflights are refused
        }
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOrigins(origins);
        config.setAllowedMethods(ALLOWED_METHODS);
        config.setAllowedHeaders(ALLOWED_HEADERS);
        config.setExposedHeaders(EXPOSED_HEADERS);
        config.setAllowCredentials(false);
        config.setMaxAge(Duration.ofHours(1));
        source.registerCorsConfiguration("/api/**", config);
        source.registerCorsConfiguration("/admin/**", config);
        return source;
    }

    /** @throws IllegalArgumentException for anything that isn't a bare http(s) origin */
    static List<String> parseOrigins(String value) {
        List<String> out = new ArrayList<>();
        if (value == null || value.isBlank()) return out;
        for (String raw : value.split(",")) {
            String origin = raw.trim();
            if (origin.isEmpty()) continue;
            if (!isBareOrigin(origin)) {
                throw new IllegalArgumentException("management.cors.allowed-origins: '" + origin
                        + "' is not an origin; use scheme://host[:port], e.g. https://portal.example.com"
                        + " (no '*', path or trailing slash)");
            }
            out.add(origin);
        }
        return List.copyOf(out);
    }

    private static boolean isBareOrigin(String origin) {
        try {
            URI u = new URI(origin);
            String scheme = u.getScheme();
            return ("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme))
                    && u.getHost() != null && !u.getHost().contains("*")
                    && u.getRawUserInfo() == null
                    && (u.getRawPath() == null || u.getRawPath().isEmpty())
                    && u.getRawQuery() == null && u.getRawFragment() == null;
        } catch (Exception e) {
            return false;
        }
    }
}
