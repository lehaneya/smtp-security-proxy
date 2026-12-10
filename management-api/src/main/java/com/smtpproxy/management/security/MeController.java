package com.smtpproxy.management.security;

import com.smtpproxy.management.security.ApiPrincipal.CustomerUser;
import com.smtpproxy.management.security.ApiPrincipal.OperatorUser;
import com.smtpproxy.management.security.ApiPrincipal.UnassignedUser;
import com.fasterxml.jackson.annotation.JsonInclude;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * {@code GET /api/v1/me}: who the caller is, so the portal can pick its screens without decoding
 * the token itself. Operators see the operator routes; a customer user is sent to its own
 * tenant; {@code NONE} means the login works but the account isn't assigned to anything yet.
 */
@RestController
public class MeController {

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Me(ApiPrincipal.Role role, String customerId, String username) {}

    @GetMapping("/api/v1/me")
    public ResponseEntity<Me> me() {
        ApiPrincipal p = SecurityConfig.currentPrincipal();
        String username = switch (p) {
            case OperatorUser u -> u.username();
            case CustomerUser c -> c.username();
            case UnassignedUser u -> u.username();
            case null, default -> null;
        };
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(new Me(p == null ? ApiPrincipal.Role.NONE : p.role(),
                        p == null ? null : p.boundCustomerId(), username));
    }
}
