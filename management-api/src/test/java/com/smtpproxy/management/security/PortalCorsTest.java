package com.smtpproxy.management.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PortalCorsTest {

    @Test
    void acceptsBareOrigins() {
        assertThat(PortalCors.parseOrigins(" https://portal.example.com , http://localhost:5173,")).containsExactly(
                "https://portal.example.com", "http://localhost:5173");
        assertThat(PortalCors.parseOrigins("")).isEmpty();
        assertThat(PortalCors.parseOrigins(null)).isEmpty();
    }

    @Test
    void refusesWildcardsPathsAndOtherSchemes() {
        for (String bad : new String[]{"*", "https://*.example.com", "https://portal.example.com/",
                "https://portal.example.com/app", "portal.example.com", "ftp://portal.example.com",
                "https://user@portal.example.com", "https://portal.example.com?x=1", "null"}) {
            assertThatThrownBy(() -> PortalCors.parseOrigins(bad)).as(bad)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("is not an origin");
        }
    }
}
