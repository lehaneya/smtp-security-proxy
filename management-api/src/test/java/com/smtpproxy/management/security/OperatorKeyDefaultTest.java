package com.smtpproxy.management.security;

import org.junit.jupiter.api.Test;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.core.env.PropertySource;
import org.springframework.core.env.PropertySourcesPropertyResolver;
import org.springframework.core.io.ClassPathResource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Test plan SEC-09 (#54): management-api has no built-in operator key. */
class OperatorKeyDefaultTest {

    @Test
    void requireKeyRefusesMissingOrBlank() {
        assertThatThrownBy(() -> SecurityConfig.requireKey(null))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("MANAGEMENT_API_KEY");
        assertThatThrownBy(() -> SecurityConfig.requireKey("")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> SecurityConfig.requireKey("  ")).isInstanceOf(IllegalStateException.class);
        assertThat(SecurityConfig.requireKey("a-real-key")).isEqualTo("a-real-key");
    }

    /** With no env var set, application.yml must not supply a key of its own. */
    @Test
    void applicationYmlHasNoDefaultKeys() throws Exception {
        List<PropertySource<?>> yaml = new YamlPropertySourceLoader()
                .load("application", new ClassPathResource("application.yml"));
        MutablePropertySources sources = new MutablePropertySources();
        yaml.forEach(sources::addLast);
        PropertySourcesPropertyResolver resolver = new PropertySourcesPropertyResolver(sources);
        assertThat(resolver.getProperty("management.api.key")).isNullOrEmpty();
        assertThat(resolver.getProperty("quarantine.admin.apiKey")).isNullOrEmpty();
    }
}
