package com.smtpproxy.policy;

import com.smtpproxy.common.model.CustomerPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

class PolicyRefreshServiceTest {

    /** Nothing listens here, so the API call fails fast with a connection error. */
    private static final String DEAD_API = "http://127.0.0.1:9/policy";

    @Test
    void emptyHolderIsFilledFromFileWhenApiIsDown(@TempDir Path tmp) throws Exception {
        Path file = writePolicy(tmp, 3);
        PolicyHolder holder = new PolicyHolder(null);

        PolicyRefreshService service = new PolicyRefreshService(holder, DEAD_API, file, Duration.ofSeconds(60));
        assertThat(service.appliedVersion()).isZero();
        service.refreshNow();

        assertThat(holder.current()).isNotNull();
        assertThat(holder.current().version()).isEqualTo(3);
        assertThat(service.appliedVersion()).as("a file policy reports its own version").isEqualTo(3);
    }

    @Test
    void loadedPolicyIsNotReplacedByFileWhenApiIsDown(@TempDir Path tmp) throws Exception {
        Path file = writePolicy(tmp, 1);
        PolicyHolder holder = new PolicyHolder(null);
        PolicyRefreshService service = new PolicyRefreshService(holder, null, file, Duration.ofSeconds(60));
        service.refreshNow();
        CustomerPolicy fromApi = holder.current();   // stands in for a newer policy from the API

        writePolicy(tmp, 2);                          // stale ConfigMap changes underneath
        new PolicyRefreshService(holder, DEAD_API, file, Duration.ofSeconds(60)).refreshNow();

        assertThat(holder.current()).isSameAs(fromApi);
    }

    @Test
    void invalidFileLeavesHolderEmptyAndALaterFixLoads(@TempDir Path tmp) throws Exception {
        Path file = tmp.resolve("policy.yaml");
        Files.writeString(file, "customerId: [this is not valid");
        PolicyHolder holder = new PolicyHolder(null);
        PolicyRefreshService service = new PolicyRefreshService(holder, null, file, Duration.ofSeconds(60));

        service.refreshNow();
        assertThat(holder.current()).isNull();

        writePolicy(tmp, 5);
        service.refreshNow();
        assertThat(holder.current().version()).isEqualTo(5);
    }

    @Test
    void contentTypeSelectsParser() {
        assertThat(PolicyYamlLoader.isJson("application/json")).isTrue();
        assertThat(PolicyYamlLoader.isJson("application/json;charset=UTF-8")).isTrue();
        assertThat(PolicyYamlLoader.isJson("application/vnd.policy+json")).isTrue();
        assertThat(PolicyYamlLoader.isJson("application/yaml")).isFalse();
        assertThat(PolicyYamlLoader.isJson(null)).isFalse();
    }

    private static Path writePolicy(Path dir, int version) throws Exception {
        Path file = dir.resolve("policy.yaml");
        Files.writeString(file, """
                customerId: dev
                version: %d
                scanning:
                  tika: { enabled: true }
                relay: { upstreamHost: localhost, upstreamPort: 25 }
                """.formatted(version));
        return file;
    }
}
