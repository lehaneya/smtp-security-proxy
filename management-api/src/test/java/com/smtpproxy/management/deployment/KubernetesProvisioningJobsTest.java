package com.smtpproxy.management.deployment;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.smtpproxy.management.deployment.ProvisioningJobs.Action;
import com.smtpproxy.management.deployment.ProvisioningJobs.JobRequest;
import com.smtpproxy.management.deployment.ProvisioningJobs.Phase;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The Job client against a stand-in Kubernetes API server. */
class KubernetesProvisioningJobsTest {

    @TempDir Path dir;
    HttpServer server;
    final List<String> requests = new CopyOnWriteArrayList<>();
    final List<String> authHeaders = new CopyOnWriteArrayList<>();
    final Map<String, String> bodies = new ConcurrentHashMap<>();
    final Map<String, Object[]> responses = new ConcurrentHashMap<>();   // "METHOD path" → {status, body}
    KubernetesProvisioningJobs client;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            String key = ex.getRequestMethod() + " " + ex.getRequestURI();
            requests.add(key);
            authHeaders.add(ex.getRequestHeaders().getFirst("Authorization"));
            bodies.put(key, new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            Object[] r = responses.getOrDefault(key, new Object[] {404, "{}"});
            byte[] out = ((String) r[1]).getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders((Integer) r[0], out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        server.start();
        Path token = dir.resolve("token");
        Files.writeString(token, "sa-token-1\n");
        ProvisioningProperties props = new ProvisioningProperties(true, null, "smtp-prod",
                "ghcr.io/x/tenant-provisioner:abc", null, null, "lean-secrets", null, null,
                "http://127.0.0.1:" + server.getAddress().getPort(), token.toString(), null,
                600, 3600, null, null, null, null, null, null);
        client = new KubernetesProvisioningJobs(props);
    }

    @AfterEach
    void stop() { server.stop(0); }

    @Test
    void startPostsALockedDownOneShotJob() throws Exception {
        responses.put("POST /apis/batch/v1/namespaces/smtp-prod/jobs", new Object[] {201, "{}"});
        client.start(new JobRequest("tp-acme-abc123-up-1", Action.UP, "acme_corp",
                Map.of("CUSTOMER_ID", "acme_corp", "MAIL_HOSTNAME", "mail.acme.test")));

        assertThat(authHeaders).containsExactly("Bearer sa-token-1");
        JsonNode job = new ObjectMapper().readTree(bodies.get("POST /apis/batch/v1/namespaces/smtp-prod/jobs"));
        assertThat(job.at("/metadata/name").asText()).isEqualTo("tp-acme-abc123-up-1");
        assertThat(job.at("/metadata/labels/smtp-proxy~1customer").asText()).isEqualTo("acme-corp");
        assertThat(job.at("/spec/backoffLimit").asInt()).isZero();
        assertThat(job.at("/spec/activeDeadlineSeconds").asInt()).isEqualTo(600);
        assertThat(job.at("/spec/ttlSecondsAfterFinished").asInt()).isEqualTo(3600);
        JsonNode pod = job.at("/spec/template/spec");
        assertThat(pod.at("/serviceAccountName").asText()).isEqualTo("tenant-provisioner");
        assertThat(pod.at("/restartPolicy").asText()).isEqualTo("Never");
        assertThat(pod.at("/securityContext/runAsNonRoot").asBoolean()).isTrue();
        JsonNode c = pod.at("/containers/0");
        assertThat(c.at("/image").asText()).isEqualTo("ghcr.io/x/tenant-provisioner:abc");
        assertThat(c.at("/args/0").asText()).isEqualTo("up");
        assertThat(c.at("/terminationMessagePolicy").asText()).isEqualTo("FallbackToLogsOnError");
        assertThat(c.at("/envFrom/0/configMapRef/name").asText()).isEqualTo("tenant-provisioner-config");
        assertThat(c.at("/securityContext/allowPrivilegeEscalation").asBoolean()).isFalse();
        String env = c.at("/env").toString();
        assertThat(env).contains("\"name\":\"CUSTOMER_ID\",\"value\":\"acme_corp\"")
                .contains("\"name\":\"PROVISIONER_KEY\"")
                .contains("\"secretKeyRef\":{\"name\":\"lean-secrets\",\"key\":\"provisioner-key\"}");
    }

    @Test
    void startReportsARefusal() {
        responses.put("POST /apis/batch/v1/namespaces/smtp-prod/jobs",
                new Object[] {403, "{\"message\":\"jobs.batch is forbidden\"}"});
        assertThatThrownBy(() -> client.start(new JobRequest("j", Action.DOWN, "acme", Map.of())))
                .hasMessageContaining("HTTP 403").hasMessageContaining("forbidden");
    }

    @Test
    void stateReadsJobStatusAndTerminationMessage() {
        String pods = "/api/v1/namespaces/smtp-prod/pods?labelSelector=job-name%3D";
        responses.put("GET /apis/batch/v1/namespaces/smtp-prod/jobs/run", new Object[] {200, "{\"status\":{\"active\":1}}"});
        responses.put("GET /apis/batch/v1/namespaces/smtp-prod/jobs/ok", new Object[] {200, "{\"status\":{\"succeeded\":1}}"});
        responses.put("GET " + pods + "ok", new Object[] {200, """
                {"items":[{"status":{"containerStatuses":[{"state":{"terminated":{"message":"ready on :2525\\n"}}}]}}]}"""});
        responses.put("GET /apis/batch/v1/namespaces/smtp-prod/jobs/bad", new Object[] {200,
                "{\"status\":{\"conditions\":[{\"type\":\"Failed\",\"status\":\"True\",\"reason\":\"DeadlineExceeded\"}]}}"});
        responses.put("GET " + pods + "bad", new Object[] {200, "{\"items\":[]}"});

        assertThat(client.state("run").phase()).isEqualTo(Phase.RUNNING);
        assertThat(client.state("ok")).isEqualTo(new ProvisioningJobs.JobState(Phase.SUCCEEDED, "ready on :2525"));
        assertThat(client.state("bad")).isEqualTo(new ProvisioningJobs.JobState(Phase.FAILED, null));
        assertThat(client.state("gone").phase()).isEqualTo(Phase.NOT_FOUND);
    }
}
