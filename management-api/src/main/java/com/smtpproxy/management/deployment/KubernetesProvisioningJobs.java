package com.smtpproxy.management.deployment;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;

/**
 * {@link ProvisioningJobs} on the Kubernetes API, called directly with the JDK {@link HttpClient}
 * and this pod's ServiceAccount token (no client library). The API pod only needs
 * {@code create/get} on Jobs and {@code list} on Pods in the Jobs' namespace; every right to
 * change the cluster or AWS belongs to the Jobs' own ServiceAccount.
 */
public class KubernetesProvisioningJobs implements ProvisioningJobs {

    static final String APP_LABEL = "tenant-provisioner";

    private final ProvisioningProperties props;
    private final String namespace;
    private volatile HttpClient http;   // built on first use, so startup doesn't need the cluster CA
    private final ObjectMapper json = new ObjectMapper();

    public KubernetesProvisioningJobs(ProvisioningProperties props) {
        this.props = props;
        this.namespace = resolveNamespace(props);
    }

    private HttpClient http() {
        HttpClient c = http;
        if (c == null) {
            synchronized (this) {
                if (http == null) {
                    http = HttpClient.newBuilder()
                            .connectTimeout(Duration.ofSeconds(5))
                            .sslContext(props.apiServer().startsWith("https:") ? sslContext(props.caPath()) : defaultSsl())
                            .build();
                }
                c = http;
            }
        }
        return c;
    }

    public String namespace() { return namespace; }

    @Override
    public void start(JobRequest r) {
        String body = jobManifest(r).toString();
        HttpResponse<String> resp = send(HttpRequest.newBuilder(uri("/apis/batch/v1/namespaces/" + namespace + "/jobs"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body)));
        if (resp.statusCode() != 201) {
            throw new IllegalStateException("Kubernetes refused Job " + r.jobName() + ": HTTP "
                    + resp.statusCode() + " " + abbreviate(resp.body()));
        }
    }

    @Override
    public JobState state(String jobName) {
        HttpResponse<String> resp = send(HttpRequest.newBuilder(
                uri("/apis/batch/v1/namespaces/" + namespace + "/jobs/" + jobName)).GET());
        if (resp.statusCode() == 404) return new JobState(Phase.NOT_FOUND, null);
        if (resp.statusCode() != 200) {
            throw new IllegalStateException("reading Job " + jobName + ": HTTP " + resp.statusCode());
        }
        JsonNode status = read(resp.body()).path("status");
        Phase phase;
        if (status.path("succeeded").asInt(0) > 0) {
            phase = Phase.SUCCEEDED;
        } else if (status.path("failed").asInt(0) > 0 || hasCondition(status, "Failed")) {
            phase = Phase.FAILED;
        } else {
            return new JobState(Phase.RUNNING, null);
        }
        return new JobState(phase, terminationMessage(jobName));
    }

    /** The container's termination message: the script's last line, or the log tail on error. */
    private String terminationMessage(String jobName) {
        String selector = URLEncoder.encode("job-name=" + jobName, StandardCharsets.UTF_8);
        HttpResponse<String> resp = send(HttpRequest.newBuilder(
                uri("/api/v1/namespaces/" + namespace + "/pods?labelSelector=" + selector)).GET());
        if (resp.statusCode() != 200) return null;
        String latest = null;
        for (JsonNode pod : read(resp.body()).path("items")) {
            for (JsonNode cs : pod.path("status").path("containerStatuses")) {
                JsonNode msg = cs.path("state").path("terminated").path("message");
                if (msg.isTextual() && !msg.asText().isBlank()) latest = msg.asText().strip();
            }
        }
        return latest;
    }

    ObjectNode jobManifest(JobRequest r) {
        ObjectNode job = json.createObjectNode();
        job.put("apiVersion", "batch/v1");
        job.put("kind", "Job");
        ObjectNode meta = job.putObject("metadata");
        meta.put("name", r.jobName());
        meta.put("namespace", namespace);
        labels(meta.putObject("labels"), r);

        ObjectNode spec = job.putObject("spec");
        spec.put("backoffLimit", 0);   // a retry is a new PUT/DELETE, so each attempt has one outcome
        spec.put("activeDeadlineSeconds", props.jobDeadlineSeconds());
        spec.put("ttlSecondsAfterFinished", props.jobTtlSeconds());
        ObjectNode template = spec.putObject("template");
        labels(template.putObject("metadata").putObject("labels"), r);
        ObjectNode pod = template.putObject("spec");
        pod.put("serviceAccountName", props.serviceAccount());
        pod.put("restartPolicy", "Never");
        ObjectNode podSec = pod.putObject("securityContext");
        podSec.put("runAsNonRoot", true);
        podSec.put("runAsUser", 10001);
        podSec.put("runAsGroup", 10001);
        podSec.putObject("seccompProfile").put("type", "RuntimeDefault");

        ObjectNode c = pod.putArray("containers").addObject();
        c.put("name", "provisioner");
        c.put("image", props.image());
        c.put("imagePullPolicy", "Always");
        c.putArray("args").add(r.action() == Action.UP ? "up" : "down");
        c.put("terminationMessagePolicy", "FallbackToLogsOnError");
        c.putArray("envFrom").addObject().putObject("configMapRef").put("name", props.configMap());
        ArrayNode env = c.putArray("env");
        r.env().forEach((k, v) -> env.addObject().put("name", k).put("value", v));
        ObjectNode keyRef = env.addObject().put("name", "PROVISIONER_KEY")
                .putObject("valueFrom").putObject("secretKeyRef");
        keyRef.put("name", props.keySecret());
        keyRef.put("key", props.keySecretKey());
        ObjectNode sec = c.putObject("securityContext");
        sec.put("allowPrivilegeEscalation", false);
        sec.putObject("capabilities").putArray("drop").add("ALL");
        ObjectNode res = c.putObject("resources");
        res.putObject("requests").put("cpu", "50m").put("memory", "128Mi");
        res.putObject("limits").put("memory", "512Mi");
        return job;
    }

    private static void labels(ObjectNode labels, JobRequest r) {
        labels.put("app", APP_LABEL);
        labels.put("smtp-proxy/customer", r.customerId().replace('_', '-'));
        labels.put("smtp-proxy/action", r.action().name().toLowerCase());
    }

    private static boolean hasCondition(JsonNode status, String type) {
        for (JsonNode c : status.path("conditions")) {
            if (type.equals(c.path("type").asText()) && "True".equals(c.path("status").asText())) return true;
        }
        return false;
    }

    private HttpResponse<String> send(HttpRequest.Builder b) {
        try {
            b.timeout(Duration.ofSeconds(15));
            String token = readToken();
            if (token != null) b.header("Authorization", "Bearer " + token);
            return http().send(b.build(), HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new IllegalStateException("Kubernetes API unreachable: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted", e);
        }
    }

    private String readToken() throws IOException {
        Path p = Path.of(props.tokenPath());
        return Files.isReadable(p) ? Files.readString(p).strip() : null;
    }

    private URI uri(String path) {
        return URI.create(props.apiServer().replaceAll("/+$", "") + path);
    }

    private JsonNode read(String body) {
        try {
            return json.readTree(body);
        } catch (IOException e) {
            throw new IllegalStateException("unparseable Kubernetes response", e);
        }
    }

    private static String abbreviate(String s) {
        return s == null ? "" : s.length() <= 500 ? s : s.substring(0, 500) + "…";
    }

    private static String resolveNamespace(ProvisioningProperties props) {
        if (props.namespace() != null && !props.namespace().isBlank()) return props.namespace().trim();
        Path p = Path.of(props.tokenPath()).resolveSibling("namespace");
        try {
            return Files.readString(p).strip();
        } catch (IOException e) {
            throw new IllegalStateException("management.provisioning.namespace is blank and " + p
                    + " is unreadable; set PROVISIONING_NAMESPACE", e);
        }
    }

    private static SSLContext sslContext(String caPath) {
        try (InputStream in = Files.newInputStream(Path.of(caPath))) {
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            int i = 0;
            for (Certificate cert : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                ks.setCertificateEntry("k8s-ca-" + i++, cert);
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ks);
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, tmf.getTrustManagers(), null);
            return ctx;
        } catch (Exception e) {
            throw new IllegalStateException("cannot load Kubernetes CA from " + caPath, e);
        }
    }

    private static SSLContext defaultSsl() {
        try {
            return SSLContext.getDefault();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
