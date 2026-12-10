package com.smtpproxy.quarantine.release;

import com.fasterxml.jackson.databind.json.JsonMapper;
import com.smtpproxy.quarantine.multitenancy.TenantSchemaService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.containers.localstack.LocalStackContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.CreateBucketRequest;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Test plan Q-RELEASE-RACE: releases of one HELD message that arrive together (a double
 * click, two admins, a bulk release overlapping a single one) deliver it exactly once.
 *
 * <p>The upstream takes a while to accept DATA, so every request is past the "is it HELD?"
 * check before the first relay finishes; that is where a check-then-act race shows.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
class ConcurrentReleaseIntegrationTest {

    private static final String KEY = "test-key";
    private static final String CUSTOMER = "racer";
    private static final int PARALLEL = 6;

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("quarantine")
            .withUsername("smtp_proxy")
            .withPassword("smtp_proxy");

    @Container
    static LocalStackContainer localstack = new LocalStackContainer(
            DockerImageName.parse("localstack/localstack:3.4"))
            .withServices(LocalStackContainer.Service.S3);

    /** Messages the slow upstream accepted. */
    static final AtomicInteger delivered = new AtomicInteger();
    static final ServerSocket slowUpstream = startSlowUpstream();

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("quarantine.api.key", () -> KEY);
        registry.add("quarantine.s3.bucket", () -> "race-quarantine");
        registry.add("quarantine.s3.region", () -> localstack.getRegion());
        registry.add("quarantine.s3.endpoint",
                () -> localstack.getEndpointOverride(LocalStackContainer.Service.S3).toString());
        registry.add("quarantine.relay.host", () -> "localhost");
        registry.add("quarantine.relay.port", () -> String.valueOf(slowUpstream.getLocalPort()));
        System.setProperty("aws.accessKeyId", localstack.getAccessKey());
        System.setProperty("aws.secretAccessKey", localstack.getSecretKey());
    }

    @Autowired MockMvc mvc;
    @Autowired TenantSchemaService tenantSchemaService;

    @AfterAll
    static void stopUpstream() throws IOException {
        slowUpstream.close();
    }

    @BeforeEach
    void setup() throws Exception {
        for (String s : tenantSchemaService.listExistingTenantSchemas()) {
            tenantSchemaService.dropSchema(s.substring("tenant_".length()));
        }
        delivered.set(0);
        try (S3Client s3 = S3Client.builder()
                .region(Region.of(localstack.getRegion()))
                .endpointOverride(localstack.getEndpointOverride(LocalStackContainer.Service.S3))
                .credentialsProvider(StaticCredentialsProvider.create(
                        AwsBasicCredentials.create(localstack.getAccessKey(), localstack.getSecretKey())))
                .forcePathStyle(true)
                .build()) {
            s3.createBucket(CreateBucketRequest.builder().bucket("race-quarantine").build());
        } catch (Exception ignored) {
            // already exists
        }
        mvc.perform(post("/admin/v1/tenants/{id}", CUSTOMER).header("X-API-Key", KEY))
                .andExpect(status().isCreated());
    }

    @Test
    void parallelReleasesDeliverExactlyOnce() throws Exception {
        String id = quarantine();

        List<Integer> codes = runTogether(() -> mvc.perform(
                        post("/api/v1/quarantine/{c}/{id}/release", CUSTOMER, id).header("X-API-Key", KEY))
                .andReturn().getResponse().getStatus());

        assertThat(codes).as("one 200, the rest 409").containsOnlyOnce(200);
        assertThat(codes).filteredOn(c -> c != 200).containsOnly(409);
        Thread.sleep(500);
        assertThat(delivered.get()).as("deliveries upstream").isEqualTo(1);
        mvc.perform(get("/api/v1/quarantine/{c}/{id}", CUSTOMER, id).header("X-API-Key", KEY))
                .andExpect(jsonPath("$.status").value("RELEASED"));
    }

    @Test
    void bulkAndSingleReleaseOfTheSameMessageDeliverOnce() throws Exception {
        String id = quarantine();
        String bulkBody = "{\"ids\": [\"" + id + "\"]}";

        AtomicInteger turn = new AtomicInteger();
        runTogether(() -> turn.getAndIncrement() % 2 == 0
                ? mvc.perform(post("/api/v1/quarantine/{c}/{id}/release", CUSTOMER, id)
                        .header("X-API-Key", KEY)).andReturn().getResponse().getStatus()
                : mvc.perform(post("/api/v1/quarantine/{c}/release", CUSTOMER)
                        .header("X-API-Key", KEY).contentType(MediaType.APPLICATION_JSON)
                        .content(bulkBody)).andReturn().getResponse().getStatus());

        Thread.sleep(500);
        assertThat(delivered.get()).as("deliveries upstream").isEqualTo(1);
    }

    @Test
    void aFailedReleaseLeavesTheMessageHeldForARetry() throws Exception {
        String id = quarantine();
        failNextDelivery.set(true);

        mvc.perform(post("/api/v1/quarantine/{c}/{id}/release", CUSTOMER, id).header("X-API-Key", KEY))
                .andExpect(status().isBadGateway());
        mvc.perform(get("/api/v1/quarantine/{c}/{id}", CUSTOMER, id).header("X-API-Key", KEY))
                .andExpect(jsonPath("$.status").value("HELD"));

        mvc.perform(post("/api/v1/quarantine/{c}/{id}/release", CUSTOMER, id).header("X-API-Key", KEY))
                .andExpect(status().isOk());
        assertThat(delivered.get()).isEqualTo(1);
    }

    private List<Integer> runTogether(Callable<Integer> call) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(PARALLEL);
        CountDownLatch go = new CountDownLatch(1);
        List<Future<Integer>> futures = new ArrayList<>();
        for (int i = 0; i < PARALLEL; i++) {
            futures.add(pool.submit(() -> {
                go.await();
                return call.call();
            }));
        }
        go.countDown();
        List<Integer> codes = new ArrayList<>();
        for (Future<Integer> f : futures) codes.add(f.get());
        pool.shutdown();
        return codes;
    }

    private String quarantine() throws Exception {
        String raw = "From: s@internet.test\r\nTo: a@acme.test\r\nSubject: Held\r\n\r\nbody\r\n";
        String body = """
                {"sender": "s@internet.test", "recipients": ["a@acme.test"], "subject": "Held",
                 "matchedRule": "r", "scanResultsJson": "[]", "sizeBytes": %d,
                 "rawMessageBase64": "%s", "direction": "INBOUND"}
                """.formatted(raw.length(), Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8)));
        String resp = mvc.perform(post("/api/v1/quarantine/{id}", CUSTOMER).header("X-API-Key", KEY)
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return JsonMapper.builder().build().readTree(resp).get("id").asText();
    }

    // ---- an upstream MTA that takes 400 ms to accept each message ------------------------

    static final java.util.concurrent.atomic.AtomicBoolean failNextDelivery =
            new java.util.concurrent.atomic.AtomicBoolean();

    static ServerSocket startSlowUpstream() {
        try {
            ServerSocket server = new ServerSocket(0);
            Thread.ofVirtual().start(() -> {
                while (!server.isClosed()) {
                    try {
                        Socket s = server.accept();
                        Thread.ofVirtual().start(() -> serve(s));
                    } catch (IOException e) {
                        return;
                    }
                }
            });
            return server;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static void serve(Socket socket) {
        try (socket) {
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            write(out, "220 slow.test ESMTP");
            String line;
            while ((line = readLine(in)) != null) {
                String u = line.toUpperCase();
                if (u.equals("DATA")) {
                    write(out, "354 go ahead");
                    String l;
                    while ((l = readLine(in)) != null && !l.equals(".")) { /* body */ }
                    Thread.sleep(400);
                    if (failNextDelivery.getAndSet(false)) {
                        write(out, "451 4.3.0 try later");
                    } else {
                        delivered.incrementAndGet();
                        write(out, "250 2.0.0 queued");
                    }
                } else if (u.equals("QUIT")) {
                    write(out, "221 bye");
                    return;
                } else {
                    write(out, "250 ok");
                }
            }
        } catch (IOException | InterruptedException ignored) {
            // connection dropped
        }
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1 && b != '\n') {
            if (b != '\r') buf.write(b);
        }
        return b == -1 && buf.size() == 0 ? null : buf.toString(StandardCharsets.US_ASCII);
    }

    private static void write(OutputStream out, String s) throws IOException {
        out.write((s + "\r\n").getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }
}
