package com.smtpproxy.proxy;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCrypt;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class SmtpUserRefreshServiceTest {

    private HttpServer server;
    private URI url;
    private volatile int status = 200;
    private volatile String body = "[]";
    private final List<String> seenKeys = new ArrayList<>();
    private final List<String> seenIfNoneMatch = new ArrayList<>();

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            seenKeys.add(ex.getRequestHeaders().getFirst("X-API-Key"));
            seenIfNoneMatch.add(ex.getRequestHeaders().getFirst("If-None-Match"));
            if (status != 200) {
                ex.sendResponseHeaders(status, -1);
            } else {
                byte[] b = body.getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().add("ETag", "\"v1\"");
                ex.sendResponseHeaders(200, b.length);
                ex.getResponseBody().write(b);
            }
            ex.close();
        });
        server.start();
        url = URI.create("http://127.0.0.1:" + server.getAddress().getPort()
                + "/api/v1/customers/acme/smtp-users/credentials");
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void usersUrlIsDerivedFromThePolicyUrl() {
        assertThat(SmtpUserRefreshService.usersUrlFor("http://management-api:8080/api/v1/policies/acme"))
                .hasToString("http://management-api:8080/api/v1/customers/acme/smtp-users/credentials");
        assertThat(SmtpUserRefreshService.usersUrlFor("http://m/api/v1/policies/acme/")).isNotNull();
        assertThat(SmtpUserRefreshService.usersUrlFor("http://m/other/acme")).isNull();
        assertThat(SmtpUserRefreshService.usersUrlFor("")).isNull();
        assertThat(SmtpUserRefreshService.usersUrlFor(null)).isNull();
    }

    @Test
    void loadsUsersThenSendsEtagAndKeepsUsersOnFailure() throws Exception {
        String hash = BCrypt.hashpw("long-enough-pass", BCrypt.gensalt(4));
        body = "[{\"username\":\"alice\",\"passwordHash\":\"" + hash + "\"}]";
        SmtpAuthenticator auth = new SmtpAuthenticator(Map.of(), true);
        SmtpUserRefreshService svc = new SmtpUserRefreshService(auth, url, "smpk_tenant", Duration.ofSeconds(60));

        svc.refresh();
        assertThat(auth.verify("alice", "long-enough-pass")).isEqualTo(SmtpAuthenticator.Result.OK);
        assertThat(seenKeys).containsExactly("smpk_tenant");
        assertThat(seenIfNoneMatch.get(0)).isNull();

        status = 500;
        svc.refresh();
        assertThat(seenIfNoneMatch.get(1)).isEqualTo("\"v1\"");
        assertThat(auth.verify("alice", "long-enough-pass")).isEqualTo(SmtpAuthenticator.Result.OK);
    }

    @Test
    void parseSkipsIncompleteEntries() throws Exception {
        assertThat(SmtpUserRefreshService.parse(
                "[{\"username\":\"a\",\"passwordHash\":\"h\"},{\"username\":\"b\"},{}]"))
                .containsOnlyKeys("a");
    }
}
