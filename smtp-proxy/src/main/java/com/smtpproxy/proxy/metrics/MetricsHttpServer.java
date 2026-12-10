package com.smtpproxy.proxy.metrics;

import com.sun.net.httpserver.HttpServer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

/**
 * Minimal HTTP server that exposes the Prometheus scrape endpoint at
 * {@code /actuator/prometheus} (and {@code /metrics} as an alias), plus a
 * {@code /healthz} endpoint for Kubernetes probes. Uses the built-in
 * {@link com.sun.net.httpserver.HttpServer} to avoid pulling Spring Web.
 */
public final class MetricsHttpServer {

    private static final Logger log = LoggerFactory.getLogger(MetricsHttpServer.class);

    private final int port;
    private final ProxyMetrics metrics;
    private final java.util.function.BooleanSupplier ready;
    private HttpServer server;

    public MetricsHttpServer(int port, ProxyMetrics metrics) {
        this(port, metrics, () -> true);
    }

    /**
     * @param ready when false, {@code /healthz} and {@code /actuator/health} answer 503 so
     *              Kubernetes keeps traffic away (used while no valid policy is loaded)
     */
    public MetricsHttpServer(int port, ProxyMetrics metrics, java.util.function.BooleanSupplier ready) {
        this.port = port;
        this.metrics = metrics;
        this.ready = ready;
    }

    public void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(port), 0);
        server.createContext("/actuator/prometheus", exchange -> {
            byte[] body = metrics.registry().scrape().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/plain; version=0.0.4");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) { os.write(body); }
        });
        server.createContext("/metrics", exchange -> {
            byte[] body = metrics.registry().scrape().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/plain; version=0.0.4");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) { os.write(body); }
        });
        server.createContext("/healthz", exchange -> {
            boolean up = ready.getAsBoolean();
            byte[] body = (up ? "ok" : "no valid policy loaded").getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(up ? 200 : 503, body.length);
            try (OutputStream os = exchange.getResponseBody()) { os.write(body); }
        });
        server.createContext("/actuator/health", exchange -> {
            boolean up = ready.getAsBoolean();
            byte[] body = (up ? "{\"status\":\"UP\"}"
                    : "{\"status\":\"OUT_OF_SERVICE\",\"reason\":\"no valid policy loaded\"}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(up ? 200 : 503, body.length);
            try (OutputStream os = exchange.getResponseBody()) { os.write(body); }
        });
        server.setExecutor(null);
        server.start();
        log.info("Metrics HTTP server listening on {}", port);
    }

    public void stop() {
        if (server != null) server.stop(0);
    }
}
