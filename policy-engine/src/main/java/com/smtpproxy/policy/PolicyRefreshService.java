package com.smtpproxy.policy;

import com.smtpproxy.common.model.CustomerPolicy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Polls the management API every {@code refreshInterval} for an updated policy and swaps
 * it into a {@link PolicyHolder}. Uses an ETag conditional GET so unchanged policies cost
 * the API a single 304 response.
 *
 * <p>If the API URL is null/blank, falls back to re-reading the local fallback file at
 * each interval (useful for the K8s ConfigMap mount path).
 *
 * <p>Refresh failures are logged but never bring down the proxy — the previous policy
 * stays active in the holder until the next successful poll.
 *
 * <p>While the holder is still empty (no valid policy since startup), an API failure falls back
 * to the local file, so either source can supply the first policy. Once a policy is loaded the
 * file is not used as a fallback, so a stale ConfigMap can't replace a newer API policy.
 *
 * <p>{@link #appliedVersion()} reports which version is active, for the proxy's
 * {@code smtp_policy_version} gauge: operators compare it with the API's current
 * {@code X-Policy-Version} to find proxies that are behind.
 */
public class PolicyRefreshService {

    private static final Logger log = LoggerFactory.getLogger(PolicyRefreshService.class);

    private final PolicyHolder holder;
    private final String apiUrl;
    private final String apiKey;
    private final Path fallbackFile;
    private final Duration refreshInterval;
    private final HttpClient httpClient;

    private final ScheduledExecutorService scheduler =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "policy-refresh");
                t.setDaemon(true);
                return t;
            });

    private volatile String lastEtag;
    /** See {@link #appliedVersion()}. */
    private volatile long appliedVersion;
    /** Last non-OK API status warned about, so a persistent 404/403 is not logged every poll. */
    private volatile int lastWarnedStatus;

    /** No API key: for a file-only source or an API that does not require one. */
    public PolicyRefreshService(PolicyHolder holder, String apiUrl,
                                Path fallbackFile, Duration refreshInterval) {
        this(holder, apiUrl, null, fallbackFile, refreshInterval);
    }

    /**
     * @param apiKey sent as {@code X-API-Key} on every policy request when non-blank; the
     *               management API rejects unauthenticated requests to {@code /api/v1/**}
     */
    public PolicyRefreshService(PolicyHolder holder, String apiUrl, String apiKey,
                                Path fallbackFile, Duration refreshInterval) {
        this.holder = holder;
        this.apiUrl = apiUrl;
        this.apiKey = apiKey;
        this.fallbackFile = fallbackFile;
        this.refreshInterval = refreshInterval;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
    }

    public void start() {
        long seconds = refreshInterval.toSeconds();
        scheduler.scheduleWithFixedDelay(this::refreshSafe, seconds, seconds, TimeUnit.SECONDS);
        log.info("Policy refresh service started: interval={}s source={}",
                seconds, apiUrl != null && !apiUrl.isBlank() ? apiUrl : fallbackFile);
    }

    public void stop() {
        scheduler.shutdownNow();
    }

    private void refreshSafe() {
        try {
            refresh();
        } catch (Exception e) {
            log.warn("Policy refresh failed: {}", e.getMessage());
        }
    }

    /**
     * The version of the active policy: the API's {@code X-Policy-Version} (its own counter,
     * bumped on every PUT or restore) when the policy came from the API, or the policy's
     * {@code version} field when it came from the file. 0 while no policy is loaded.
     */
    public long appliedVersion() {
        return appliedVersion;
    }

    /** Runs one refresh now, on the calling thread. Used for the initial load at startup. */
    public void refreshNow() {
        refreshSafe();
    }

    void refresh() throws IOException, InterruptedException {
        if (apiUrl != null && !apiUrl.isBlank()) {
            boolean ok;
            try {
                ok = refreshFromApi();
            } catch (IOException e) {
                if (holder.current() != null || fallbackFile == null) throw e;
                log.warn("Policy API unreachable ({}); trying file {}", e.getMessage(), fallbackFile);
                ok = false;
            }
            if (!ok && holder.current() == null && fallbackFile != null) {
                refreshFromFile();
            }
        } else if (fallbackFile != null) {
            refreshFromFile();
        }
    }

    /** Swaps in a new policy, logging when the proxy goes from no policy to having one. */
    private void install(CustomerPolicy next, String source, long version) {
        boolean first = holder.current() == null;
        holder.update(next);
        appliedVersion = version;
        if (first) {
            log.info("Policy loaded from {}: customer={} version={} — accepting mail",
                    source, next.customerId(), next.version());
        }
    }

    /** @return true when the holder now has the API's policy (200 or 304) */
    private boolean refreshFromApi() throws IOException, InterruptedException {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(apiUrl))
                .timeout(Duration.ofSeconds(10))
                .GET();
        if (apiKey != null && !apiKey.isBlank()) {
            b.header("X-API-Key", apiKey);
        }
        if (lastEtag != null) {
            b.header("If-None-Match", lastEtag);
        }
        HttpResponse<String> resp = httpClient.send(b.build(), HttpResponse.BodyHandlers.ofString());

        int status = resp.statusCode();
        if (status == 304) {
            lastWarnedStatus = 0;
            log.debug("Policy unchanged (304)");
            return true;
        }
        if (status != 200) {
            String hint = switch (status) {
                case 401, 403 -> " — check SMTP_POLICY_API_KEY";
                case 404 -> " — no policy stored for this customer yet";
                default -> "";
            };
            if (status != lastWarnedStatus) {
                log.warn("Policy API returned {}{}{}", status, hint,
                        holder.current() != null ? "; keeping the current policy" : "");
                lastWarnedStatus = status;
            } else {
                log.debug("Policy API still returning {}", status);
            }
            return false;
        }
        lastWarnedStatus = 0;

        String contentType = resp.headers().firstValue("Content-Type").orElse(null);
        CustomerPolicy next = PolicyYamlLoader.parse(resp.body(), contentType);
        long apiVersion = resp.headers().firstValue("X-Policy-Version")
                .map(PolicyRefreshService::parseVersion)
                .orElse((long) next.version());
        install(next, apiUrl, apiVersion);
        resp.headers().firstValue("ETag").ifPresent(et -> lastEtag = et);
        log.info("Policy refreshed from API: customer={} version={} apiVersion={}",
                next.customerId(), next.version(), apiVersion);
        return true;
    }

    private void refreshFromFile() throws IOException {
        if (!Files.exists(fallbackFile)) {
            if (holder.current() == null) {
                log.warn("Policy file does not exist: {}", fallbackFile);
            } else {
                log.debug("Fallback policy file does not exist: {}", fallbackFile);
            }
            return;
        }
        CustomerPolicy next = PolicyYamlLoader.load(fallbackFile);
        CustomerPolicy current = holder.current();
        if (current == null || current.version() != next.version()) {
            install(next, fallbackFile.toString(), next.version());
            log.info("Policy refreshed from file: customer={} version={}",
                    next.customerId(), next.version());
        }
    }

    private static long parseVersion(String header) {
        try {
            return Long.parseLong(header.trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }
}
