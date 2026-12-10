package com.smtpproxy.ai.llm;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Function;

/**
 * The HTTP plumbing every adapter shares: JDK {@link HttpClient}, an overall timeout, and the
 * mapping of transport failures and status codes to {@link LlmException} kinds. Request and
 * response bodies are never logged or put in exception messages: they contain mail.
 */
public abstract class HttpLlmProvider implements LlmProvider {

    protected static final ObjectMapper MAPPER = new ObjectMapper();

    protected final URI baseUrl;
    protected final String apiKey;
    private final HttpClient http;

    protected HttpLlmProvider(String baseUrl, String apiKey, HttpClient http) {
        this.baseUrl = URI.create(baseUrl.replaceAll("/+$", "") + "/");
        this.apiKey = apiKey;
        this.http = http;
    }

    public static HttpClient defaultClient() {
        return HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    protected HttpRequest.Builder post(String path, JsonNode body, Duration timeout) {
        try {
            return HttpRequest.newBuilder(baseUrl.resolve(path))
                    .timeout(timeout)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(MAPPER.writeValueAsString(body)));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Sends the request and hands a 2xx JSON body to {@code onSuccess}, which may itself throw an
     * {@link LlmException} (refusal, invalid output).
     */
    protected CompletableFuture<LlmVerdict> send(HttpRequest request, Duration timeout,
                                                 Function<JsonNode, LlmVerdict> onSuccess) {
        if (apiKey == null || apiKey.isBlank()) {
            return CompletableFuture.failedFuture(new LlmException(LlmException.Kind.UNCONFIGURED,
                    name() + ": no API key configured"));
        }
        return http.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                .orTimeout(timeout.toMillis(), TimeUnit.MILLISECONDS)
                .handle((resp, err) -> {
                    if (err != null) throw new CompletionException(transportError(unwrap(err)));
                    return resp;
                })
                .thenApply(resp -> {
                    int code = resp.statusCode();
                    if (code == 429) {
                        throw new LlmException(LlmException.Kind.RATE_LIMITED, name() + ": HTTP 429",
                                retryAfter(resp), null);
                    }
                    if (code == 401 || code == 403) {
                        throw new LlmException(LlmException.Kind.UNCONFIGURED,
                                name() + ": provider refused the API key (HTTP " + code + ")");
                    }
                    if (code < 200 || code >= 300) {
                        throw new LlmException(LlmException.Kind.PROVIDER_ERROR, name() + ": HTTP " + code);
                    }
                    JsonNode json;
                    try {
                        json = MAPPER.readTree(resp.body());
                    } catch (JsonProcessingException e) {
                        throw new LlmException(LlmException.Kind.PROVIDER_ERROR, name() + ": response is not JSON");
                    }
                    return onSuccess.apply(json);
                });
    }

    private LlmException transportError(Throwable t) {
        if (t instanceof LlmException e) return e;
        if (t instanceof HttpTimeoutException || t instanceof TimeoutException) {
            return new LlmException(LlmException.Kind.TIMEOUT, name() + ": timed out", null, t);
        }
        if (t instanceof IOException) {
            return new LlmException(LlmException.Kind.PROVIDER_ERROR,
                    name() + ": " + t.getClass().getSimpleName(), null, t);
        }
        return new LlmException(LlmException.Kind.PROVIDER_ERROR, name() + ": " + t, null, t);
    }

    private static Throwable unwrap(Throwable t) {
        while (t instanceof CompletionException && t.getCause() != null) t = t.getCause();
        return t;
    }

    private static Duration retryAfter(HttpResponse<?> resp) {
        return resp.headers().firstValue("retry-after").flatMap(v -> {
            try {
                long s = Long.parseLong(v.strip());
                return s >= 0 ? java.util.Optional.of(Duration.ofSeconds(Math.min(s, 3600))) : java.util.Optional.empty();
            } catch (NumberFormatException e) {
                return java.util.Optional.empty();  // HTTP-date form: let the caller choose
            }
        }).orElse(null);
    }

    protected static long longAt(JsonNode node, String... path) {
        JsonNode n = node;
        for (String p : path) n = n.path(p);
        return n.asLong(0);
    }
}
