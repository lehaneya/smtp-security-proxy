package com.smtpproxy.scan.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.smtpproxy.common.model.CustomerPolicy;
import com.smtpproxy.common.model.MailDirection;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Keeps the ai-gateway golden set honest: each sample's {@code features} must be exactly what the
 * proxy's pre-checks compute for its message, with the golden {@code context.yaml}, the tenant
 * domain {@code example.com} and {@code mx.example.com} as the trusted authserv-id. Otherwise the
 * eval would score the model on signals it never gets in production.
 *
 * <p>Run with {@code -Dgolden.print=true} to print the computed features for every sample.
 */
class GoldenSetFeaturesTest {

    private static final ObjectMapper YAML = new ObjectMapper(new YAMLFactory());
    private static final ObjectMapper JSON = new ObjectMapper();
    static final Path GOLDEN = Path.of("../ai-gateway/src/test/resources/golden");
    static final CustomerPolicy.DomainsConfig DOMAINS =
            new CustomerPolicy.DomainsConfig(List.of("example.com"), List.of("example.com"));
    static final Set<String> TRUSTED = Set.of("mx.example.com");

    @Test
    void sampleFeaturesAreWhatTheProxyComputes() throws Exception {
        CustomerPolicy.AiConfig defaultAi = aiConfig(YAML.readTree(GOLDEN.resolve("context.yaml").toFile()));
        List<String> mismatches = new ArrayList<>();
        try (Stream<Path> files = Files.list(GOLDEN.resolve("samples"))) {
            for (Path file : files.sorted().toList()) {
                JsonNode sample = YAML.readTree(file.toFile());
                CustomerPolicy.AiConfig ai = sample.has("context") ? aiConfig(sample.path("context")) : defaultAi;
                MailDirection direction = MailDirection.valueOf(sample.path("direction").asText());
                MessageView view = MessageView.parse(new ByteArrayInputStream(
                        sample.path("eml").asText().getBytes(StandardCharsets.UTF_8)));
                Map<String, Object> computed = new LinkedHashMap<>(
                        BecPreChecks.compute(view, direction, ai.bec(), DOMAINS));
                computed.putAll(ContentPreChecks.compute(view, direction, ai, TRUSTED));
                JsonNode expected = withoutHistory(sample.path("features"), file, mismatches);
                JsonNode actual = JSON.valueToTree(computed);
                if (Boolean.getBoolean("golden.print")) {
                    System.out.println("GOLDEN " + file.getFileName() + " " + JSON.writeValueAsString(actual));
                }
                if (!actual.equals(expected.isMissingNode() ? JSON.createObjectNode() : expected)) {
                    mismatches.add(file.getFileName() + ": sample says " + expected + ", proxy computes " + actual);
                }
            }
        }
        assertThat(mismatches).isEmpty();
    }

    /** Keys that come from the sender history (#96), not from the message: a sample states them as its history. */
    static final Set<String> HISTORY_KEYS = Set.of(SenderHistory.FIRST_CONTACT, SenderHistory.SENDER_DOMAIN_FIRST_SEEN,
            SenderHistory.REPLY_TO_DOMAIN_FIRST_SEEN, SenderHistory.VENDOR_PAYMENT);

    /**
     * The sample's features minus the history ones, which can't be computed from the message; those
     * must still be shaped as {@link SenderHistory#features} makes them.
     */
    private static JsonNode withoutHistory(JsonNode features, Path file, List<String> mismatches) {
        if (!features.isObject()) return features;
        var copy = ((com.fasterxml.jackson.databind.node.ObjectNode) features).deepCopy();
        for (String k : HISTORY_KEYS) {
            JsonNode v = copy.remove(k);
            if (v == null) continue;
            boolean ok = k.equals(SenderHistory.VENDOR_PAYMENT)
                    ? v.path("vendor").isTextual() && v.path("status").asText().matches("CHANGED|KNOWN") && v.size() == 2
                    : v.isBoolean();
            if (!ok) mismatches.add(file.getFileName() + ": history feature " + k + " is malformed: " + v);
        }
        return copy;
    }

    /** The golden context, read the way the proxy's policy loader would read {@code scanning.ai}. */
    static CustomerPolicy.AiConfig aiConfig(JsonNode context) throws Exception {
        var mapper = new ObjectMapper();
        var bec = mapper.treeToValue(context.path("bec"), CustomerPolicy.BecContext.class);
        return new CustomerPolicy.AiConfig(true, null, null, null, bec, null,
                list(context, "proprietaryTerms"), list(context, "forbiddenPhrases"),
                context.path("brandVoice").asText(null), list(context, "facts"), list(context, "approvedPricing"));
    }

    private static List<String> list(JsonNode node, String field) {
        List<String> out = new ArrayList<>();
        node.path(field).forEach(n -> out.add(n.asText()));
        return out;
    }
}
