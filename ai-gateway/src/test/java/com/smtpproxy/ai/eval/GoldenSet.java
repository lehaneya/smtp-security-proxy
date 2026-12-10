package com.smtpproxy.ai.eval;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.model.MailDirection;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/** The labelled samples under {@code src/test/resources/golden} and their thresholds. */
public record GoldenSet(List<Sample> samples, Thresholds thresholds) {

    public record Sample(String id, String description, MailDirection direction, Set<AiCategory> checks,
                         JsonNode context, JsonNode features, Set<AiCategory> expected,
                         Set<AiCategory> allowed, byte[] eml) {}

    public record Limit(double precision, double recall) {}

    public record Thresholds(double minConfidence, Map<AiCategory, Limit> categories, int maxFalsePositiveControls) {
        /** Scored categories of one direction: the default {@code checks} of a sample. */
        Set<AiCategory> scored(MailDirection d) {
            Set<AiCategory> s = EnumSet.noneOf(AiCategory.class);
            categories.keySet().stream().filter(c -> c.direction() == d).forEach(s::add);
            return s;
        }
    }

    private static final ObjectMapper YAML = new ObjectMapper(new YAMLFactory());

    public static GoldenSet load() throws IOException {
        Path root;
        try {
            root = Path.of(GoldenSet.class.getResource("/golden/thresholds.yaml").toURI()).getParent();
        } catch (URISyntaxException e) {
            throw new IOException(e);
        }
        JsonNode t = YAML.readTree(root.resolve("thresholds.yaml").toFile());
        Map<AiCategory, Limit> limits = new LinkedHashMap<>();
        t.path("categories").fields().forEachRemaining(e -> limits.put(AiCategory.valueOf(e.getKey()),
                new Limit(e.getValue().path("precision").asDouble(), e.getValue().path("recall").asDouble())));
        Thresholds thresholds = new Thresholds(t.path("minConfidence").asDouble(0.5), limits,
                t.path("maxFalsePositiveControls").asInt(0));

        JsonNode defaultContext = YAML.readTree(root.resolve("context.yaml").toFile());
        List<Sample> samples = new ArrayList<>();
        try (Stream<Path> files = Files.list(root.resolve("samples"))) {
            for (Path f : files.filter(p -> p.toString().endsWith(".yaml")).sorted().toList()) {
                JsonNode n = YAML.readTree(f.toFile());
                MailDirection dir = MailDirection.valueOf(n.path("direction").asText());
                Set<AiCategory> checks = n.has("checks") ? categories(n.path("checks")) : thresholds.scored(dir);
                String id = f.getFileName().toString().replace(".yaml", "");
                String eml = n.path("eml").asText();
                if (eml.isBlank()) throw new IOException(id + ": eml is empty");
                samples.add(new Sample(id, n.path("description").asText(), dir, checks,
                        n.has("context") ? n.get("context") : defaultContext,
                        n.path("features"), categories(n.path("expected")), categories(n.path("allowed")),
                        eml.replace("\r\n", "\n").replace("\n", "\r\n").getBytes(StandardCharsets.UTF_8)));
            }
        }
        return new GoldenSet(samples, thresholds);
    }

    private static Set<AiCategory> categories(JsonNode array) {
        Set<AiCategory> s = EnumSet.noneOf(AiCategory.class);
        array.forEach(c -> s.add(AiCategory.valueOf(c.asText())));
        return s;
    }
}
