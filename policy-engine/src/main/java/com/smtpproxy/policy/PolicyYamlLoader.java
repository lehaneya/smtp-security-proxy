package com.smtpproxy.policy;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.smtpproxy.common.model.CustomerPolicy;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Deserializes a {@link CustomerPolicy} from YAML or JSON. Format is auto-detected from
 * the file suffix; for in-memory loads use {@link #loadYaml(InputStream)} or
 * {@link #loadJson(InputStream)} explicitly.
 */
public final class PolicyYamlLoader {

    private static final ObjectMapper YAML = JsonMapper.builder(new YAMLFactory())
            .addModule(new JavaTimeModule())
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
            .build();

    private static final ObjectMapper JSON = JsonMapper.builder()
            .addModule(new JavaTimeModule())
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
            .build();

    private PolicyYamlLoader() {}

    public static CustomerPolicy load(Path file) throws IOException {
        String name = file.getFileName().toString().toLowerCase();
        try (InputStream in = Files.newInputStream(file)) {
            return name.endsWith(".json") ? loadJson(in) : loadYaml(in);
        }
    }

    public static CustomerPolicy loadYaml(InputStream in) throws IOException {
        return YAML.readValue(in, CustomerPolicy.class);
    }

    public static CustomerPolicy loadYaml(String yaml) throws IOException {
        return YAML.readValue(yaml, CustomerPolicy.class);
    }

    public static CustomerPolicy loadJson(InputStream in) throws IOException {
        return JSON.readValue(in, CustomerPolicy.class);
    }

    public static CustomerPolicy loadJson(String json) throws IOException {
        return JSON.readValue(json, CustomerPolicy.class);
    }

    /**
     * Parses a policy body whose format is given by an HTTP {@code Content-Type}: any JSON media
     * type ({@code application/json}, {@code application/*+json}) is read as JSON, anything else
     * (including a missing type) as YAML. The management API stores policies verbatim in the
     * format they were PUT, so the proxy must honour the type it is served with.
     */
    public static CustomerPolicy parse(String body, String contentType) throws IOException {
        return isJson(contentType) ? loadJson(body) : loadYaml(body);
    }

    static boolean isJson(String contentType) {
        if (contentType == null) return false;
        String mediaType = contentType.split(";", 2)[0].trim().toLowerCase(java.util.Locale.ROOT);
        return mediaType.equals("application/json") || mediaType.endsWith("+json");
    }
}
