package com.smtpproxy.management.policy;

import com.fasterxml.jackson.databind.JavaType;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.smtpproxy.common.model.CustomerPolicy;
import io.swagger.v3.core.converter.AnnotatedType;
import io.swagger.v3.core.converter.ModelConverter;
import io.swagger.v3.core.converter.ModelConverterContext;
import io.swagger.v3.core.converter.ModelConverters;
import io.swagger.v3.core.util.Json31;
import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.media.JsonSchema;
import io.swagger.v3.oas.models.media.Schema;
import org.springdoc.core.customizers.OpenApiCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Duration;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The JSON Schema of {@link CustomerPolicy} (Phase 9c), so the portal can build its policy form
 * and validate the raw editor without a hand-kept copy of the model.
 *
 * <p>Generated from the record classes the proxy itself loads, then given the constraints the
 * records enforce in code (required fields, ranges), so the schema can't drift from the model.
 * It is published two ways:
 * <ul>
 *   <li>in the OpenAPI document ({@code /v3/api-docs}, OpenAPI 3.1) as
 *       {@code #/components/schemas/CustomerPolicy}, referenced by the policy endpoints;</li>
 *   <li>standalone at {@code GET /api/v1/schemas/customer-policy}, a JSON Schema 2020-12
 *       document with the nested types under {@code $defs}, for editors such as Monaco.</li>
 * </ul>
 * The schema is a guide, not the gate: PUT and validate still run the proxy's own loader,
 * which also checks what the schema can't say (domain syntax, for one). Unknown fields are
 * allowed, as the proxy ignores them.
 */
@Configuration
public class PolicySchema {

    public static final String NAME = "CustomerPolicy";
    public static final String REF = "#/components/schemas/" + NAME;
    static final String DIALECT = "https://json-schema.org/draft/2020-12/schema";

    /** Component name to schema: CustomerPolicy and every type it uses. */
    private final Map<String, Schema> components;
    private final String standalone;

    public PolicySchema() {
        this.components = generate();
        this.standalone = toStandalone(components);
    }

    /** Adds the policy schemas to the OpenAPI document's components. */
    @Bean
    public OpenApiCustomizer policySchemaCustomizer() {
        return openApi -> {
            if (openApi.getComponents() == null) openApi.setComponents(new Components());
            components.forEach(openApi.getComponents()::addSchemas);
        };
    }

    /** The standalone JSON Schema 2020-12 document. */
    public String standaloneJson() {
        return standalone;
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    static Map<String, Schema> generate() {
        ModelConverters converters = new ModelConverters(true);
        converters.addConverter(new DurationAsString());
        Map<String, Schema> schemas = new LinkedHashMap<>(converters.readAll(new AnnotatedType(CustomerPolicy.class)));
        schemas.values().forEach(s -> s.addType("object"));

        Schema policy = schemas.get(NAME);
        policy.setDescription("Per-customer policy. Stored verbatim as YAML or JSON; "
                + "the proxy evaluates rules in order and the first match wins.");
        policy.setRequired(List.of("customerId"));
        prop(policy, "customerId").setDescription("Must equal the customer id in the URL.");
        prop(policy, "version").setDescription("Free-form version label; the API counts versions separately.");
        prop(policy, "outboundRelay").setDescription("Upstream for outbound mail; omitted means relay.");
        prop(policy, "webhook").setDescription("Customer-level webhook for rules with webhookAlert.");
        prop(policy, "domains").setDescription("Accepted recipient (inbound) and allowed sender (outbound) domains.");
        prop(policy, "limits").setDescription("Per-tenant limits; can only tighten the operator's.");
        prop(policy, "tls").setDescription("Transport security requirements.");
        prop(schemas.get("TlsConfig"), "requireInbound").setDescription(
                "Refuse inbound mail (port 25) sent without STARTTLS, with 530 5.7.0. Off by default: "
                + "RFC 3207 forbids a public MX from requiring TLS of every sender.");

        Schema relay = schemas.get("RelayConfig");
        relay.setRequired(List.of("upstreamHost"));
        range(prop(relay, "upstreamPort"), 0, 65535).setDescription("0 or omitted means 25.");
        prop(relay, "useTls").setDescription("STARTTLS when the upstream offers it; the certificate is verified.");
        prop(relay, "requireStartTls").setDescription("Require STARTTLS with a verified certificate; implies useTls.");
        prop(relay, "allowUnverifiedTls").setDescription(
                "Lab only: skip the upstream certificate check. Does not stop an active man in the middle.");
        prop(relay, "requirePqcKeyExchange").setDescription(
                "Deliver only over TLS 1.3 with a hybrid post-quantum key exchange (X25519MLKEM768); implies "
                        + "requireStartTls. An upstream without it gets no mail (451, retried by the sender). "
                        + "Cannot be combined with allowUnverifiedTls.");

        Schema quarantine = schemas.get("QuarantineConfig");
        range(prop(quarantine, "retentionDays"), 0, CustomerPolicy.QuarantineConfig.MAX_RETENTION_DAYS)
                .setDescription("0 or omitted uses the quarantine service's default.");
        prop(quarantine, "adminNotificationEmail").format("email");

        Schema webhook = schemas.get("WebhookConfig");
        prop(webhook, "url").format("uri").pattern("^https?://").setDescription("http(s) URL that receives alerts.");
        prop(webhook, "secret").setDescription("When set, payloads are signed with HMAC-SHA256 (X-SmtpProxy-Signature).");

        range(prop(schemas.get("LimitsConfig"), "maxMessageBytes"), 0, null)
                .setDescription("0 or omitted means the operator's SMTP_MAX_MESSAGE_BYTES.");
        range(prop(schemas.get("PresidioConfig"), "confidenceThreshold"), 0, 1);
        range(prop(schemas.get("TikaConfig"), "maxAttachmentBytes"), 0, null);
        range(prop(schemas.get("PolicyRule"), "confidenceBelow"), 0, 1);
        prop(schemas.get("PolicyRule"), "condition").setDescription(
                "TLS_NOT_PQC matches mail that arrived in plain text or over TLS with a classical key "
                        + "exchange. It is weighed against the first matching content rule and the stricter "
                        + "action wins (REJECT, QUARANTINE, TAG_AND_FORWARD, ALLOW); on a tie the content rule wins.");
        range(prop(schemas.get("PolicyRule"), "rejectCode"), 400, 599)
                .setDescription("SMTP reply code for REJECT: 5xx rejects, 4xx asks the sender to retry; default 550.");
        return schemas;
    }

    @SuppressWarnings("rawtypes")
    private static Schema prop(Schema parent, String name) {
        Schema s = (Schema) parent.getProperties().get(name);
        if (s == null) {
            // The model lost a field this class describes: fail at startup, not in the portal.
            throw new IllegalStateException("CustomerPolicy schema has no property '" + name + "'");
        }
        return s;
    }

    @SuppressWarnings("rawtypes")
    private static Schema range(Schema s, Number min, Number max) {
        if (min != null) s.setMinimum(new java.math.BigDecimal(min.toString()));
        if (max != null) s.setMaximum(new java.math.BigDecimal(max.toString()));
        return s;
    }

    /** {@code CustomerPolicy} at the root, the rest under {@code $defs}, refs rewritten to match. */
    @SuppressWarnings("rawtypes")
    static String toStandalone(Map<String, Schema> schemas) {
        var mapper = Json31.mapper();
        ObjectNode root = mapper.createObjectNode();
        root.put("$schema", DIALECT);
        root.put("$id", "customer-policy.schema.json");
        root.put("title", NAME);
        root.setAll((ObjectNode) mapper.valueToTree(schemas.get(NAME)));
        ObjectNode defs = root.putObject("$defs");
        schemas.forEach((name, schema) -> {
            if (!name.equals(NAME)) defs.set(name, mapper.valueToTree(schema));
        });
        rewriteRefs(root);
        try {
            return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(root);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void rewriteRefs(JsonNode node) {
        if (node instanceof ObjectNode obj) {
            JsonNode ref = obj.get("$ref");
            if (ref != null && ref.isTextual() && ref.asText().startsWith("#/components/schemas/")) {
                String name = ref.asText().substring("#/components/schemas/".length());
                obj.set("$ref", TextNode.valueOf(name.equals(NAME) ? "#" : "#/$defs/" + name));
            }
            obj.elements().forEachRemaining(PolicySchema::rewriteRefs);
        } else if (node != null && node.isArray()) {
            node.elements().forEachRemaining(PolicySchema::rewriteRefs);
        }
    }

    /** {@link Duration} is read from ISO-8601 text such as {@code PT10S}, not the object Jackson would describe. */
    static final class DurationAsString implements ModelConverter {
        @Override
        public Schema<?> resolve(AnnotatedType type, ModelConverterContext context, Iterator<ModelConverter> chain) {
            JavaType javaType = Json31.mapper().constructType(type.getType());
            if (javaType != null && Duration.class.equals(javaType.getRawClass())) {
                JsonSchema s = new JsonSchema();
                s.addType("string");
                s.setFormat("duration");
                s.setPattern("^-?P");
                s.setExamples(List.of("PT10S"));
                s.setDescription("ISO-8601 duration, e.g. PT10S");
                return s;
            }
            return chain.hasNext() ? chain.next().resolve(type, context, chain) : null;
        }
    }
}
