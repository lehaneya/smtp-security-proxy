package com.smtpproxy.ai.prompt;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.smtpproxy.common.ai.AiCategory;
import com.smtpproxy.common.ai.AiSeverity;

import java.util.Arrays;

/**
 * The provider-neutral JSON Schema of a verdict: {@code {"findings": [{category, confidence,
 * severity, reason}]}}. Built from the enums so it can't drift from them, and kept to the
 * keywords every structured-output feature accepts (no numeric or length bounds; those are
 * checked by {@link VerdictParser}). The category enum always lists every category, so the
 * schema bytes are the same for every request; the enabled subset is enforced on parsing.
 */
public final class VerdictSchema {

    public static final String NAME = "email_verdict";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final ObjectNode SCHEMA = build();

    private VerdictSchema() {}

    /** A fresh copy: adapters may rewrite it into their provider's dialect. */
    public static ObjectNode jsonSchema() {
        return SCHEMA.deepCopy();
    }

    private static ObjectNode build() {
        ObjectNode finding = MAPPER.createObjectNode();
        finding.put("type", "object");
        ObjectNode props = finding.putObject("properties");
        ObjectNode category = props.putObject("category");
        category.put("type", "string");
        ArrayNode cats = category.putArray("enum");
        Arrays.stream(AiCategory.values()).forEach(c -> cats.add(c.name()));
        ObjectNode confidence = props.putObject("confidence");
        confidence.put("type", "number");
        confidence.put("description", "0 to 1");
        ObjectNode severity = props.putObject("severity");
        severity.put("type", "string");
        ArrayNode sev = severity.putArray("enum");
        Arrays.stream(AiSeverity.values()).forEach(s -> sev.add(s.name()));
        ObjectNode reason = props.putObject("reason");
        reason.put("type", "string");
        reason.put("description", "At most 200 characters; never quotes the email");
        finding.putArray("required").add("category").add("confidence").add("severity").add("reason");
        finding.put("additionalProperties", false);

        ObjectNode root = MAPPER.createObjectNode();
        root.put("type", "object");
        ObjectNode findings = root.putObject("properties").putObject("findings");
        findings.put("type", "array");
        findings.set("items", finding);
        root.putArray("required").add("findings");
        root.put("additionalProperties", false);
        return root;
    }
}
