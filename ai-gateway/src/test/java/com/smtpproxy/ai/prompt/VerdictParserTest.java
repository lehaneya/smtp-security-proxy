package com.smtpproxy.ai.prompt;

import com.smtpproxy.ai.llm.LlmUsage;
import com.smtpproxy.common.ai.AiCategory;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class VerdictParserTest {

    @ParameterizedTest
    @ValueSource(strings = {"Asks for a wire.}", "Asks for a wire.}]}</br>```</br>", "Asks for a wire.​ ", "Asks for a wire."})
    void strayClosingJunkIsTrimmedFromReasons(String reason) {
        String json = "{\"findings\":[{\"category\":\"BEC_PAYMENT_FRAUD\",\"confidence\":0.9,\"severity\":\"HIGH\","
                + "\"reason\":" + com.fasterxml.jackson.databind.node.TextNode.valueOf(reason) + "}]}";

        var v = VerdictParser.parse(json, Set.of(AiCategory.BEC_PAYMENT_FRAUD), LlmUsage.NONE);

        assertThat(v.findings().getFirst().reason()).isEqualTo("Asks for a wire.");
    }
}
