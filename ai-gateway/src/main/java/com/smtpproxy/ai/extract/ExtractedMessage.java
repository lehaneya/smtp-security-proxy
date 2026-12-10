package com.smtpproxy.ai.extract;

import java.util.Map;

/**
 * The only parts of a message that ever reach a provider: selected headers and the text body.
 *
 * @param headers   decoded Subject, From, Reply-To, To, Cc, Date (in that order, absent ones left out)
 * @param body      the text/plain body, or the text of the text/html body, never an attachment
 * @param truncated true when the body was cut at the extractor's character cap
 */
public record ExtractedMessage(Map<String, String> headers, String body, boolean truncated) {
    public ExtractedMessage {
        headers = java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(headers));
    }
}
