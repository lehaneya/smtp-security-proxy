package com.smtpproxy.policy;

import com.smtpproxy.common.model.EmailEnvelope;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

/**
 * Abstraction over the SMTP relay, owned by smtp-proxy. The policy engine uses this to
 * forward messages to the upstream MTA, optionally injecting extra header lines (for
 * {@link com.smtpproxy.common.model.PolicyAction#TAG_AND_FORWARD}).
 */
public interface MessageRelay {
    void relay(EmailEnvelope envelope, Path dataFile, List<String> extraHeaders) throws IOException;
}
