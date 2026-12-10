package com.smtpproxy.ai;

import com.smtpproxy.ai.routing.AiSettings;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication
@EnableConfigurationProperties(AiSettings.class)
public class AiGatewayApplication {
    public static void main(String[] args) {
        // Before any HTTP or TLS client exists: trust the internal CA (INTERNAL_CA_FILE) in
        // addition to the system CAs, which the provider APIs need.
        com.smtpproxy.common.tls.InternalTrust.installFromEnvironment();
        SpringApplication.run(AiGatewayApplication.class, args);
    }
}
