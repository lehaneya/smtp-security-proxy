package com.smtpproxy.quarantine;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class QuarantineServiceApplication {
    public static void main(String[] args) {
        // Before any HTTP or TLS client exists: trust the internal CA (INTERNAL_CA_FILE).
        com.smtpproxy.common.tls.InternalTrust.installFromEnvironment();
        SpringApplication.run(QuarantineServiceApplication.class, args);
    }
}
