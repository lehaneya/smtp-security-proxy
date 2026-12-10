package com.smtpproxy.management;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class ManagementApiApplication {
    public static void main(String[] args) {
        // Before any HTTP or TLS client exists: trust the internal CA (INTERNAL_CA_FILE).
        com.smtpproxy.common.tls.InternalTrust.installFromEnvironment();
        SpringApplication.run(ManagementApiApplication.class, args);
    }
}
