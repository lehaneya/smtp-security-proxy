package com.smtpproxy.quarantine.multitenancy;

import javax.sql.DataSource;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;

@Configuration
public class StartupMigrationRunner {

    @Bean
    public MultiTenantFlywayMigrator multiTenantFlywayMigrator(DataSource dataSource,
                                                               TenantSchemaService schemaService) {
        return new MultiTenantFlywayMigrator(dataSource, schemaService);
    }

    @Bean
    @Order(0)
    public CommandLineRunner migrateOnStartup(MultiTenantFlywayMigrator tenants) {
        return args -> tenants.migrateAll();
    }
}
