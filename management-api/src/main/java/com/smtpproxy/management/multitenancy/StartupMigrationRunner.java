package com.smtpproxy.management.multitenancy;

import javax.sql.DataSource;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;

@Configuration
public class StartupMigrationRunner {

    @Bean
    public SharedFlywayMigrator sharedFlywayMigrator(DataSource dataSource) {
        return new SharedFlywayMigrator(dataSource);
    }

    @Bean
    public MultiTenantFlywayMigrator multiTenantFlywayMigrator(DataSource dataSource,
                                                               TenantSchemaService schemaService) {
        return new MultiTenantFlywayMigrator(dataSource, schemaService);
    }

    @Bean
    @Order(0)
    public CommandLineRunner migrateOnStartup(SharedFlywayMigrator shared, MultiTenantFlywayMigrator tenants) {
        return args -> {
            shared.migrate();
            tenants.migrateAll();
        };
    }
}
