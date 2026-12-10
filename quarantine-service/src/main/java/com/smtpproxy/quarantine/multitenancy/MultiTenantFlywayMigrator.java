package com.smtpproxy.quarantine.multitenancy;

import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class MultiTenantFlywayMigrator {

    private static final Logger log = LoggerFactory.getLogger(MultiTenantFlywayMigrator.class);

    private final DataSource dataSource;
    private final TenantSchemaService schemaService;

    public MultiTenantFlywayMigrator(DataSource dataSource, TenantSchemaService schemaService) {
        this.dataSource = dataSource;
        this.schemaService = schemaService;
    }

    public void migrateAll() {
        var schemas = schemaService.listExistingTenantSchemas();
        log.info("migrating {} tenant schema(s)", schemas.size());
        for (String schema : schemas) {
            Flyway flyway = Flyway.configure()
                    .dataSource(dataSource)
                    .schemas(schema)
                    .defaultSchema(schema)
                    .locations(TenantSchemaService.TENANT_MIGRATION_LOCATION)
                    .baselineOnMigrate(true)
                    .load();
            var result = flyway.migrate();
            log.info("schema={} migrations executed={}", schema, result.migrationsExecuted);
        }
    }
}
